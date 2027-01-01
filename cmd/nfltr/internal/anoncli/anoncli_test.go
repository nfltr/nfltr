// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// testEnv is one test's world: the env its shares run in (their relay
// trust, relay list and seams) and its fakes' settings, apart from every
// other test's, so the tests run in parallel.
type testEnv struct {
	*env
	skew atomic.Int64 // newFakeRelay's clock ahead of time.Now (a test takes a share past anonshare.SignalFor without waiting)

	sim bool            // transfer's relay is simRelay's (t runs in a synctest bubble)
	net *memnettest.Net // simNet's

	relay *anonrelaytest.Relay // simRelay's last
}

// testEnvs are the tests' worlds by test (tenv).
var testEnvs sync.Map

// tenv is t's world, made at its first use. Direct paths in tests listen
// on loopback only and ask no relay for a reflexive address (noQAD).
func tenv(t testing.TB) *testEnv {
	if te, ok := testEnvs.Load(t); ok {
		return te.(*testEnv)
	}
	te := &testEnv{env: newEnv()}
	if got, loaded := testEnvs.LoadOrStore(t, te); loaded { // a goroutine of t's made it first
		return got.(*testEnv)
	}
	t.Cleanup(func() { te.drains.Wait(); testEnvs.Delete(t) })
	return te
}

// tctx is a context whose shares run in t's env.
func tctx(t testing.TB) context.Context { return withEnv(context.Background(), tenv(t).env) }

// newFakeRelay is anonrelaytest's relay, pinned by its certificate, the
// one relay of t's list.
func newFakeRelay(t *testing.T, lim anonshare.Limits) *anonrelaytest.Relay {
	te := tenv(t)
	f := anonrelaytest.NewAt(t, lim, func() time.Time { return time.Now().Add(time.Duration(te.skew.Load())) })
	fakePins.Store(f.Host, f.IDPin())
	must(t, te.pinRelay(f.Pin))
	te.useList(f.List(1))
	loopNF1(t, f) // Share registers the share's address before its code
	return f
}

// simNet is t's in-memory network (memnettest), made at its first use, inside
// t's synctest bubble: t's share relays (simRelay) are reached on it, and
// its direct paths' UDP sockets are on it (each at the loopback address
// paths listens on, a port of its own). A sim relay serves plain HTTP:
// the relay client's https:// requests go on its connections as they are
// (DialTLSContext: no handshake), and a carrier is the HTTPS stream alone
// (carrierDial: no QUIC raced to a relay that serves none).
func simNet(t *testing.T) *memnettest.Net {
	te := tenv(t)
	if te.net != nil {
		return te.net
	}
	n := memnettest.NewNet(1)
	te.net = n
	te.trust.Store(&relayTrust{http: &http.Client{Transport: &http.Transport{DialContext: n.Dial, DialTLSContext: n.Dial, DisableKeepAlives: true}}})
	te.carrierDial = anonshare.DialUpgrade
	return n
}

// simRelay is newFakeRelay on t's in-memory network (simNet), for a test
// in a synctest bubble: anonrelaytest.NewSim at host ("r1.sim"), its
// Rendezvous on now (nil: the bubble's clock plus t's skew), the one
// relay of t's list (simList).
func simRelay(t *testing.T, host string, lim anonshare.Limits, now func() time.Time) *anonrelaytest.Relay {
	te := tenv(t)
	if now == nil {
		now = func() time.Time { return time.Now().Add(time.Duration(te.skew.Load())) }
	}
	f := anonrelaytest.NewSim(t, simNet(t), host, lim, now)
	simNF1(t, f)
	te.relay = f
	te.useList(simList(f, 1))
	return f
}

// simTLSRelay is simRelay over TLS (anonrelaytest.NewSimTLS): t's relay
// client pins the sim relays' certificate, and the relay proves its
// identity key, so a signed list (simListServer) may pin it (simRL). It
// sets no list.
func simTLSRelay(t *testing.T, host string, lim anonshare.Limits) *anonrelaytest.Relay {
	te := tenv(t)
	n := simNet(t)
	f := anonrelaytest.NewSimTLS(t, n, host, lim, func() time.Time { return time.Now().Add(time.Duration(te.skew.Load())) })
	simNF1(t, f)
	tr := relaytrust.Transport(f.Pin).(*http.Transport).Clone()
	tr.DialContext, tr.DisableKeepAlives = n.Dial, true
	te.trust.Store(&relayTrust{http: &http.Client{Transport: tr}, pin: f.Pin})
	return f
}

// simRL is rl for the TLS sim relay f, pinned to its identity key.
func simRL(id int, f *anonrelaytest.Relay, weight int) relaylist.Relay {
	return relaylist.Relay{ID: id, URL: f.URL, Region: "de", Weight: weight, Pin: f.IDPin()}
}

// simList is f.List(id) at f's https:// URL (simNet), without the
// identity key's pin: a relay proves its key on its TLS session
// (anonshare.Prove), and a sim relay has none (the pin is tested on the
// TLS relay: TestListedRelayPinned).
func simList(f *anonrelaytest.Relay, id int) relaylist.List {
	l := f.List(id)
	l.Relays[0].URL, l.Relays[0].Pin = "https://"+f.Host, ""
	return l
}

// sleepIn waits d on the clock of the synctest bubble it runs in (a
// helper's poll; outside a bubble, the real clock's).
func sleepIn(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// syncBuf is a goroutine-safe output buffer.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type tterm struct {
	out, err *syncBuf
	io       stdio
	cancel   context.CancelFunc
}

func newTerm(t *testing.T, in string, tty bool) *tterm {
	ctx, cancel := context.WithTimeout(tctx(t), 30*time.Second)
	t.Cleanup(cancel)
	tm := &tterm{out: &syncBuf{}, err: &syncBuf{}, cancel: cancel}
	tm.io = stdio{in: strings.NewReader(in), out: tm.out, err: tm.err, inTTY: tty, outTTY: tty,
		interruptAfter: func(context.Context) (context.Context, context.CancelFunc) { return context.WithCancel(ctx) }}
	return tm
}

var codeRE = regexp.MustCompile(`Code: (\S+)`)
var linkRE = regexp.MustCompile(`open (https://\S+)`)

// startSend runs nfltr send in the background (its terminal set up by
// each of with first) and returns its code and link.
func startSend(t *testing.T, args []string, tty bool, with ...func(*tterm)) (*tterm, string, string, <-chan int) {
	t.Helper()
	tm := newTerm(t, "", tty)
	for _, f := range with {
		f(tm)
	}
	done := make(chan int, 1)
	go func() { done <- sendCmd(args, tm.io) }()
	for deadline := stalltest.NewDeadline(10 * time.Second); !deadline.Passed(); sleepIn(20 * time.Millisecond) {
		if m := codeRE.FindStringSubmatch(tm.out.String()); m != nil {
			link := ""
			if l := linkRE.FindStringSubmatch(tm.out.String()); l != nil {
				link = l[1]
			}
			return tm, m[1], link, done
		}
		select {
		case c := <-done:
			t.Fatalf("send exited %d: %s%s", c, tm.out, tm.err)
		default:
		}
	}
	t.Fatalf("send printed no code: %s%s", tm.out, tm.err)
	return nil, "", "", nil
}

func wait(t *testing.T, done <-chan int) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // the bubble's clock, in one
	defer cancel()
	select {
	case c := <-done:
		return c
	case <-ctx.Done():
		var dump bytes.Buffer
		_ = pprof.Lookup("goroutine").WriteTo(&dump, 1) // where it hangs (a CI-only flake shows here)
		t.Fatalf("command did not end; goroutines:\n%s", dump.String())
		return -1
	}
}

func tree(t *testing.T) string {
	src := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(src, "photos", "2026"), 0o755))
	must(t, os.WriteFile(filepath.Join(src, "photos", "a.txt"), []byte("hello"), 0o644))
	big := make([]byte, 300<<10) // several records
	_, _ = rand.Read(big)
	must(t, os.WriteFile(filepath.Join(src, "photos", "2026", "big.bin"), big, 0o644))
	return filepath.Join(src, "photos")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func same(t *testing.T, a, b string) {
	t.Helper()
	for _, p := range []string{"a.txt", "2026/big.bin"} {
		x, err1 := os.ReadFile(filepath.Join(a, p))
		y, err2 := os.ReadFile(filepath.Join(b, p))
		if err1 != nil || err2 != nil || !bytes.Equal(x, y) {
			t.Fatalf("%s differs: %v %v", p, err1, err2)
		}
	}
}

// TestSendLink: the receive page on ferry.nfltr.xyz/s is live, so nfltr
// send prints the share's link (osStdio's showLink); with showLink off it
// prints no link, only the code, the QR for the app to scan and the
// receive command.
func TestSendLink(t *testing.T) {
	t.Parallel()
	if !osStdio().showLink {
		t.Error("nfltr send hides the link: showLink is off, but the receive page is published")
	}
	synctest.Test(t, func(t *testing.T) {
		f := simRelay(t, "r1.sim", anonshare.DefaultLimits, nil)
		for _, on := range []bool{false, true} {
			for _, qr := range []bool{false, true} {
				args := []string{"--relay", f.Host, tree(t)}
				if qr {
					args = append(args, "--qr")
				}
				s, code, link, sdone := startSend(t, args, false, func(tm *tterm) { tm.io.showLink = on })
				for end := time.Now().Add(10 * time.Second); !strings.Contains(s.out.String(), "On the other device") && time.Now().Before(end); {
					time.Sleep(20 * time.Millisecond)
				}
				out := s.out.String()
				if !strings.Contains(out, "On the other device: nfltr receive --relay "+f.Host+" "+code) {
					t.Errorf("showLink %v qr %v: no receive command: %s", on, qr, out)
				}
				if qr != strings.Contains(out, "█") {
					t.Errorf("showLink %v qr %v: QR drawn %v: %s", on, qr, !qr, out)
				}
				if on != (link == anonshare.ShareLink(code)) || !on && strings.Contains(out, "https://") {
					t.Errorf("showLink %v qr %v: link %q: %s", on, qr, link, out)
				}
				if qr && !on && !strings.Contains(out, "Scan the QR with the Ferryit app") {
					t.Errorf("qr without the link: no scan line: %s", out)
				}
				s.cancel()
				wait(t, sdone)
			}
		}
	})
}

// TestWrongCodeBurns: a wrong guess ends the share on both sides with the
// design's texts; the right code after it is refused.
func TestWrongCodeBurns(t *testing.T) {
	t.Parallel()
	f := newFakeRelay(t, anonshare.DefaultLimits)
	s, code, _, sdone := startSend(t, []string{"--relay", f.Host, tree(t)}, false)
	ch, _, _ := strings.Cut(code, "-")
	wrong := ch + "-abandon-abandon-abandon"
	if wrong == code {
		wrong = ch + "-zoo-zoo-zoo"
	}
	r := newTerm(t, "", false)
	if c := receiveCmd([]string{"--yes", "--relay", f.Host, "--to", t.TempDir(), wrong}, r.io); c != 1 || !strings.Contains(r.err.String(), "ask the sender to share again") {
		t.Fatalf("wrong code: %d %s", c, r.err)
	}
	if c := wait(t, sdone); c != 1 || !strings.Contains(s.err.String(), anonshare.ErrWrongGuess.Error()) {
		t.Fatalf("sender after a wrong guess: %d %s", c, s.err)
	}
	r2 := newTerm(t, "", false)
	if c := receiveCmd([]string{"--yes", "--relay", f.Host, "--to", t.TempDir(), code}, r2.io); c != 1 || !strings.Contains(r2.err.String(), anonshare.ErrUsedOrWrong.Error()) {
		t.Fatalf("right code after the burn: %d %s", c, r2.err)
	}
}

// TestSendRefusals: nothing to send, a missing path and a share over 5 GB
// (anonshare.DefaultLimits.Cap) are refused before any session opens, the
// last before any file is read, each naming the next step.
func TestSendRefusals(t *testing.T) {
	t.Parallel()
	f := newFakeRelay(t, anonshare.DefaultLimits)
	if MaxShare != 5_000_000_000 {
		t.Fatalf("MaxShare %d, want the relay's 5 GB", MaxShare)
	}
	big := filepath.Join(t.TempDir(), "big.bin")
	fh, err := os.Create(big)
	must(t, err)
	must(t, fh.Truncate(MaxShare+1)) // sparse: hashing it would take seconds
	must(t, fh.Close())
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 2, "name what to send: nfltr send <file|dir>"},
		{[]string{"--relay", f.Host, filepath.Join(t.TempDir(), "missing")}, 1, "nothing was shared: fix the path and run nfltr send again"},
		{[]string{"--relay", f.Host, "--relay-only", big}, 1, "big.bin is 5.1 GB; the relay carries at most 5 GB of a share, and with this device's address hidden nothing else can; nothing was shared: run nfltr send "},
	} {
		tm := newTerm(t, "", false)
		start := stalltest.Start(t)
		if got := sendCmd(c.args, tm.io); got != c.code || !strings.Contains(tm.err.String(), c.want) {
			t.Errorf("%v: %d %q, want %d %q", c.args, got, tm.err, c.code, c.want)
		}
		if d := start.Ran(); d > 2*time.Second {
			t.Errorf("%v: refused after %v: a file was read", c.args, d)
		}
	}
	// An app's entitlement (WithMaxShare) is the cap: the same file under
	// a larger one is not refused for its size, a small one refuses it.
	small := filepath.Join(t.TempDir(), "small.bin")
	must(t, os.WriteFile(small, make([]byte, 2000), 0o600))
	var tb ErrTooBig
	if _, err := Share(WithRelayOnly(WithMaxShare(tctx(t), 1000), true), f.Host, []string{small}); !errors.As(err, &tb) || tb.Max != 1000 {
		t.Fatalf("2 kB under a 1 kB cap: %v", err)
	}
	if MaxShareOf(WithMaxShare(tctx(t), 20e9)) != 20e9 || MaxShareOf(tctx(t)) != MaxShare {
		t.Fatal("MaxShareOf does not follow the context")
	}
	if n := f.RV.Len(); n != 0 {
		t.Fatalf("a refused send opened %d sessions", n)
	}
}

// TestSendInterrupted: Ctrl-C before a claim cancels the session: the code
// is refused afterwards. cancelWait is raised: the relay answering, not
// its speed, is under test (under parallel race stress the END took over
// 500 ms; TestCtrlCRelayBlackholed checks the bound).
func TestSendInterrupted(t *testing.T) {
	t.Parallel()
	tenv(t).cancelWait = 10 * time.Second
	f := newFakeRelay(t, anonshare.DefaultLimits)
	s, code, _, sdone := startSend(t, []string{"--relay", f.Host, tree(t)}, false)
	s.cancel()
	if c := wait(t, sdone); c != 1 || !strings.Contains(s.err.String(), "cancelled; nothing was sent and the code no longer works") {
		t.Fatalf("interrupted send: %d %s", c, s.err)
	}
	r := newTerm(t, "", false)
	if c := receiveCmd([]string{"--yes", "--relay", f.Host, "--to", t.TempDir(), code}, r.io); c != 1 {
		t.Fatalf("code after the sender's Ctrl-C: %d %s", c, r.out)
	}
}

// TestRelayBudgetNamesWait: the relay's per-network refusal reaches the
// user as the relay's sentence (the wait and the next step); one share is
// one session, with a terminal too.
func TestRelayBudgetNamesWait(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.PerHour = 1
	f := newFakeRelay(t, lim)
	first, _, _, done := startSend(t, []string{"--relay", f.Host, tree(t)}, true)
	tm := newTerm(t, "", true)
	if c := sendCmd([]string{"--relay", f.Host, tree(t)}, tm.io); c != 1 || !strings.Contains(tm.err.String(), "wait 60 minutes, then share again") {
		t.Fatalf("over budget: %d %s", c, tm.err)
	}
	first.cancel()
	wait(t, done)
}

// TestSendDeclaresSize: nfltr send opens with the share's size, and the
// relay's refusal of that size (its own cap) reaches the user before any
// session opens.
func TestSendDeclaresSize(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.Cap = 1000
	f := newFakeRelay(t, lim)
	var declared []int64
	f.Opened = func(n int64) { declared = append(declared, n) }
	big := filepath.Join(t.TempDir(), "big.bin")
	must(t, os.WriteFile(big, make([]byte, 2000), 0o600))
	tm := newTerm(t, "", false)
	if c := sendCmd([]string{"--relay", f.Host, big}, tm.io); c != 1 || !strings.Contains(tm.err.String(), "a share without an account carries at most 1 kB through the relay, and this one is 2 kB; nothing was sent: send it in parts of at most 1 kB") {
		t.Fatalf("over the relay's cap: %d %s", c, tm.err)
	}
	if len(declared) != 1 || declared[0] != 2000 || f.RV.Len() != 0 {
		t.Fatalf("declared %v, %d sessions open; want [2000], 0", declared, f.RV.Len())
	}
}

// TestSendSpentOffersNew: a declined share's code is spent; on a terminal
// the sender is asked once and a yes shares again with a new code, which
// works; a no names the command for later.
func TestSendSpentOffersNew(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := simRelay(t, "r1.sim", anonshare.DefaultLimits, nil)
		src := tree(t)
		tm := newTerm(t, "y\nn\n", true)
		done := make(chan int, 1)
		go func() { done <- sendCmd([]string{"--relay", f.Host, src}, tm.io) }()
		codes := func() []string {
			var cs []string
			for _, m := range codeRE.FindAllStringSubmatch(tm.out.String(), -1) {
				cs = append(cs, m[1])
			}
			return cs
		}
		next := func(n int) string {
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
				if cs := codes(); len(cs) >= n {
					return cs[n-1]
				}
			}
			t.Fatalf("no code %d: %s%s", n, tm.out, tm.err)
			return ""
		}
		first := next(1)
		r := newTerm(t, "n\n", true)
		if c := receiveCmd([]string{"--relay", f.Host, "--to", t.TempDir(), first}, r.io); c != 1 {
			t.Fatalf("decline: %d %s", c, r.err)
		}
		second := next(2)
		if second == first || !strings.Contains(tm.out.String(), "This code is spent. Share again with a new code? [y/N]") {
			t.Fatalf("no new code offered: %s", tm.out)
		}
		r2 := newTerm(t, "n\n", true)
		if c := receiveCmd([]string{"--relay", f.Host, "--to", t.TempDir(), second}, r2.io); c != 1 {
			t.Fatalf("second decline: %d %s", c, r2.err)
		}
		if c := wait(t, done); c != 1 || !strings.Contains(tm.out.String(), "Not shared again. For a new code later: nfltr send "+src+" --relay "+f.Host) {
			t.Fatalf("after no: %d %s%s", c, tm.out, tm.err)
		}
		r3 := newTerm(t, "", false)
		if c := receiveCmd([]string{"--yes", "--relay", f.Host, "--to", t.TempDir(), first}, r3.io); c != 1 || !strings.Contains(r3.err.String(), anonshare.ErrUsedOrWrong.Error()) {
			t.Fatalf("the spent code: %d %s", c, r3.err)
		}
	})
}

// TestParseTargetRelays: a code's number is kept whole for
// the relay list (Claim splits it); the link host is never dialed; the
// old two-number form and a code without a relay are refused before any
// claim.
func TestParseTargetRelays(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"22503-orbit-velvet-canyon", "https://ferry.nfltr.xyz/s#22503-orbit-velvet-canyon", "22503 orbit velvet canyon"} {
		tg, err := ParseTarget("", in)
		if err != nil || tg.host != "" || tg.number != "22503" {
			t.Errorf("%s: %q %q %v, want number 22503", in, tg.host, tg.number, err)
		}
	}
	for _, bad := range []string{"3-225-orbit-velvet-canyon", "7-orbit-velvet-canyon"} {
		if _, err := ParseTarget("", bad); err == nil || !strings.Contains(err.Error(), "22503-memory-toast-beyond") {
			t.Errorf("%s: %v, want the refusal showing a code's shape", bad, err)
		}
	}
	l := relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(time.Hour), CodeRelayDigits: 2, Relays: []relaylist.Relay{
		{ID: 3, URL: "https://r3.example", Region: "de", Weight: 1}}}
	t.Cleanup(tenv(t).useList(l))
	if h, err := resolveHops(tctx(t), "22503", ""); err != nil || len(h) != 1 || h[0] != (hop{"r3.example", 225, anonshare.At{Relay: 3, Digits: 2}}) {
		t.Errorf("resolveHops(22503) = %v %v, want r3.example channel 225", h, err)
	}
	if h, err := resolveHops(tctx(t), "22503", "lab.example:8443"); err != nil || len(h) != 1 || h[0] != (hop{"lab.example:8443", 225, anonshare.At{Relay: 3, Digits: 2}}) {
		t.Errorf("resolveHops(22503, --relay) = %v %v, want the lab relay, channel 225", h, err)
	}
	var unknown ErrUnknownRelay
	if _, err := resolveHops(tctx(t), "22542", ""); !errors.As(err, &unknown) {
		t.Errorf("resolveHops(22542): %v, want ErrUnknownRelay", err)
	}
	// 99 at two digits is the relay the sender is configured with: with no
	// --relay the refusal names the flag; with one, the
	// claim goes there naming the reserved id.
	var configured ErrConfiguredRelay
	_, err := resolveHops(tctx(t), "22599", "")
	if !errors.As(err, &configured) || !strings.Contains(recvErr(tctx(t), err, false).Error(), "run nfltr receive --relay <the sender's relay> with the same code") {
		t.Errorf("resolveHops(22599) with no relay: %v, want ErrConfiguredRelay naming --relay", err)
	}
	if h, err := resolveHops(tctx(t), "22599", "lab.example:8443"); err != nil || len(h) != 1 || h[0] != (hop{"lab.example:8443", 225, anonshare.At{Relay: 99, Digits: 2}}) {
		t.Errorf("resolveHops(22599, --relay) = %v %v, want the lab relay, channel 225, relay 99", h, err)
	}
}
