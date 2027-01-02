// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2" // nosemgrep: math-random-used -- a seeded fault schedule a test replays, not a secret
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/send/xfer"
)

// TestShareFaults is a share under the faults its other tests have none
// of, on a direct path, through one relay and through two (chained): each
// party is a process of its own (its env, its connections), so one can
// die or lose its network alone.
//
// Whatever the fault, the two ends agree: when Run says the files arrived
// they are in the receiver's directory, byte for byte; when Accept fails no
// offered name is there. A cell that lands has both; one that fails names
// the cause at the receiver (says) and, where it says so, the same files
// shared again land. A fault after the receiver's OK (told) never takes
// the files: the receiver keeps what it committed, and the sender says
// sent, or ErrUnconfirmed when the receiver's answer that it kept did not
// reach it (a killed sender says nothing).
//
// A name the manifest cannot carry never gets a code (refused).
//
// SHAREFAULTS_SEED, SHAREFAULTS_SEEDS: the seeds. SHAREFAULTS_SMALLFS: an
// empty directory on a file system of 8 MiB.
func TestShareFaults(t *testing.T) {
	t.Parallel()
	seed, err := strconv.ParseUint(os.Getenv("SHAREFAULTS_SEED"), 10, 64)
	if err != nil {
		seed = 1
	}
	n, err := strconv.ParseUint(os.Getenv("SHAREFAULTS_SEEDS"), 10, 64)
	if err != nil {
		n = 1
	}
	for _, p := range []string{"direct", "relayed", "chained"} {
		for _, f := range shareFaults {
			t.Run(p+"/"+f.name, func(t *testing.T) {
				t.Parallel()
				if runtime.GOOS == "darwin" && strings.HasPrefix(f.name, "names-not-utf8") {
					t.Skip("macOS refuses a file name that is not UTF-8, so no share holds one")
				}
				for s := seed; s < seed+n; s++ {
					t.Run(strconv.FormatUint(s, 10), func(t *testing.T) {
						t.Parallel()
						synctest.Test(t, func(t *testing.T) {
							defer func() { // the reset sessions' ends linger
								w, done := context.WithTimeout(context.Background(), 11*time.Minute)
								defer done()
								<-w.Done()
							}()
							newShareFaultLab(t, s, p, f).run()
						})
					})
				}
			})
		}
	}
}

type shareFault struct {
	name  string
	src   func(l *shareFaultLab, dir string)
	hit   func(l *shareFaultLab) // at 1/part of the bytes received
	part  int64                  // 0: 2
	told  func(l *shareFaultLab) // once the sender read the receiver's OK
	dead  bool                   // told killed the sender: its error is its death's
	fails bool
	says  []string // the receiver's error holds one (nil: any)
	tells []string // the sender's error holds one (nil: any)
	again func(l *shareFaultLab)
	small bool
	size  int // of big.bin (0: 12 MiB)
	// refused: Share refuses, its message holding each.
	refused []string
}

var shareFaults = []shareFault{
	{name: "sender-killed", hit: func(l *shareFaultLab) { l.s.kill() }, fails: true, says: []string{"left", "lost", "gone"}, again: func(*shareFaultLab) {}},
	{name: "receiver-killed", hit: func(l *shareFaultLab) { l.snapshot(); l.r.kill() }, fails: true, tells: []string{"left", "lost", "gone"}, again: (*shareFaultLab).restore},

	{name: "receiver-disk-full", small: true, src: manyShareFiles, part: 4, hit: (*shareFaultLab).fill, fails: true, says: []string{"space"}, tells: []string{"space", "receiver"}, again: func(l *shareFaultLab) { must(l.t, os.Remove(filepath.Join(l.to, "filler"))) }},

	{name: "source-rewritten", size: changedSize, part: 12, hit: (*shareFaultLab).touch, fails: true, says: []string{`"photos/big.bin" changed`}, tells: []string{"photos/big.bin changed"}, again: func(*shareFaultLab) {}},
	{name: "source-deleted", size: changedSize, part: 12, hit: func(l *shareFaultLab) { must(l.t, os.Remove(l.big())) }, fails: true, says: []string{`"photos/big.bin" changed`}, tells: []string{"photos/big.bin changed"}},

	{name: "receivers-network-lost-30s", hit: func(l *shareFaultLab) { l.r.freeze(30 * time.Second) }},
	{name: "clock-jump-1h", hit: func(l *shareFaultLab) { l.s.freeze(time.Hour); l.r.freeze(time.Hour) }, fails: true, again: func(l *shareFaultLab) {
		time.Sleep(time.Until(l.hitAt.Add(time.Hour + time.Second))) //realclock: the bubble's clock
	}},

	{name: "receivers-network-lost-at-the-end-10s", told: func(l *shareFaultLab) { l.r.freeze(10 * time.Second) }},
	{name: "receivers-network-lost-at-the-end-30s", told: func(l *shareFaultLab) { l.r.freeze(30 * time.Second) }},
	{name: "receivers-network-lost-at-the-end-60s", told: func(l *shareFaultLab) { l.r.freeze(60 * time.Second) }},
	{name: "receivers-network-lost-at-the-end-90s", told: func(l *shareFaultLab) { l.r.freeze(90 * time.Second) }},
	{name: "receivers-network-lost-at-the-end-5m", told: func(l *shareFaultLab) { l.r.freeze(5 * time.Minute) }},
	{name: "sender-killed-at-the-end", told: func(l *shareFaultLab) { l.s.kill() }, dead: true},

	{name: "files-empty", src: func(l *shareFaultLab, d string) {
		for i := range 20 {
			must(l.t, os.WriteFile(filepath.Join(d, fmt.Sprintf("e%d", i)), nil, 0o644))
		}
		must(l.t, os.MkdirAll(filepath.Join(d, "none", "at", "all"), 0o755))
	}},
	{name: "files-10k", src: func(l *shareFaultLab, d string) {
		for i := range 10000 {
			sub := filepath.Join(d, strconv.Itoa(i%100))
			if i < 100 {
				must(l.t, os.Mkdir(sub, 0o755))
			}
			must(l.t, os.WriteFile(filepath.Join(sub, strconv.Itoa(i)), []byte(strings.Repeat("x", i%300)), 0o644))
		}
	}},
	{name: "names-odd-utf8", src: func(l *shareFaultLab, d string) {
		for _, n := range []string{"new\nline", "tab\t", "quote\"'", " lead", "trail ", "dot.", "-rf", "%2e%2e", "e\u0301", "\u00e9", "\u202egnp.exe", "\U0001F600", "\x7f\x01", "<&>\u2028", "CON", strings.Repeat("n", 255)} {
			must(l.t, os.WriteFile(filepath.Join(d, n), []byte(n), 0o644))
		}
	}},
	{name: "names-not-utf8", src: func(l *shareFaultLab, d string) {
		must(l.t, os.WriteFile(filepath.Join(d, "caf\xe9.txt"), []byte("latin-1"), 0o644))
	}, refused: []string{`"photos/caf\xe9.txt"`, "not UTF-8", "rename it"}},
}

func manyShareFiles(l *shareFaultLab, d string) {
	for i := range 60 {
		must(l.t, os.WriteFile(filepath.Join(d, fmt.Sprintf("m%02d", i)), l.random(100<<10), 0o644))
	}
}

// shareFaultLab is one cell.
type shareFaultLab struct {
	t      *testing.T
	p      string
	f      shareFault
	rng    *rand.Rand
	direct *anonrelaytest.LossRouter
	s, r   *sharePart
	src    string
	to     string
	saved  string
	hitAt  time.Time

	newParts func() // both parties started again
}

// sharePart is one party's process: its env and all its connections.
type sharePart struct {
	l    *shareFaultLab
	ctx  context.Context
	stop context.CancelFunc
	legs *anonrelaytest.Lossy // every connection of its
	dead atomic.Bool
	mu   sync.Mutex
	pcs  []net.PacketConn
}

func (p *sharePart) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if p.dead.Load() {
		return nil, fmt.Errorf("this process is dead")
	}
	return p.legs.HTTPClient(simNet(p.l.t)).Transport.(*http.Transport).DialContext(ctx, network, addr)
}

// kill ends the process as SIGKILL does: its host resets its connections,
// what is still queued on them lost (a Close would deliver it: the rest of
// the file, which the sender wrote seconds before it reaches the relay).
func (p *sharePart) kill() {
	p.dead.Store(true)
	p.legs.Cut()
	p.mu.Lock()
	pcs := p.pcs
	p.mu.Unlock()
	for _, pc := range pcs {
		_ = pc.Close()
	}
	p.stop()
}

// freeze stops p's network for d (its Wi-Fi went away); the direct path
// goes with it.
func (p *sharePart) freeze(d time.Duration) {
	p.legs.Blackout(d)
	p.l.direct.SetLoss(1)
	time.AfterFunc(d, func() { p.l.direct.SetLoss(0) })
}

func newShareFaultLab(t *testing.T, seed uint64, p string, f shareFault) *shareFaultLab {
	small := os.Getenv("SHAREFAULTS_SMALLFS")
	if f.small && small == "" {
		t.Skip("SHAREFAULTS_SMALLFS is not set")
	}
	l := &shareFaultLab{t: t, p: p, f: f, rng: rand.New(rand.NewPCG(seed, 0xfb))} // #nosec G404 -- a seeded test schedule
	n := simNet(t)
	l.direct = anonrelaytest.NewLossRouter(seed, 0, 20*time.Millisecond)
	l.direct.SetRate(4<<20, 0)
	n.Router = l.direct
	newNF1Lab(t) // the share relay, in tenv's env
	te := tenv(t)
	rs := relaycoretest.NewSimReplicas(t, n, nil, "10.0.1.1", "10.0.1.2")
	home, entry := rs[0], rs[0]
	if p == "chained" {
		entry = rs[1]
	}
	part := func(i uint64, at netip.Addr) *sharePart {
		p := &sharePart{l: l, legs: anonrelaytest.NewLossy(seed+i, 0, 10*time.Millisecond)}
		p.legs.SetRate(1 << 20)
		t.Cleanup(p.legs.Stop)
		e := newEnv()
		e.relays, e.plans, e.relayScheme, e.carrierDial = te.relays, te.plans, te.relayScheme, te.carrierDial
		e.trust.Store(&relayTrust{http: &http.Client{Transport: &http.Transport{DialContext: p.dial, DialTLSContext: p.dial, DisableKeepAlives: true}}})
		e.nf1Relay = func(string) nfnet.Config {
			return nfnet.Config{Relay: simNF1Host, AgentRelay: home.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
				return p.dial(ctx, "tcp", entry.Proxy)
			}}
		}
		off := nfnet.DirectOff
		if e.nf1Direct = &off; l.p == "direct" {
			e.nf1Direct = nil
		}
		e.dev.SetAddrs([]netip.Addr{at})
		listen := func() net.PacketConn {
			pc := n.ListenUDPAt(udpAt(at))
			p.mu.Lock()
			p.pcs = append(p.pcs, pc)
			p.mu.Unlock()
			return pc
		}
		e.nf1Agent = func(ctx context.Context) context.Context {
			ctx = agenttest.WithFailingInterfaces(agenttest.WithDialRelay(ctx, p.dial))
			return agent.WithDeviceNet(agenttest.WithDirectNet(ctx, listen), e.dev)
		}
		ctx, cancel := context.WithCancel(withEnv(context.Background(), e))
		p.ctx, p.stop = agenttest.WithFailingInterfaces(agenttest.WithDirectNet(ctx, listen)), cancel
		t.Cleanup(cancel)
		return p
	}
	k := byte(1)
	l.s, l.r = part(10, netip.AddrFrom4([4]byte{198, 51, 100, k})), part(20, netip.AddrFrom4([4]byte{198, 51, 100, k + 1}))
	l.newParts = func() {
		k += 2
		l.s, l.r = part(uint64(k)*10, netip.AddrFrom4([4]byte{198, 51, 100, k})), part(uint64(k)*20, netip.AddrFrom4([4]byte{198, 51, 100, k + 1}))
	}
	l.src = filepath.Join(t.TempDir(), "photos")
	must(t, os.Mkdir(l.src, 0o755))
	if f.src != nil {
		f.src(l, l.src)
	} else {
		must(t, os.WriteFile(l.big(), l.random(l.bigSize()), 0o644))
		must(t, os.WriteFile(filepath.Join(l.src, "small"), []byte("small"), 0o644))
	}
	l.to = t.TempDir()
	if f.small {
		d, err := os.MkdirTemp(small, "to")
		must(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(d) })
		l.to = d
	}
	return l
}

func (l *shareFaultLab) big() string { return filepath.Join(l.src, "big.bin") }

func (l *shareFaultLab) bigSize() int { return max(l.f.size, 12<<20) }

// changedSize: a changed source is caught while the sender still reads it,
// so its file is more than a path holds in flight.
const changedSize = 96 << 20

// touch rewrites big.bin with other bytes, at another time.
func (l *shareFaultLab) touch() {
	must(l.t, os.WriteFile(l.big(), l.random(l.bigSize()), 0o644))
	at := time.Now().Add(time.Second)
	must(l.t, os.Chtimes(l.big(), at, at))
}

func (l *shareFaultLab) random(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(l.rng.Uint32())
	}
	return b
}

// share shares src and receives it into to; the ends' errors.
func (l *shareFaultLab) share(faulted bool) (serr, rerr error) {
	t := l.t
	s, r := l.s, l.r
	o, err := Share(s.ctx, "", []string{l.src})
	must(t, err)
	done := make(chan error, 1)
	var shown atomic.Int64
	told := make(chan struct{})
	var toldOnce, hitOnce sync.Once
	go func() {
		_, err := o.Run(s.ctx, nil, func(n int64) {
			if shown.Add(n) == o.Offer.Bytes { // only with the receiver's OK
				toldOnce.Do(func() { close(told) })
			}
		})
		done <- err
	}()
	hit := make(chan struct{})
	over := make(chan struct{})
	fault := make(chan bool, 1)
	go func() { // never from xfer's callbacks: it calls them under a mutex
		at, f := hit, l.f.hit
		if l.f.told != nil {
			at, f = told, l.f.told
		}
		select {
		case <-at:
			l.hitAt = time.Now()
			f(l)
			fault <- true
		case <-over:
			fault <- false
		}
	}()
	tg, err := ParseTarget("", o.Code)
	must(t, err)
	in, err := Claim(r.ctx, tg)
	must(t, err)
	part := max(l.f.part, 2)
	t0 := time.Now()
	res, rerr := in.Accept(r.ctx, l.to, func(n int64) {
		if faulted && l.f.hit != nil && part*n > o.Offer.Bytes {
			hitOnce.Do(func() { close(hit) })
		}
	})
	rtook := time.Since(t0)
	serr = <-done
	close(over)
	was := <-fault
	t.Logf("RECEIVER after %v: %+v, %v\nSENDER after %v: %v\nin the directory: %q", rtook.Round(time.Millisecond), res, rerr, time.Since(t0).Round(time.Millisecond), serr, l.entries())
	if faulted && (l.f.hit != nil || l.f.told != nil) && !was {
		t.Fatal("the fault never hit")
	}
	return serr, rerr
}

func (l *shareFaultLab) run() {
	t := l.t
	if l.f.refused != nil {
		o, err := Share(l.s.ctx, "", []string{l.src})
		if err == nil {
			o.Close()
			t.Fatal("FAIL the sender offers a name the receiver cannot be told")
		}
		for _, s := range l.f.refused {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("FAIL the refusal does not say %q: %v", s, err)
			}
		}
		return
	}
	want := shareTree(t, l.src)
	faulted := l.f.hit != nil || l.f.told != nil
	serr, rerr := l.share(faulted)
	landed := maps.Equal(want, shareTree(t, filepath.Join(l.to, "photos")))
	switch {
	case serr == nil && !landed:
		t.Errorf("FAIL the sender says the files arrived; the receiver has %q and says: %v", l.entries(), rerr)
	case rerr == nil && !landed:
		t.Errorf("FAIL the receiver says it has the files; its tree is not the offered one: %s", shareDiff(want, shareTree(t, filepath.Join(l.to, "photos"))))
	case serr != nil && rerr == nil && !(l.f.told != nil && (l.f.dead || errors.Is(serr, ErrUnconfirmed))):
		t.Errorf("FAIL the receiver has the files; the sender says: %v", serr)
	}
	if l.f.told != nil { // after the OK: committed, so kept
		if rerr != nil || !landed {
			t.Errorf("FAIL the receiver committed and does not keep the files: it has %q and says: %v (sender: %v)", l.entries(), rerr, serr)
		}
		return
	}
	if rerr != nil && slices.Contains(l.entries(), "photos") {
		t.Errorf("FAIL the receive failed (%v) and left photos in its directory", rerr)
	}
	if !l.f.fails {
		if serr != nil || rerr != nil {
			t.Errorf("FAIL want the share to land: receiver %v; sender %v", rerr, serr)
		}
		return
	}
	if rerr == nil {
		t.Fatal("FAIL the fault did not stop it")
	}
	names := func(err error, says []string) bool {
		return says == nil || err != nil && slices.ContainsFunc(says, func(s string) bool { return strings.Contains(err.Error(), s) })
	}
	if !names(rerr, l.f.says) {
		t.Errorf("FAIL the receiver is not told the cause (want one of %q): %v", l.f.says, rerr)
	}
	if !names(serr, l.f.tells) {
		t.Errorf("FAIL the sender is not told the cause (want one of %q): %v", l.f.tells, serr)
	}
	if l.f.again == nil {
		return
	}
	l.f.again(l)
	l.newParts()
	want = shareTree(t, l.src)
	serr, rerr = l.share(false)
	if serr != nil || rerr != nil {
		t.Fatalf("FAIL shared again: receiver %v; sender %v", rerr, serr)
	}
	if d := shareDiff(want, shareTree(t, filepath.Join(l.to, "photos"))); d != "" {
		t.Fatalf("FAIL shared again, the tree differs: %s", d)
	}
}

func (l *shareFaultLab) entries() (out []string) {
	es, _ := os.ReadDir(l.to)
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func (l *shareFaultLab) fill() {
	f, err := os.Create(filepath.Join(l.to, "filler"))
	must(l.t, err)
	for b := make([]byte, 4096); err == nil; {
		_, err = f.Write(b)
	}
	_ = f.Close()
}

// snapshot is what the receiver's death leaves on disk; restore puts it
// back (the dying Accept's own cleanup never ran).
func (l *shareFaultLab) snapshot() {
	l.saved = l.to + ".killed"
	must(l.t, os.CopyFS(l.saved, os.DirFS(l.to)))
}

func (l *shareFaultLab) restore() {
	must(l.t, os.RemoveAll(l.to))
	must(l.t, os.Rename(l.saved, l.to))
	if len(l.entries()) != 1 || !strings.HasPrefix(l.entries()[0], xfer.StagePrefix) {
		l.t.Errorf("FAIL the killed receiver left %q, want its stage only", l.entries())
	}
}

// shareTree is every name under dir with its file's SHA-256; nil: no dir.
func shareTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	if _, err := os.Stat(dir); err != nil {
		return nil
	}
	out := map[string]string{}
	must(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			out[rel] = "dir"
			return nil
		}
		b, err := os.ReadFile(p) // #nosec G304 -- the test's own directory
		s := sha256.Sum256(b)
		out[rel] = hex.EncodeToString(s[:])
		return err
	}))
	return out
}

func shareDiff(want, got map[string]string) string {
	var ds []string
	for n, h := range want {
		if got[n] != h {
			ds = append(ds, fmt.Sprintf("%q: got %q, want %q", n, got[n], h))
		}
	}
	for n := range got {
		if want[n] == "" {
			ds = append(ds, fmt.Sprintf("%q was not offered", n))
		}
	}
	slices.Sort(ds)
	return strings.Join(ds[:min(len(ds), 4)], "; ")
}
