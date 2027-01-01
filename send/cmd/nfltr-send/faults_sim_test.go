// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2" // nosemgrep: math-random-used -- a seeded fault schedule a test replays, not a secret
	"net"
	"net/http"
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

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/nfltr/send/xfer"
	qsim "github.com/nfltr/quic-go/testutils/simnet"
	"github.com/spf13/viper"
)

// TestSimSendFaults is serve and receive when what the sender offers is
// at fault: names no manifest can carry, a file changed while it is sent,
// odd names, empty files. Each cell is a transfer on the direct path,
// through one relay, or through two replicas (chained), in a bubble.
//
// A cell ends in one of three ways. Refused: the sender offers nothing,
// and names the file and the fix (fault.refused). Lands: the receiver's
// tree is the sender's, name for name and byte for byte. Fails: the
// receive exits non-zero, no offered name is in its directory, and its
// message names the cause (fault.says); then, where the cell says so, a
// second receive lands.
//
// SENDFAULTS_SEED and SENDFAULTS_SEEDS pick the seeds.
func TestSimSendFaults(t *testing.T) {
	//serial: sets the relay's process-wide keys (viper), which a test beside it reads; its cells run in parallel
	seed, err := strconv.ParseUint(os.Getenv("SENDFAULTS_SEED"), 10, 64)
	if err != nil {
		seed = 1
	}
	n, err := strconv.ParseUint(os.Getenv("SENDFAULTS_SEEDS"), 10, 64)
	if err != nil {
		n = 1
	}
	viper.Set("nf1.enabled", true)
	viper.Set("nf1.hosts", []string{"relay.test"})
	viper.Set("nf1.anon.enabled", true)
	for _, p := range []string{nf1Direct, nf1Relayed, nf1Chained} {
		for _, f := range faults {
			t.Run(p+"/"+f.name, func(t *testing.T) {
				t.Parallel()
				if runtime.GOOS == "darwin" && strings.HasPrefix(f.name, "names-not-utf8") {
					t.Skip("macOS refuses a file name that is not UTF-8, so no share holds one")
				}
				for s := seed; s < seed+n; s++ {
					t.Run(strconv.FormatUint(s, 10), func(t *testing.T) {
						t.Parallel()
						synctest.Test(t, func(t *testing.T) {
							defer time.Sleep(nf1Linger)
							l := newFaultLab(t, s, p, f)
							l.run()
						})
					})
				}
			})
		}
	}
}

// fault is one row.
type fault struct {
	name string
	src  func(l *faultLab, dir string)
	hit  func(l *faultLab) // before the sender reads big.bin's second half (nil: none)
	// fails: the first receive must fail, its message holding one of says.
	fails bool
	says  []string
	// dies: the sender ends too, its message naming the file.
	dies bool
	// again: after a failed receive, readies the second, which must land.
	again func(l *faultLab)
	// refused: the sender refuses the offer, its message holding each.
	refused []string
}

var faults = []fault{
	{name: "source-rewritten", hit: func(l *faultLab) { l.rewrite(false) }, fails: true, says: []string{`big/big.bin\" changed`}, dies: true, again: (*faultLab).newSender},
	{name: "source-rewritten-same-mtime", hit: func(l *faultLab) { l.rewrite(true) }, fails: true, says: []string{"not the offered bytes; the file is not the one the sender offered any more: ask the sender to send it again"}, again: (*faultLab).newSender},
	{name: "source-truncated", hit: func(l *faultLab) { l.must(os.Truncate(l.big(), 1000)) }, fails: true, says: []string{`big/big.bin\" changed`}, dies: true, again: (*faultLab).newSender},
	{name: "source-grown", hit: (*faultLab).grow, fails: true, says: []string{`big/big.bin\" changed`}, dies: true, again: (*faultLab).newSender},
	{name: "source-deleted", hit: func(l *faultLab) { l.must(os.Remove(l.big())) }, fails: true, says: []string{`big/big.bin\" changed`}, dies: true},

	{name: "files-empty", src: func(l *faultLab, d string) {
		for i := range 20 {
			l.write(filepath.Join(d, fmt.Sprintf("e%d", i)), nil)
		}
		l.must(os.MkdirAll(filepath.Join(d, "none", "at", "all"), 0o755))
	}},
	{name: "names-odd-utf8", src: func(l *faultLab, d string) {
		for _, n := range []string{"new\nline", "tab\t", "quote\"'", " lead", "trail ", "dot.", "-rf", "%2e%2e", "e\u0301", "\u00e9", "\u202egnp.exe", "\U0001F600", "\x7f\x01", "<&>\u2028", "CON", strings.Repeat("n", 255)} {
			l.write(filepath.Join(d, n), []byte(n))
		}
	}},
	{name: "names-not-utf8", src: func(l *faultLab, d string) { l.write(filepath.Join(d, "caf\xe9.txt"), []byte("latin-1")) },
		refused: []string{`"big/caf\xe9.txt"`, "not UTF-8", "rename it"}},
	{name: "names-not-utf8-pair", src: func(l *faultLab, d string) {
		l.write(filepath.Join(d, "a\xe8"), []byte("one"))
		l.write(filepath.Join(d, "a\xe9"), []byte("two"))
	}, refused: []string{`"big/a\xe8"`, "not UTF-8", "rename it"}},
}

// faultLab is one cell's network and its two processes.
type faultLab struct {
	t    *testing.T
	p    string
	f    fault
	rng  *rand.Rand
	base context.Context
	nw   *memnettest.Net
	dn   *nf1Net
	legs *anonrelaytest.Lossy

	home, entry *relaycoretest.Relay
	hop         atomic.Int64

	root string // the source's parent
	src  string
	to   string // the receive's directory
	size int64
	snd  *proc
	got  atomic.Int64
	sent atomic.Int64 // read of big.bin by the sender, to send it
	once sync.Once

	newOffer bool // the second receive's offer is not the first's
}

// proc is one process: its network ends with it.
type proc struct {
	l      *faultLab
	out    *lockedBuf
	addr   string
	exit   chan int
	stop   context.CancelFunc
	read   func(int)
	served chan struct{}
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *lockedBuf) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func newFaultLab(t *testing.T, seed uint64, p string, f fault) *faultLab {
	l := &faultLab{t: t, p: p, f: f,
		rng: rand.New(rand.NewPCG(seed, 0xfa))} // #nosec G404 -- a seeded test schedule
	l.nw = memnettest.NewNet(seed)
	l.dn = &nf1Net{nodes: map[string]qsim.PacketReceiver{}, rng: rand.New(rand.NewPCG(seed, 0x47))} // #nosec G404 -- a seeded test schedule
	l.legs = anonrelaytest.NewLossy(seed, 0, 20*time.Millisecond)
	l.legs.SetRate(1 << 20)
	t.Cleanup(l.legs.Stop)
	rs := relaycoretest.NewSimReplicas(t, l.nw, func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := l.dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return counted{c, func(k int) { l.hop.Add(int64(k)) }}, nil
	}, "10.0.0.1", "10.0.0.2")
	l.entry, l.home = rs[0], rs[1]
	if p != nf1Chained {
		l.entry = l.home
	}
	base, cancel := context.WithTimeout(context.Background(), 30*24*time.Hour)
	t.Cleanup(cancel)
	l.base = base
	l.root = t.TempDir()
	l.src = filepath.Join(l.root, "big")
	l.must(os.Mkdir(l.src, 0o755))
	if f.src != nil {
		f.src(l, l.src)
	} else {
		l.write(l.big(), l.random(24<<20+l.rng.IntN(1<<20)))
		l.write(filepath.Join(l.src, "small"), []byte("small"))
	}
	l.to = t.TempDir()
	return l
}

func (l *faultLab) must(err error) {
	l.t.Helper()
	if err != nil {
		l.t.Fatal(err)
	}
}
func (l *faultLab) big() string { return filepath.Join(l.src, "big.bin") }
func (l *faultLab) write(name string, b []byte) {
	l.t.Helper()
	l.must(os.WriteFile(name, b, 0o644))
}
func (l *faultLab) random(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(l.rng.Uint32())
	}
	return b
}

// dial is every relay connection's: through legs.
func (l *faultLab) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return l.legs.HTTPClient(l.nw).Transport.(*http.Transport).DialContext(ctx, network, addr)
}

func (l *faultLab) newProc() *proc {
	return &proc{l: l, out: &lockedBuf{}, exit: make(chan int, 1), served: make(chan struct{})}
}

func (p *proc) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := p.l.dial(ctx, network, addr)
	if err != nil || p.read == nil {
		return c, err
	}
	return counted{c, p.read}, nil
}

func (p *proc) listen() net.PacketConn {
	return p.l.dn.listen(p.read == nil, p.read, new(atomic.Bool))()
}

// source is the offer. One with a fault to hit reads big.bin through
// hitFile.
func (l *faultLab) source() (*xfer.Source, error) {
	if l.f.hit == nil {
		return xfer.NewSource([]string{l.src})
	}
	return xfer.NewSourceFiles([]xfer.Item{
		{Path: "big", Mode: 0o755},
		{Path: "big/big.bin", Mode: 0o644, File: hitFile{xfer.PathFile(l.big()), l}},
		{Path: "big/small", Mode: 0o644, File: xfer.PathFile(filepath.Join(l.src, "small"))},
	}, "")
}

// hitFile is big.bin, which the fault hits as the sender is about to read
// past half of it: the sender's own place in the file, not the receiver's,
// which a window behind may be the whole file behind.
type hitFile struct {
	xfer.PathFile
	l *faultLab
}

func (f hitFile) Open() (xfer.FileReader, error) {
	r, err := os.Open(string(f.PathFile))
	if err != nil {
		return nil, err
	}
	return hitReader{r, f.l}, nil
}

type hitReader struct {
	*os.File // its Stat too, as a file on disk has
	l        *faultLab
}

func (r hitReader) ReadAt(b []byte, off int64) (int, error) {
	// not while the offer is hashed: nothing is served yet
	if r.l.snd != nil && r.l.sent.Add(int64(len(b))) > r.l.size/2 {
		r.l.once.Do(func() { r.l.f.hit(r.l) })
	}
	return r.File.ReadAt(b, off)
}

func (l *faultLab) serve() {
	s, err := l.source()
	l.must(err)
	_, l.size = s.Files()
	p := l.newProc()
	l.snd = p
	ctx, cancel := context.WithCancel(l.base)
	p.stop = cancel
	cfg := nfnet.Config{Relay: "relay.test", AgentRelay: l.home.GRPC, Plaintext: true, Token: l.home.Key}
	mode := nfnet.DirectOff
	if l.p == nf1Direct {
		cfg.Token, mode = "", nfnet.DirectOn
	}
	pr, pw := io.Pipe()
	go func() {
		defer close(p.served)
		p.exit <- serve(agenttest.WithDirectNet(agenttest.WithDialRelay(ctx, p.dial), p.listen), cfg, mode, nil, s, true, "", pw, p.out)
		_ = pw.Close()
	}()
	l.t.Cleanup(func() { cancel(); <-p.served })
	p.addr, err = readLine(pr)
	if err != nil {
		l.t.Fatalf("no address: %s", p.out)
	}
	go func() { _, _ = io.Copy(io.Discard, pr) }()
}

func (l *faultLab) receive(count func(int)) (int, string, time.Duration) {
	p := l.newProc()
	p.read = count
	ctx, cancel := context.WithCancel(l.base)
	p.stop = cancel
	defer cancel()
	tg, err := nfnet.ParseTarget(l.snd.addr)
	l.must(err)
	cfg := nfnet.Config{Relay: tg.Address.Relay, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		return p.dial(ctx, "tcp", l.entry.Proxy)
	}}
	mode := nfnet.DirectOff
	if l.p == nf1Direct {
		mode = nfnet.DirectOn
	}
	t0 := time.Now()
	code := receiveTo(agenttest.WithDirectNet(ctx, p.listen), p.out, cfg, tg, mode, l.to, nf1Tries, 4, true, 0)
	return code, p.out.String(), time.Since(t0)
}

func (l *faultLab) run() {
	t := l.t
	if l.f.refused != nil {
		_, err := xfer.NewSource([]string{l.src})
		if err == nil {
			t.Fatal("FAIL the sender offers a name the receiver cannot be told")
		}
		for _, s := range l.f.refused {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("FAIL the refusal does not say %q: %v", s, err)
			}
		}
		return
	}
	l.serve()
	want := l.tree(l.src)
	code, out, took := l.receive(func(k int) { l.got.Add(int64(k)) })
	if l.f.hit != nil && l.sent.Load() <= l.size/2 {
		t.Fatalf("the fault never hit (%d of %d bytes): exit %d %s", l.sent.Load(), l.size, code, out)
	}
	last := func(s string) string {
		ls := strings.Split(strings.TrimSpace(s), "\n")
		return ls[len(ls)-1]
	}
	t.Logf("RECEIVE exit %d after %v (%d bytes read, %d offered)\n%s\nSENDER\n%s", code, took.Round(time.Millisecond), l.got.Load(), l.size, tailLines(out, 14), tailLines(l.snd.out.String(), 14))
	if l.p == nf1Chained && l.size > 1<<20 && l.hop.Load() == 0 {
		t.Fatal("nothing crossed the replica link")
	}
	if !l.f.fails {
		if code != 0 {
			t.Fatalf("FAIL receive exit %d: %s", code, last(out))
		}
		l.lands(want)
		l.ends()
		return
	}
	if code == 0 {
		if d := l.diff(want); d != "" {
			t.Fatalf("FAIL receive exit 0 with a tree that is not the offered one: %s", d)
		}
		t.Fatal("FAIL receive exit 0: the fault did not stop it")
	}
	for _, e := range l.entries() {
		if !strings.HasPrefix(e, xfer.StagePrefix) {
			t.Errorf("FAIL %q is in the receiving directory after a failed receive", e)
		}
	}
	if len(l.f.says) > 0 && !slices.ContainsFunc(l.f.says, func(s string) bool { return strings.Contains(out, s) }) {
		t.Errorf("FAIL the receive's message does not name the cause (want one of %q): %s", l.f.says, last(out))
	}
	if l.f.dies {
		ctx, cancel := context.WithTimeout(l.base, time.Minute)
		defer cancel()
		select {
		case c := <-l.snd.exit:
			if c != 6 || !strings.Contains(l.snd.out.String(), "nfltr-send: big/big.bin changed since it was offered: send it again") {
				t.Errorf("FAIL the sender's exit %d, want 6 and the file named: %s", c, l.snd.out)
			}
		case <-ctx.Done():
			t.Errorf("FAIL the sender still serves the changed offer: %s", l.snd.out)
		}
	}
	if l.f.again == nil {
		return
	}
	l.f.again(l)
	was := want
	want = l.tree(l.src)
	l.newOffer = !maps.Equal(was, want)
	var second atomic.Int64
	code, out, took = l.receive(func(k int) { second.Add(int64(k)) })
	t.Logf("SECOND RECEIVE exit %d after %v (%d bytes read)\n%s", code, took.Round(time.Millisecond), second.Load(), tailLines(out, 8))
	if code != 0 {
		t.Fatalf("FAIL second receive exit %d: %s", code, last(out))
	}
	l.lands(want)
	l.ends()
}

func tailLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(ls[max(0, len(ls)-n):], "\n")
}

// ends: the --once sender exits 0, and names the path the receiver does.
func (l *faultLab) ends() {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(l.base, 10*time.Minute)
	defer cancel()
	select {
	case c := <-l.snd.exit:
		if c != 0 {
			l.t.Errorf("FAIL the sender's exit %d: %s", c, l.snd.out)
		}
		path := "relayed"
		if l.p == nf1Direct {
			path = nf1Direct
		}
		if out := l.snd.out.String(); !strings.Contains(out, "MB/s), path "+path+"\n") {
			l.t.Errorf("FAIL the sender does not say path %s: %s", path, out)
		}
	case <-ctx.Done():
		l.t.Errorf("FAIL the --once sender still serves 10 min after the receive landed: %s", l.snd.out)
	}
}

func (l *faultLab) entries() (out []string) {
	es, err := os.ReadDir(l.to)
	l.must(err)
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func (l *faultLab) lands(want map[string]string) {
	l.t.Helper()
	if d := l.diff(want); d != "" {
		l.t.Fatalf("FAIL the received tree is not the sent one: %s", d)
	}
	for _, e := range l.entries() {
		if l.newOffer && strings.HasPrefix(e, xfer.StagePrefix) {
			continue // the changed offer's own stage stays StageLife
		}
		if e != "big" {
			l.t.Errorf("FAIL %q is left in the receiving directory", e)
		}
	}
}

// tree is every name under dir with its file's SHA-256 ("dir": a
// directory).
func (l *faultLab) tree(dir string) map[string]string {
	out := map[string]string{}
	l.must(filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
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

func (l *faultLab) diff(want map[string]string) string {
	if _, err := os.Stat(filepath.Join(l.to, "big")); err != nil {
		return err.Error()
	}
	got := l.tree(filepath.Join(l.to, "big"))
	var ds []string
	for n, h := range want {
		if got[n] != h {
			ds = append(ds, fmt.Sprintf("%q: got %q, want %q", n, got[n], h))
		}
	}
	for n := range got {
		if want[n] == "" {
			ds = append(ds, fmt.Sprintf("%q is not in the source", n))
		}
	}
	slices.Sort(ds)
	return strings.Join(ds[:min(len(ds), 5)], "; ")
}

// The faults.

// newSender serves the same source again, on a new address.
func (l *faultLab) newSender() {
	l.snd.stop()
	<-l.snd.served
	l.serve()
}

func (l *faultLab) rewrite(sameTime bool) {
	fi, err := os.Stat(l.big())
	l.must(err)
	f, err := os.OpenFile(l.big(), os.O_WRONLY, 0)
	l.must(err)
	b := make([]byte, fi.Size())
	for i := range b {
		b[i] = byte(i)
	}
	_, err = f.Write(b)
	l.must(err)
	l.must(f.Close())
	at := fi.ModTime()
	if !sameTime {
		at = at.Add(time.Second)
	}
	l.must(os.Chtimes(l.big(), at, at))
}

func (l *faultLab) grow() {
	f, err := os.OpenFile(l.big(), os.O_WRONLY|os.O_APPEND, 0)
	l.must(err)
	_, err = f.WriteString("more")
	l.must(err)
	l.must(f.Close())
}
