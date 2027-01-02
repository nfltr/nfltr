// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/spf13/viper"
)

// The test relays' names in their addresses (nf1.hosts): an in-memory
// relay's is an IP, so that no direct path's discovery asks a resolver
// for it.
const relayHost, loopHost = "10.9.0.1", "relay.test"

// serveNF1 makes every relay core of the process take nf1 addresses at
// relayHost and loopHost, and addresses served with no account (TestMain,
// before any test: the settings are the process's).
func serveNF1() {
	viper.Set("nf1.enabled", true)
	viper.Set("nf1.hosts", []string{relayHost, loopHost})
	viper.Set("nf1.anon.enabled", true)
}

// testNet is a test's relay core (serveNF1's settings), on an in-memory
// network n (made inside the test's synctest bubble) or, n nil, on
// loopback ports.
type testNet struct {
	n    *memnettest.Net
	r    *relaycoretest.Relay
	host string       // its name in addresses
	udp  atomic.Int32 // direct-path sockets opened
}

func testRelay(t *testing.T) *testNet {
	n := memnettest.NewNet(1)
	return &testNet{n: n, r: relaycoretest.NewSim(t, n, relayHost), host: relayHost}
}

// loopRelay is a relay core on loopback ports, for the tests whose peer
// is a process of its own.
func loopRelay(t *testing.T) *testNet {
	return &testNet{r: relaycoretest.New(t), host: loopHost}
}

// on is ctx whose agent connections to the relay and direct paths are
// tn's.
func (tn *testNet) on(ctx context.Context) context.Context {
	if tn.n == nil {
		return ctx
	}
	ctx = agenttest.WithDialRelay(ctx, tn.n.Dial)
	return agenttest.WithDirectNet(ctx, func() net.PacketConn {
		// A 4-byte IPv4 address: quic-go's simnet routes by the IP's bytes,
		// and a candidate (netip) is dialled at its 4-byte form.
		return tn.n.ListenUDPAt(&net.UDPAddr{IP: net.IPv4(10, 8, 0, byte(tn.udp.Add(1))).To4(), Port: 443})
	})
}

// path is how a test's session goes: direct (the listener served with no
// account: no relayed path exists) or relayed (an account's listener, a
// dial with direct paths off).
type path struct {
	name   string
	anon   bool
	direct nfnet.DirectMode
}

var paths = []path{{"direct", true, nfnet.DirectOn}, {"relayed", false, nfnet.DirectOff}}

func listenCfg(tn *testNet, anon bool) nfnet.Config {
	cfg := nfnet.Config{Relay: tn.host, AgentRelay: tn.r.GRPC, Plaintext: true}
	if !anon {
		cfg.Token = tn.r.Key
	}
	return cfg
}

func dialCfg(tn *testNet) nfnet.Config {
	return nfnet.Config{Relay: tn.host, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		if tn.n == nil {
			return (&net.Dialer{}).DialContext(ctx, "tcp", tn.r.Proxy)
		}
		return tn.n.Dial(ctx, "tcp", tn.r.Proxy)
	}}
}

// out is an end's stdout: what it got, and whether it was closed.
type out struct {
	mu     sync.Mutex
	b      bytes.Buffer
	closed chan struct{}
	fail   error         // every write fails with it
	slow   time.Duration // a failing write fails only after this (the bubble's clock)
}

func newOut() *out { return &out{closed: make(chan struct{})} }

func (o *out) Write(p []byte) (int, error) {
	if o.fail != nil {
		ctx, cancel := context.WithTimeout(context.Background(), o.slow)
		defer cancel()
		<-ctx.Done()
		return 0, o.fail
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *out) Close() error { close(o.closed); return nil }

func (o *out) bytes() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return bytes.Clone(o.b.Bytes())
}

// startListen runs listen with in, returning its address, stdout and exit
// status.
func startListen(t *testing.T, ctx context.Context, tn *testNet, p path, in io.Reader, o *out) (string, <-chan int) {
	t.Helper()
	lr, lw := io.Pipe()
	code := make(chan int, 1)
	done := make(chan struct{})
	t.Cleanup(func() { <-done }) // ended by the test's context, before the bubble ends
	go func() {
		defer close(done)
		code <- listen(tn.on(ctx), listenCfg(tn, p.anon), nfnet.DirectOn, p.anon, stdio{in, o, lw})
		_ = lw.Close()
	}()
	addr := readAddr(t, lr)
	go func() { _, _ = io.Copy(os.Stderr, lr) }()
	return addr, code
}

// stdin is an end's stdin the test writes to, closed at the test's end
// at the latest (as a process's end closes it): no reader of it outlives
// the bubble.
func stdin(t *testing.T) (*io.PipeReader, *io.PipeWriter) {
	r, w := io.Pipe()
	t.Cleanup(func() { _ = w.Close() })
	return r, w
}

func readAddr(t *testing.T, r io.Reader) string {
	t.Helper()
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if l := sc.Text(); strings.HasPrefix(l, "nf1") {
			return l
		}
	}
	t.Fatal("no address")
	return ""
}

func startDial(t *testing.T, ctx context.Context, tn *testNet, addr string, mode nfnet.DirectMode, in io.Reader, o *out) <-chan int {
	t.Helper()
	tg, err := nfnet.ParseTarget(addr)
	if err != nil {
		t.Fatal(err)
	}
	code := make(chan int, 1)
	done := make(chan struct{})
	t.Cleanup(func() { <-done })
	go func() {
		defer close(done)
		code <- dial(tn.on(ctx), dialCfg(tn), tg, mode, stdio{in, o, os.Stderr})
	}()
	return code
}

// wait waits for an end's exit status, at most 90 s of the bubble's clock.
func wait(t *testing.T, who string, code <-chan int, want int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	select {
	case c := <-code:
		if c != want {
			t.Fatalf("%s exited %d, want %d", who, c, want)
		}
	case <-ctx.Done():
		t.Fatalf("%s did not exit", who)
	}
}

func random(t *testing.T, n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// Every byte arrives, both ways at once, exactly, on each path; a side
// with an empty stdin as well (its peer's tail must not be lost when it
// exits at once), and both exit 0.
func TestRoundTrip(t *testing.T) {
	t.Parallel()
	for _, p := range paths {
		for _, sz := range [][2]int{{8 << 20, 3 << 20}, {16 << 20, 0}, {0, 16 << 20}, {1, 1}} {
			t.Run(p.name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					tn := testRelay(t)
					a, b := random(t, sz[0]), random(t, sz[1])
					la, da := newOut(), newOut()
					addr, lc := startListen(t, t.Context(), tn, p, bytes.NewReader(a), la)
					dc := startDial(t, t.Context(), tn, addr, p.direct, bytes.NewReader(b), da)
					wait(t, "dial", dc, 0)
					wait(t, "listen", lc, 0)
					if !bytes.Equal(da.bytes(), a) {
						t.Errorf("dial got %d bytes of listen's %d, not the same", len(da.bytes()), len(a))
					}
					if !bytes.Equal(la.bytes(), b) {
						t.Errorf("listen got %d bytes of dial's %d, not the same", len(la.bytes()), len(b))
					}
				})
			})
		}
	}
}

// A half close: dial's stdin ends; listen's stdout gets it whole and
// closed while listen's stdin is still open, and what listen sends after
// that still reaches dial; both exit 0 once listen's stdin ends too.
func TestHalfClose(t *testing.T) {
	t.Parallel()
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				tn := testRelay(t)
				pr, pw := stdin(t)
				la, da := newOut(), newOut()
				addr, lc := startListen(t, t.Context(), tn, p, pr, la)
				msg := random(t, 1<<20)
				dc := startDial(t, t.Context(), tn, addr, p.direct, bytes.NewReader(msg), da)
				select {
				case <-la.closed:
				case <-time.After(60 * time.Second):
					t.Fatal("listen's stdout not closed after dial's stdin ended")
				}
				if !bytes.Equal(la.bytes(), msg) {
					t.Fatalf("listen got %d bytes, want dial's %d", len(la.bytes()), len(msg))
				}
				late := random(t, 2<<20)
				if _, err := pw.Write(late); err != nil {
					t.Fatal(err)
				}
				_ = pw.Close()
				wait(t, "dial", dc, 0)
				wait(t, "listen", lc, 0)
				if !bytes.Equal(da.bytes(), late) {
					t.Fatalf("dial got %d bytes after its half close, want %d", len(da.bytes()), len(late))
				}
			})
		})
	}
}

// An end whose stdout fails resets the session: it exits 6 and so does
// the other end, which never reads an end of its stdout.
func TestLocalFailureResets(t *testing.T) {
	t.Parallel()
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				tn := testRelay(t)
				pr, _ := stdin(t) // both stdins stay open
				lin, _ := stdin(t)
				la, da := newOut(), newOut()
				la.fail = errors.New("broken pipe")
				addr, lc := startListen(t, t.Context(), tn, p, lin, la)
				dc := startDial(t, t.Context(), tn, addr, p.direct, io.MultiReader(bytes.NewReader(random(t, 1<<20)), pr), da)
				wait(t, "listen", lc, 6)
				wait(t, "dial", dc, 6)
				select {
				case <-da.closed:
					t.Fatal("dial's stdout closed as at an end")
				default:
				}
			})
		})
	}
}

// A receiver that stops early (its stdout fails at the first write) while
// the sender's whole stdin fits the session's credit and has ended: the
// sender's writes and half close all succeed, yet it must not exit 0,
// which promises the other end took every byte (README exit table).
func TestReceiverStopsEarly(t *testing.T) {
	t.Parallel()
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				tn := testRelay(t)
				da := newOut()
				da.fail = errors.New("broken pipe")
				addr, lc := startListen(t, t.Context(), tn, p, bytes.NewReader(random(t, 256<<10)), newOut())
				dc := startDial(t, t.Context(), tn, addr, p.direct, bytes.NewReader(nil), da)
				wait(t, "dial", dc, 6)
				wait(t, "listen", lc, 6)
			})
		})
	}
}

// TestReceiverStopsEarly with the receiver's stdout failing only once the
// whole stream and its end reached the receiver's side: its program
// never took them, so the sender must not exit 0 either (the VM's
// ordering of TestReceiverStopsEarly/relayed).
func TestReceiverStopsAfterArrival(t *testing.T) {
	t.Parallel()
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				tn := testRelay(t)
				da := newOut()
				da.fail, da.slow = errors.New("broken pipe"), 300*time.Millisecond
				addr, lc := startListen(t, t.Context(), tn, p, bytes.NewReader(random(t, 256<<10)), newOut())
				dc := startDial(t, t.Context(), tn, addr, p.direct, bytes.NewReader(nil), da)
				wait(t, "dial", dc, 6)
				wait(t, "listen", lc, 6)
			})
		})
	}
}

// A stopped end (SIGINT, SIGTERM) resets the session: both exit 6.
func TestStoppedEndResets(t *testing.T) {
	t.Parallel()
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				tn := testRelay(t)
				lin, _ := stdin(t)
				din, dw := stdin(t)
				ctx, stop := context.WithCancel(t.Context())
				la, da := newOut(), newOut()
				addr, lc := startListen(t, t.Context(), tn, p, lin, la)
				dc := startDial(t, ctx, tn, addr, p.direct, din, da)
				go func() { _, _ = dw.Write([]byte("x")) }()
				for open := time.Now().Add(60 * time.Second); len(la.bytes()) == 0; time.Sleep(10 * time.Millisecond) { // the session open
					if time.Now().After(open) {
						t.Fatal("no session opened")
					}
				}
				stop()
				wait(t, "dial", dc, 6)
				wait(t, "listen", lc, 6)
			})
		})
	}
}

// An address served with no account and a dial with no direct path: 12.
// A malformed address: 1. An address nobody serves: 3.
func TestOpenFailuresAreTyped(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tn := testRelay(t)
		addr, _ := startListen(t, t.Context(), tn, paths[0], bytes.NewReader(nil), newOut())
		wait(t, "dial --direct off", startDial(t, t.Context(), tn, addr, nfnet.DirectOff, bytes.NewReader(nil), newOut()), 12)
		if code := dialCmd(t.Context(), func() proc { p, _ := testProc(nil); return p }(), []string{"nf1notanaddress"}); code != 1 {
			t.Errorf("a malformed address: exit %d, want 1", code)
		}
		ctx, stop := context.WithCancel(t.Context())
		gone, lc := startListen(t, ctx, tn, paths[1], bytes.NewReader(nil), newOut())
		stop()
		<-lc
		wait(t, "dial of a closed address", startDial(t, t.Context(), tn, gone, nfnet.DirectOff, bytes.NewReader(nil), newOut()), 3)
	})
}

// A second dial of an address whose session runs is reset: it exits 6
// (never 10, which says the address's secret was refused: defect 3,
// docs/reliability.md) and the first session completes, on each path and
// with an account's listener taking direct paths (the matrix's direct
// cells).
func TestSecondDialIsReset(t *testing.T) {
	t.Parallel()
	for _, p := range append(paths, path{"account-direct", false, nfnet.DirectOn}) {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				tn := testRelay(t)
				lin, lw := stdin(t)
				din, dw := stdin(t)
				la, da := newOut(), newOut()
				addr, lc := startListen(t, t.Context(), tn, p, lin, la)
				dc := startDial(t, t.Context(), tn, addr, p.direct, din, da)
				if _, err := dw.Write([]byte("x")); err != nil { // the first session open at the dialler
					t.Fatal(err)
				}
				// and at the listener: it takes a direct session once it is
				// on its direct path (polled every 50 ms), so two dials
				// inside one poll are taken in either order; the address is
				// the first's once the listener's stdout holds its byte
				open, cancel := context.WithTimeout(t.Context(), 60*time.Second)
				defer cancel()
				for len(la.bytes()) == 0 {
					tick, stop := context.WithTimeout(open, 10*time.Millisecond)
					<-tick.Done()
					stop()
					if open.Err() != nil {
						t.Fatal("the first session never opened at the listener")
					}
				}
				wait(t, "second dial", startDial(t, t.Context(), tn, addr, p.direct, bytes.NewReader(nil), newOut()), 6)
				_ = lw.Close()
				_ = dw.Close()
				wait(t, "dial", dc, 0)
				wait(t, "listen", lc, 0)
			})
		})
	}
}
