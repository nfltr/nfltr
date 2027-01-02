// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"flag"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/nfltr/send/xfer"
)

// onceChild, set in a child's environment to a relay's agent-link
// address, makes this test binary a --once sender of the directory in
// onceDir that exits when serve returns, as nfltr-send's main does.
const onceChild, onceDir = "NFLTR_SEND_TEST_ONCE_RELAY", "NFLTR_SEND_TEST_ONCE_DIR"

func TestMain(m *testing.M) {
	if relay := os.Getenv(onceChild); relay != "" {
		src, err := xfer.NewSource([]string{os.Getenv(onceDir)})
		if err != nil {
			os.Exit(1)
		}
		os.Exit(serve(context.Background(), nfnet.Config{Relay: "relay.test", AgentRelay: relay, Plaintext: true}, nfnet.DirectOn, nil, src, true, "", os.Stdout, os.Stderr))
	}
	// No test reads this machine's nfltr config (its saved relay).
	_ = os.Setenv("NFLTR_CONFIG", filepath.Join(os.TempDir(), "nfltr-send-test-no-config", "nfltr.json"))
	// -timeout is a hang bound, 30 min as in the root Makefile: the simulated
	// paths are CPU-bound, and on a busy machine they passed go test's 10 min
	// default while still moving.
	flag.Parse()
	if f := flag.Lookup("test.timeout"); f.Value.String() == (10 * time.Minute).String() {
		_ = f.Value.Set("30m")
	}
	os.Exit(m.Run())
}

// TestOnceExitsAfterTheReceiversEnd (box netem lab,
// 100 Mbit/s, 159 ms: 2 of 25 runs took 78 s instead of 48): a --once
// sender's process exits only after its session ended both ways. It
// returned as soon as its listener started closing, before its session's
// close, so a receiver whose end it had not yet acknowledged waited out
// psCloseBound (30 s) for a peer that was gone.
func TestOnceExitsAfterTheReceiversEnd(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (anonRelay; no per-relay config to inject)
	r := anonRelay(t, true)
	dir := offer(t)
	for i := range 8 {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run", "^$") // #nosec G204 -- this test binary
		cmd.Env = append(os.Environ(), onceChild+"="+r.GRPC, onceDir+"="+dir)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		addr, err := bufio.NewReader(out).ReadString('\n')
		if err != nil {
			t.Fatalf("run %d: no address: %v", i, err)
		}
		t0 := stalltest.Start(t)
		code := receiveFrom(t, r, addr[:len(addr)-1], nfnet.DirectOn, t.TempDir())
		el := t0.Ran()
		if err := cmd.Wait(); err != nil || code != 0 {
			t.Fatalf("run %d: receive exit %d, sender %v", i, code, err)
		}
		if el > 10*time.Second {
			t.Fatalf("run %d: receive took %v: it waited for a sender that had exited", i, el)
		}
	}
}

// TestOnceRelayedSenderReadsTheAnswer (docs/reliability.md
// "Defects found and fixed" 1: 74 of 130 relayed runs; spec End.tla Told,
// mutant close-cuts): a --once sender reads the receiver's answer on the
// relayed path and exits. The receiver's close cut its nf1 data
// connection at once, with the answer's last frames and the session's
// CLOSE still unwritten: the relay reset the session and the sender logged
// "session reset by the peer", serving on. The sender serves relayed only
// (--direct off): a direct path's real UDP socket cannot be bubbled.
func TestOnceRelayedSenderReadsTheAnswer(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (anonRelay; no per-relay config to inject)
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		r := anonRelayOn(t, n, true)
		dir := offer(t)
		for i := range 20 {
			src, err := xfer.NewSource([]string{dir})
			if err != nil {
				t.Fatal(err)
			}
			pr, pw := io.Pipe()
			served := make(chan int, 1)
			stderr := os.Stderr // read here, not in the goroutine: stderrOf swaps it (-race)
			go func() {
				served <- serve(agenttest.WithDialRelay(t.Context(), n.Dial), nfnet.Config{Relay: "relay.test", AgentRelay: r.GRPC, Plaintext: true, Token: r.Key}, nfnet.DirectOff, nil, src, true, "", pw, stderr)
				_ = pw.Close()
			}()
			addr, err := readLine(pr)
			if err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = io.Copy(io.Discard, pr) }()
			if code := receiveOn(t, n, r, addr, nfnet.DirectOff, t.TempDir()); code != 0 {
				t.Fatalf("run %d: receive exit %d", i, code)
			}
			select {
			case code := <-served:
				if code != 0 {
					t.Fatalf("run %d: serve exit %d", i, code)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("run %d: --once sender still serving after the receiver committed", i)
			}
		}
	})
}

// cutAnswer is a session whose first write of an answer frame cuts the
// receiver's connections to the relay before it goes.
type cutAnswer struct {
	xfer.Session
	cut func()
}

func (c cutAnswer) Write(p []byte) (int, error) {
	if len(p) > 0 && p[0] == 'A' {
		c.cut()
	}
	return c.Session.Write(p)
}

// silencer is a middlebox on the dials of n (its dial); silence makes
// every connection dialled so far drop what crosses it, both ways,
// without closing (a link that stops carrying, as a drop does: the ends
// find out from their liveness). Later connections pass.
type silencer struct {
	mu    sync.Mutex
	quiet []*atomic.Bool
}

func (s *silencer) dial(n *memnettest.Net) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		return n.DialVia(ctx, addr, func(cli, srv net.Conn) (net.Conn, net.Conn) {
			q := new(atomic.Bool)
			s.mu.Lock()
			s.quiet = append(s.quiet, q)
			s.mu.Unlock()
			return quietConn{cli, q}, srv
		})
	}
}

// quietConn drops what it writes and what it reads while quiet.
type quietConn struct {
	net.Conn
	quiet *atomic.Bool
}

func (c quietConn) Write(p []byte) (int, error) {
	if c.quiet.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c quietConn) Read(p []byte) (int, error) {
	for {
		n, err := c.Conn.Read(p)
		if n == 0 || err != nil || !c.quiet.Load() {
			return n, err
		}
	}
}

func (s *silencer) silence() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, q := range s.quiet {
		q.Store(true)
	}
}

// TestOnceSenderToldAfterACutAnswer (docs/reliability.md
// "Defects found and fixed" 3: 4 of 20 relayed link drops in an earlier
// soak; spec End.tla Retold, mutant no-retell): the relayed session is cut
// after the receiver committed and before its answer went. The receiver
// exits 0 (its files are in place) and the --once sender still ends: the
// receiver dials the address again and answers. It served on. "receiver":
// the receiver's connections to the relay closed; "sender": the sender's
// agent link silenced (the soak's drop: the receiver's own close returned
// clean, the relay reset the sender's session once its liveness ran out).
// The sender serves relayed only (--direct off): a direct path's real UDP
// socket cannot be bubbled.
func TestOnceSenderToldAfterACutAnswer(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (anonRelay; no per-relay config to inject); swaps the package's receive
	for _, side := range []string{"receiver", "sender"} {
		t.Run(side, func(t *testing.T) { synctest.Test(t, func(t *testing.T) { onceToldAfterACut(t, side) }) })
	}
}

// onceToldAfterACut runs in a testing/synctest bubble.
func onceToldAfterACut(t *testing.T, side string) {
	n := memnettest.NewNet(1)
	r := anonRelayOn(t, n, true)
	sil := &silencer{}
	dir := offer(t)
	src, err := xfer.NewSource([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	served := make(chan int, 1)
	stderr := os.Stderr // read here, not in the goroutine: stderrOf swaps it (-race)
	go func() {
		served <- serve(agenttest.WithDialRelay(t.Context(), sil.dial(n)), nfnet.Config{Relay: "relay.test", AgentRelay: r.GRPC, Plaintext: true, Token: r.Key}, nfnet.DirectOff, nil, src, true, "", pw, stderr)
		_ = pw.Close()
	}()
	addr, err := readLine(pr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	tg, err := nfnet.ParseTarget(addr)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	cfg := nfnet.Config{Relay: tg.Address.Relay, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		c, err := n.Dial(ctx, "tcp", r.Proxy)
		if err == nil {
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
		return c, err
	}}
	var once sync.Once
	cut := func() {
		once.Do(func() {
			if side == "sender" {
				sil.silence()
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, c := range conns {
				_ = c.Close()
			}
		})
	}
	defer func(f func(context.Context, xfer.Session, xfer.Receiving) (xfer.Answer, error)) { receive = f }(receive)
	receive = func(ctx context.Context, first xfer.Session, o xfer.Receiving) (xfer.Answer, error) {
		return xfer.ReceiveFrom(ctx, cutAnswer{first, cut}, o)
	}
	to := t.TempDir()
	if code := receiveTo(t.Context(), os.Stderr, cfg, tg, nfnet.DirectOff, to, 5, 4, false, 0); code != 0 {
		t.Fatalf("receive exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(to, "offer", "a.txt")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second) // the bubble's clock
	defer cancel()
	select {
	case code := <-served:
		if code != 0 {
			t.Fatalf("serve exit %d", code)
		}
	case <-ctx.Done():
		t.Fatal("--once sender still serving after the receiver committed and exited")
	}
}

// Two sessions that end the listener at once, as when both were told that
// a file changed: the second does not wait for the first's, which waits
// for the sessions.
func TestEndingWaitsForNoOtherSession(t *testing.T) {
	t.Parallel()
	e := ending{done: make(chan struct{})}
	drain, begun, second := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go e.by(func() { close(begun); <-drain })
	<-begun
	go func() {
		defer close(second)
		e.by(func() { t.Error("the listener is ended twice") })
	}()
	ctx, cancel := stalltest.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	select {
	case <-second:
	case <-ctx.Done():
		t.Error("the second session waits for the first one's end of the listener")
	}
	select {
	case <-e.done:
		t.Error("done before the listener's end returned")
	default:
	}
	close(drain)
	<-e.done
}
