// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
)

// pauseWait is a share open between two devices, each with its connections
// of its own, before its code is entered.
type pauseWait struct {
	t          *testing.T
	s, r       *phoneSide
	re         *env // the receiver's
	o          *Outgoing
	in         *Incoming
	sctx, rctx context.Context
	want       []byte
	dir        string
	rerr       error
}

// openPauseWait opens a relayed share of size bytes at 1 MiB/s; the
// receiver's carriers are dial's. set changes the sides first.
func openPauseWait(t *testing.T, dial dialFunc, size int64, set ...func(s, r *phoneSide, re *env)) *pauseWait {
	t.Helper()
	l := newNF1Lab(t)
	n := simNet(t)
	te := tenv(t)
	s, r := &phoneSide{sleepSide: newSleepSide(t, 1<<20), end: make(chan error, 1)}, &phoneSide{sleepSide: newSleepSide(t, 1<<20)}
	nr := relaycoretest.NewSim(t, n, "10.0.0.2")
	off := nfnet.DirectOff
	cfg := func(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(string) nfnet.Config {
		return func(string) nfnet.Config {
			return nfnet.Config{Relay: simNF1Host, AgentRelay: nr.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
				return dial(ctx, "tcp", nr.Proxy)
			}}
		}
	}
	te.trust.Store(s.trust())
	te.nf1Relay = cfg(s.dial)
	te.nf1Agent = func(ctx context.Context) context.Context { return agenttest.WithDialRelay(ctx, s.dial) }
	re := newEnv()
	re.trust.Store(r.trust())
	re.carrierDial = dial
	re.useList(simList(l.relay, 1))
	re.nf1Relay, re.nf1Direct = cfg(r.dial), &off
	for _, f := range set {
		f(s, r, re)
	}
	var sctx, rctx context.Context
	sctx, s.cancel = context.WithTimeout(l.ctx, 2*time.Hour)
	t.Cleanup(s.cancel)
	rctx, r.cancel = context.WithTimeout(withEnv(context.Background(), re), 2*time.Hour)
	t.Cleanup(r.cancel)
	want := make([]byte, size)
	_, _ = rand.Read(want)
	src := filepath.Join(t.TempDir(), "one.bin")
	must(t, os.WriteFile(src, want, 0o644))
	o, err := Share(sctx, "", []string{src})
	if err != nil {
		t.Fatal(err)
	}
	s.pause, s.resume, s.left = o.Pause, o.Resume, o.PauseLeft
	return &pauseWait{t: t, s: s, r: r, re: re, o: o, sctx: sctx, rctx: rctx, want: want, dir: t.TempDir()}
}

// newPauseWait is openPauseWait with the sender waiting for its receiver.
func newPauseWait(t *testing.T) *pauseWait {
	t.Helper()
	w := openPauseWait(t, anonshare.DialUpgrade, 1<<20)
	w.s.bytes, w.r.bytes = new(atomic.Int64), new(atomic.Int64)
	go func() { _, err := w.o.Run(w.sctx, nil, nil); w.s.end <- err }()
	return w
}

// claim enters the code.
func (w *pauseWait) claim() (err error) {
	tg, err := ParseTarget("", w.o.Code)
	if err != nil {
		return err
	}
	w.in, err = Claim(w.rctx, tg)
	return err
}

func (w *pauseWait) accept() { _, w.rerr = w.in.Accept(w.rctx, w.dir, nil) }

// whole: both sides ended well and the file arrived as it was sent.
func (w *pauseWait) whole() {
	w.t.Helper()
	serr := <-w.s.end
	got, _ := os.ReadFile(filepath.Join(w.dir, "one.bin"))
	bubbleSleep(31 * time.Second) // the cut sessions' ends linger
	if serr != nil || w.rerr != nil || !bytes.Equal(got, w.want) {
		w.t.Fatalf("sender: %v, receiver: %v, whole: %v", serr, w.rerr, bytes.Equal(got, w.want))
	}
}

// TestCodeWaitsForAPausedSender: a person makes a code, leaves the app to
// send it, and the phone suspends the app before anybody entered it. The
// code entered minutes later is good, and once the sender is back the two
// pair and the file arrives, with nothing entered again.
func TestCodeWaitsForAPausedSender(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name         string
		entered, all time.Duration // when the code is entered and when the sender is back, from the pause
	}{{"entered during the pause", 3 * time.Minute, 7 * time.Minute}, {"entered after it", 5 * time.Minute, 4 * time.Minute}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				w := newPauseWait(t)
				if !w.s.pause() {
					t.Fatal("a share nobody accepted yet could not be paused")
				}
				w.s.sleep(c.all)
				back := time.AfterFunc(c.all, w.s.resume)
				defer back.Stop()
				bubbleSleep(c.entered)
				if err := w.claim(); err != nil {
					t.Fatalf("the code: %v", err)
				}
				w.accept()
				w.whole()
			})
		})
	}
}

// TestPausedSenderAndACutStart: the sender leaves the app before the code is
// entered, and the receiver's line fails while its first session starts: its
// connections are cut in their handshake, or none is taken for a while. In
// the last case the sender's phone pauses the app again meanwhile, for longer
// than a start may take. The start goes on by itself, on the one claim and
// the one acceptance.
func TestPausedSenderAndACutStart(t *testing.T) {
	t.Parallel()
	const wait = 6 * time.Minute // the sender's first pause
	for _, c := range []struct {
		name  string
		away  time.Duration // no connection of the receiver's is taken
		cuts  int
		again time.Duration // the sender's second pause, from 3 s after the acceptance
	}{{"cut twice", 0, 2, 0}, {"away for a minute", time.Minute, 0, 0}, {"paused again", 10 * time.Second, 1, 9 * time.Minute}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				w := newPauseWait(t)
				codes := &claims{RoundTripper: w.re.trust.Load().http.Transport}
				w.re.trust.Store(&relayTrust{http: &http.Client{Transport: codes}})
				line, relay := &poorStart{}, w.re.nf1Relay
				w.re.nf1Relay = func(r string) nfnet.Config {
					cfg := relay(r)
					good := cfg.DialRelay
					line.mu.Lock()
					line.dial = func(ctx context.Context, _, addr string) (net.Conn, error) { return good(ctx, addr) }
					line.mu.Unlock()
					cfg.DialRelay = func(ctx context.Context, addr string) (net.Conn, error) { return line.Dial(ctx, "tcp", addr) }
					return cfg
				}
				var asked atomic.Int32
				w.re.acceptHook = func() {
					asked.Add(1)
					line.begin(c.away, c.cuts, 700)
				}
				if !w.s.pause() {
					t.Fatal("a share nobody accepted yet could not be paused")
				}
				w.s.sleep(wait)
				back := time.AfterFunc(wait, w.s.resume)
				defer back.Stop()
				bubbleSleep(2 * time.Minute)
				if err := w.claim(); err != nil {
					t.Fatalf("the code: %v", err)
				}
				t0 := time.Now()
				if c.again > 0 {
					go func() {
						bubbleSleep(3 * time.Second)
						if !w.s.pause() {
							t.Error("the sender could not pause again")
							return
						}
						w.s.sleep(c.again)
						bubbleSleep(c.again)
						w.s.resume()
					}()
				}
				w.accept()
				took, fault := time.Since(t0), max(c.away, c.again)
				w.whole()
				if took < fault || took > fault+30*time.Second {
					t.Errorf("done %v after the acceptance, want soon after %v", took, fault)
				}
				if line.dialled() < 2 {
					t.Errorf("%d dials: the line's faults met no session", line.dialled())
				}
				if n, a := codes.n.Load(), asked.Load(); n != 1 || a != 1 {
					t.Errorf("%d claims of the code and %d acceptances, want one of each", n, a)
				}
			})
		})
	}
}
