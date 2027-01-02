// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/share/lan"
	"github.com/nfltr/nfltr/send/share/lan/lantest"
	"github.com/nfltr/nfltr/send/xfer"
)

// localLab is two devices on one network whose only listed relay does not
// answer.
type localLab struct {
	w          *lantest.Wifi
	send, recv context.Context
	renv       *env
	src        string
}

func newLocalLab(t *testing.T, f simnet.DatagramFaults, big int) *localLab {
	t.Helper()
	n := simNet(t)
	// The registration a share starts beside its box finds no relay either.
	tenv(t).nf1Relay = func(string) nfnet.Config {
		return nfnet.Config{Relay: simNF1Host, AgentRelay: "192.0.2.9:443", Plaintext: true}
	}
	tenv(t).nf1Agent = func(ctx context.Context) context.Context {
		return agenttest.WithDirectNet(agenttest.WithDialRelay(ctx, n.Dial), func() net.PacketConn { return n.ListenUDP() })
	}
	l := &localLab{w: lantest.New(1, f), send: tctx(t), renv: newEnv(), src: tree(t)}
	tenv(t).useList(relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(time.Hour), CodeRelayDigits: 2, Relays: []relaylist.Relay{{ID: 1, URL: "https://dead.sim", Region: "de", Weight: 1}}})
	tenv(t).lan.Store(&lan.Net{Addrs: lantest.Addrs("192.168.1.37/24"), Listen: l.w.Listen})
	l.renv.lan.Store(&lan.Net{Addrs: lantest.Addrs("192.168.1.5/24"), Listen: l.w.Listen})
	l.recv = withEnv(context.Background(), l.renv)
	if big > 0 {
		b := make([]byte, big)
		_, _ = rand.Read(b)
		must(t, os.WriteFile(filepath.Join(l.src, "2026", "big.bin"), b, 0o644))
	}
	return l
}

// share opens the share and runs it.
func (l *localLab) share(t *testing.T, ctx context.Context, log *pathLog) (*Outgoing, <-chan error) {
	t.Helper()
	o, err := Share(ctx, "", []string{l.src})
	must(t, err)
	if log != nil {
		o.OnPath = log.on
	}
	done := make(chan error, 1)
	go func() {
		_, err := o.Run(ctx, nil, nil)
		done <- err
	}()
	return o, done
}

func (l *localLab) claim(t *testing.T, code string) *Incoming {
	t.Helper()
	tg, err := l.renv.parseTarget("", code)
	must(t, err)
	in, err := Claim(l.recv, tg)
	must(t, err)
	return in
}

// quiet: no socket is left on the network a while after the share.
func (l *localLab) quiet(t *testing.T) {
	t.Helper()
	sleepIn(time.Minute)
	tenv(t).drains.Wait()
	l.renv.drains.Wait()
	if n := l.w.Open(); n != 0 {
		t.Errorf("%d sockets are open after the share", n)
	}
}

// TestLocalShare: with no relay to reach, a share between two devices on
// one network completes, every byte the sender's, on the direct path and by
// the code or its link, whatever the network loses (Whole).
func TestLocalShare(t *testing.T) {
	t.Parallel()
	for _, f := range []simnet.DatagramFaults{
		{},
		{Loss: .01, Jitter: 2 * time.Millisecond},
		{Loss: .03, Jitter: 2 * time.Millisecond, Dup: .02},
		{Loss: .10, Jitter: 5 * time.Millisecond},
	} {
		t.Run(fmt.Sprintf("loss %.0f %%", f.Loss*100), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newLocalLab(t, f, 4<<20)
				var slog, rlog pathLog
				o, done := l.share(t, l.send, &slog)
				if !o.Local || !strings.HasPrefix(o.Code, "L370-") || !strings.HasPrefix(o.Link, "https://ferry.nfltr.xyz/l#l370-") {
					t.Errorf("code %q, link %q, local %v", o.Code, o.Link, o.Local)
				}
				code := o.Code
				if f.Loss > 0 {
					code = o.Link
				}
				in := l.claim(t, code)
				in.OnPath = rlog.on
				dir := t.TempDir()
				_, err := in.Accept(l.recv, dir, nil)
				must(t, err)
				at := time.Now()
				must(t, <-done)
				if late := time.Since(at); late > closeGaveUp {
					t.Errorf("the sender ended %v after the receiver", late)
				}
				same(t, l.src, filepath.Join(dir, "photos"))
				for who, p := range map[string][]string{"sender": slog.list(), "receiver": rlog.list()} {
					if len(p) != 1 || !strings.Contains(p[0], ReasonDirectLAN) {
						t.Errorf("the %s's paths: %v, want %s alone", who, p, ReasonDirectLAN)
					}
				}
				l.quiet(t)
			})
		})
	}
}

// TestLocalOff: until UseLocalNetwork nothing changes: a share with no relay
// to reach fails as it did, no socket opens on the network, and a local code
// or link says to update.
func TestLocalOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLocalLab(t, simnet.DatagramFaults{}, 0)
		n := tenv(t).lan.Swap(nil)
		l.renv.lan.Store(nil)
		for _, ctx := range []context.Context{l.send, WithLocalNetwork(l.send)} {
			if o, err := Share(ctx, "", []string{l.src}); !errors.As(err, new(ErrNoRelay)) {
				t.Errorf("share: %v, %v; want ErrNoRelay", o, err)
			}
		}
		for _, s := range []string{"l370-memory-toast-beyond", "https://ferry.nfltr.xyz/l#l370-memory-toast-beyond"} {
			if _, err := l.renv.parseTarget("", s); !errors.Is(err, anonshare.ErrUpdate) {
				t.Errorf("%s: %v, want ErrUpdate", s, err)
			}
		}
		if _, err := Claim(l.recv, Target{local: true, number: "370"}); !errors.Is(err, anonshare.ErrUpdate) {
			t.Errorf("claim: %v, want ErrUpdate", err)
		}
		if _, err := (&Outgoing{e: tenv(t).env}).local(l.send); !errors.Is(err, lan.ErrNoNetwork) {
			t.Errorf("switched off since the share started: %v, want ErrNoNetwork", err)
		}
		tenv(t).lan.Store(n) // on, and yet not for a share that shows no address, or one that names its relay
		if _, err := Share(WithRelayOnly(l.send, true), "", []string{l.src}); !errors.As(err, new(ErrNoRelay)) {
			t.Errorf("a relay-only share: %v, want ErrNoRelay", err)
		}
		if _, err := Share(l.send, "dead.sim", []string{l.src}); !errors.As(err, new(ErrUnreachable)) {
			t.Errorf("a share at a named relay: %v, want ErrUnreachable", err)
		}
		if l.w.Opened() != 0 {
			t.Errorf("%d sockets opened", l.w.Opened())
		}
	})
}

// TestLocalOnlyWithoutARelay: switched on, a share a relay takes, or one a
// relay refuses, never goes to the local network by itself; an app that asks
// for it gets it at once.
func TestLocalOnlyWithoutARelay(t *testing.T) {
	t.Parallel()
	for _, busy := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			lab := newNF1Lab(t)
			w := lantest.New(1, simnet.DatagramFaults{})
			tenv(t).lan.Store(&lan.Net{Addrs: lantest.Addrs("192.168.1.37/24"), Listen: w.Listen})
			if busy {
				simRelay(t, "full.sim", busyLimits(), nil)
			}
			o, err := Share(lab.ctx, "", []string{tree(t)})
			if busy != (err != nil) {
				t.Fatalf("share: %v", err)
			}
			if err == nil {
				if o.Local || strings.HasPrefix(o.Code, "L") {
					t.Errorf("a relay took the share, and its code is %q", o.Code)
				}
				must(t, o.Close())
			}
			if w.Opened() != 0 {
				t.Errorf("%d local sockets opened", w.Opened())
			}
			o, err = Share(WithLocalNetwork(lab.ctx), "", []string{tree(t)})
			must(t, err)
			if !o.Local || w.Open() != 1 {
				t.Errorf("asked for: local %v, %d sockets", o.Local, w.Open())
			}
			must(t, o.Close())
			time.Sleep(time.Minute)
			if w.Open() != 0 {
				t.Error("a cancelled share still listens")
			}
		})
	}
}

// TestLocalGap: a gap in the network below the connection's bound costs the
// time it lasts; a longer one ends the share on both sides, what arrived is
// kept, and the same files shared again go on from there.
func TestLocalGap(t *testing.T) {
	t.Parallel()
	for _, gap := range []time.Duration{12 * time.Second, 40 * time.Second} {
		t.Run(gap.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newLocalLab(t, simnet.DatagramFaults{}, 24<<20)
				dir := t.TempDir()
				o, done := l.share(t, l.send, nil)
				in := l.claim(t, o.Code)
				var down atomic.Bool
				_, err := in.Accept(l.recv, dir, func(n int64) {
					if n > 4<<20 && !down.Swap(true) {
						l.w.SetDown(true)
						time.AfterFunc(gap, func() { l.w.SetDown(false) })
					}
				})
				serr := <-done
				if !down.Load() {
					t.Fatal("no gap")
				}
				if gap > 20*time.Second {
					var kept ErrKept
					if !errors.As(err, &kept) || kept.Bytes == 0 {
						t.Fatalf("the receiver: %v, want ErrKept with bytes", err)
					}
					if serr == nil {
						t.Error("the sender says sent")
					}
					t.Logf("receiver: %v; sender: %v", err, serr)
					time.Sleep(time.Minute)
					o, done = l.share(t, l.send, nil)
					in = l.claim(t, o.Code)
					first := int64(-1)
					_, err = in.Accept(l.recv, dir, func(n int64) {
						if first < 0 {
							first = n
						}
					})
					serr = <-done
					if first < kept.Bytes {
						t.Errorf("the second share starts at %d bytes, %d were kept", first, kept.Bytes)
					}
				}
				must(t, err)
				must(t, serr)
				same(t, l.src, filepath.Join(dir, "photos"))
				l.quiet(t)
			})
		})
	}
}

// TestCancelOnTheSessionIsACancel: a sender's cancel that the receiver hears
// on the transfer's session, before the CLOSE over the box, reads as one.
func TestCancelOnTheSessionIsACancel(t *testing.T) {
	t.Parallel()
	if err := refusal(xfer.ErrCancelled.Error()); !errors.Is(err, anonshare.ErrCancelled) {
		t.Errorf("the sender's cancel reads as %v", err)
	}
	if err := refusal("no space left"); err != (ErrRefused{"no space left"}) {
		t.Errorf("a refusal reads as %v", err)
	}
}

// TestCancelInTheDataIsACancel: the same word, where the receive returns it as
// its error: the receiver waits for the sender's CLOSE before it hangs up, or
// the sender would read that the other side was not told.
func TestCancelInTheDataIsACancel(t *testing.T) {
	t.Parallel()
	src := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(src, make([]byte, 4<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := xfer.NewSource([]string{src})
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer b.Close() //nolint:errcheck
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		defer a.Close() //nolint:errcheck
		_, _, _ = s.ServeContext(ctx, a, xfer.Serving{File: func(int, int64) { cancel() }})
	}()
	_, heard := xfer.Receive(b, t.TempDir(), nil)
	synctest.Test(t, func(t *testing.T) {
		in, at := &Incoming{gone: make(chan struct{})}, time.Now()
		go func() { time.Sleep(time.Second); close(in.gone) }()
		if err := in.why(t.Context(), heard); !errors.Is(err, anonshare.ErrCancelled) {
			t.Errorf("the sender's cancel (%v) reads as %v", heard, err)
		}
		if d := time.Since(at); d != time.Second {
			t.Errorf("hung up after %v, before the sender's CLOSE", d)
		}
	})
}

// TestLocalEnds: a decline, a cancel from either side before and during the
// transfer, and a code nobody took: each side hears it, and nothing listens
// after it.
func TestLocalEnds(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name       string
		sent, recv error // what each side reads
		run        func(t *testing.T, l *localLab, stop context.CancelFunc, in *Incoming) error
	}{
		{"declined", anonshare.ErrDeclined, nil, func(_ *testing.T, l *localLab, _ context.CancelFunc, in *Incoming) error {
			in.Decline(l.recv)
			return nil
		}},
		{"receiver cancels", anonshare.ErrCancelled, nil, func(_ *testing.T, _ *localLab, _ context.CancelFunc, in *Incoming) error {
			in.Close()
			return nil
		}},
		{"sender cancels before the answer", context.Canceled, anonshare.ErrCancelled, func(_ *testing.T, _ *localLab, stop context.CancelFunc, in *Incoming) error {
			stop()
			return in.Err()
		}},
		{"sender cancels the transfer", context.Canceled, anonshare.ErrCancelled, func(t *testing.T, l *localLab, stop context.CancelFunc, in *Incoming) error {
			_, err := in.Accept(l.recv, t.TempDir(), func(n int64) {
				if n > 1<<20 {
					stop()
				}
			})
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newLocalLab(t, simnet.DatagramFaults{}, 16<<20)
				ctx, stop := context.WithCancel(l.send)
				defer stop()
				o, done := l.share(t, ctx, nil)
				in := l.claim(t, o.Code)
				at := time.Now()
				err := c.run(t, l, stop, in)
				serr := <-done
				if !errors.Is(err, c.recv) || !errors.Is(serr, c.sent) {
					t.Errorf("the receiver reads %v (want %v), the sender %v (want %v)", err, c.recv, serr, c.sent)
				}
				if errors.Is(serr, ErrUntold) {
					t.Error("the cancel was not told")
				}
				if d := time.Since(at); d > 10*time.Second {
					t.Errorf("the end took %v", d)
				}
				in.Close()
				l.quiet(t)
				if _, err := Claim(l.recv, mustTarget(t, l.renv, o.Code)); !errors.Is(err, lan.ErrNotFound) {
					t.Errorf("the code after the end: %v, want ErrNotFound", err)
				}
			})
		})
	}
	t.Run("nobody takes it", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			l := newLocalLab(t, simnet.DatagramFaults{}, 0)
			_, done := l.share(t, l.send, nil)
			if err := <-done; !errors.Is(err, anonshare.ErrExpired) {
				t.Errorf("the sender reads %v, want ErrExpired", err)
			}
			l.quiet(t)
		})
	})
}

func mustTarget(t *testing.T, e *env, code string) Target {
	t.Helper()
	tg, err := e.parseTarget("", code)
	must(t, err)
	return tg
}

// onePass holds one Plus pass.
type onePass struct{ held *HeldPass }

func (p *onePass) Take(context.Context, string) (*HeldPass, error) {
	h := p.held
	p.held = nil
	return h, nil
}
func (p *onePass) Retake(string) *HeldPass  { return nil }
func (p *onePass) Return(h *HeldPass) error { p.held = h; return nil }
func (p *onePass) Drop(*HeldPass)           {}

// TestLocalPassIsKept: a completed local share spends no Plus pass: no relay
// carried it.
func TestLocalPassIsKept(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLocalLab(t, simnet.DatagramFaults{}, 0)
		p := &onePass{held: &HeldPass{Pass: []byte("a pass")}}
		o, done := l.share(t, WithPasses(l.send, p), nil)
		if !o.Local || p.held == nil {
			t.Errorf("local %v, the pass %v while the code waits", o.Local, p.held)
		}
		_, err := l.claim(t, o.Code).Accept(l.recv, t.TempDir(), nil)
		must(t, err)
		must(t, <-done)
		if p.held == nil {
			t.Error("the share spent its pass")
		}
		l.quiet(t)
	})
}
