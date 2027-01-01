// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli/sharelab"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// phoneSide is one device of a pause test: its share's Pause and Resume,
// and what its engine said of the other device.
type phoneSide struct {
	*sleepSide
	pause  func() bool
	resume func()
	left   func() time.Duration
	cancel context.CancelFunc
	mu     sync.Mutex
	said   []string
	end    chan error
	bytes  *atomic.Int64 // what the receiver holds
}

func (p *phoneSide) on(reason string) { p.mu.Lock(); p.said = append(p.said, reason); p.mu.Unlock() }

func (p *phoneSide) heard(reason string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Contains(p.said, reason)
}

// bubbleSleep is time.Sleep in a synctest bubble, for the steps of a test
// that a helper starts the bubble of.
func bubbleSleep(d time.Duration) { time.Sleep(d) } //realclock: the bubble's clock

// away pauses p as its phone does: the engine is told, then every
// connection is cut and none opens for d; then the app runs again.
func (p *phoneSide) away(t *testing.T, d time.Duration) {
	t.Helper()
	if !p.pause() {
		t.Error("the share could not be paused")
	}
	p.sleep(d)
	bubbleSleep(d)
	at, had := time.Now(), p.bytes.Load()
	p.resume()
	for p.bytes.Load() == had && time.Since(at) < time.Minute {
		bubbleSleep(10 * time.Millisecond)
	}
	t.Logf("back after %v: the first byte came %v later", d, time.Since(at))
}

// pauseShare is a relayed share of size bytes at 1 MiB/s between two
// devices, each with its connections of its own; act runs once the receiver
// holds the bytes at (never from the engine's callback). It returns how each
// side ended and whether the file arrived as it was sent.
func pauseShare(t *testing.T, size, at int64, act func(s, r *phoneSide)) (serr, rerr error, same bool) {
	t.Helper()
	return pauseShareTo(t, anonshare.DialUpgrade, size, at, act)
}

// pauseShareTo is pauseShare to a receiver whose carriers dial makes (a
// page's: anonshare.DialWebSocket).
func pauseShareTo(t *testing.T, dial dialFunc, size, at int64, act func(s, r *phoneSide)) (serr, rerr error, same bool) {
	t.Helper()
	w := openPauseWait(t, dial, size)
	s, r, o, rctx, want := w.s, w.r, w.o, w.rctx, w.want
	sctx := w.sctx
	o.OnNetwork = s.on
	go func() { _, err := o.Run(sctx, nil, nil); s.end <- err }()
	tg, err := ParseTarget("", o.Code)
	if err != nil {
		t.Fatal(err)
	}
	in, err := Claim(rctx, tg)
	if err != nil {
		t.Fatal(err)
	}
	in.OnNetwork = r.on
	r.pause, r.resume, r.left = in.Pause, in.Resume, in.PauseLeft
	s.bytes = new(atomic.Int64)
	r.bytes = s.bytes
	some, acted := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(acted)
		select {
		case <-some:
			act(s, r)
		case <-rctx.Done():
		}
	}()
	dir := t.TempDir()
	var once sync.Once
	_, rerr = in.Accept(rctx, dir, func(got int64) {
		s.bytes.Store(got)
		if got >= at {
			once.Do(func() { close(some) })
		}
	})
	select {
	case <-some:
	default:
		t.Fatal("the transfer ended before the pause")
	}
	serr = <-s.end
	<-acted
	got, _ := os.ReadFile(filepath.Join(dir, "one.bin"))
	bubbleSleep(31 * time.Second) // the cut sessions' ends linger
	return serr, rerr, bytes.Equal(got, want)
}

// eachPhone runs f in a bubble with the sender, then the receiver, as the
// device that pauses.
func eachPhone(t *testing.T, f func(t *testing.T, sender bool)) {
	t.Helper()
	for _, sender := range []bool{true, false} {
		t.Run(map[bool]string{true: "sender", false: "receiver"}[sender], func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { f(t, sender) })
		})
	}
}

func ends(sender bool, s, r *phoneSide) (away, awake *phoneSide) {
	if sender {
		return s, r
	}
	return r, s
}

// TestPausedPhoneGoesOn: a phone suspends the app for three, then nine,
// minutes in the middle of a transfer; the same share finishes, the file is
// whole, and the other device said that it waits, not that the network
// stalled.
func TestPausedPhoneGoesOn(t *testing.T) {
	t.Parallel()
	to := func(t *testing.T, sender bool, dial dialFunc) {
		serr, rerr, same := pauseShareTo(t, dial, 4<<20, 1<<20, func(s, r *phoneSide) {
			away, awake := ends(sender, s, r)
			go func() {
				bubbleSleep(time.Minute)
				if left := awake.left(); left < 8*time.Minute || left > 9*time.Minute+time.Second {
					t.Errorf("a minute into the pause it lasts %v more", left)
				}
			}()
			away.away(t, 3*time.Minute)
			away.away(t, 9*time.Minute)
			bubbleSleep(5 * time.Second)
			if !awake.heard(ReasonPeerPaused) || !awake.heard(ReasonPeerBack) || awake.heard(ReasonPeerStalled) || awake.heard(ReasonNetworkStalled) {
				awake.mu.Lock()
				t.Errorf("the other device said %q", awake.said)
				awake.mu.Unlock()
			}
			if left := awake.left(); left != 0 {
				t.Errorf("nobody is paused, but a pause lasts %v more", left)
			}
		})
		if serr != nil || rerr != nil || !same {
			t.Fatalf("sender: %v, receiver: %v, whole: %v", serr, rerr, same)
		}
	}
	eachPhone(t, func(t *testing.T, sender bool) { to(t, sender, anonshare.DialUpgrade) })
	t.Run("sender to a page", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) { to(t, true, anonshare.DialWebSocket) })
	})
}

// TestPausedTooLong: a phone away for eleven minutes ends the share at both
// ends, each naming whose pause it was; the receiver keeps what it verified.
func TestPausedTooLong(t *testing.T) {
	t.Parallel()
	eachPhone(t, func(t *testing.T, sender bool) {
		serr, rerr, _ := pauseShare(t, 4<<20, 1<<20, func(s, r *phoneSide) {
			away, _ := ends(sender, s, r)
			away.away(t, 11*time.Minute)
		})
		for _, c := range []struct {
			who  string
			err  error
			mine bool
		}{{"sender", serr, sender}, {"receiver", rerr, !sender}} {
			var over ErrPausedTooLong
			if !errors.As(c.err, &over) || over.Mine != c.mine {
				t.Errorf("the %s ended with %v, want ErrPausedTooLong{%v}", c.who, c.err, c.mine)
			}
		}
		var kept ErrKept
		if !errors.As(rerr, &kept) || kept.Bytes < 1<<20 {
			t.Errorf("the receiver keeps %d bytes: %v", kept.Bytes, rerr)
		}
	})
}

// TestCancelledWhilePaused: the device that waits cancels; the paused one
// reads that when it is back.
func TestCancelledWhilePaused(t *testing.T) {
	t.Parallel()
	eachPhone(t, func(t *testing.T, sender bool) {
		serr, rerr, _ := pauseShare(t, 4<<20, 1<<20, func(s, r *phoneSide) {
			away, awake := ends(sender, s, r)
			go func() { bubbleSleep(4 * time.Minute); awake.cancel() }()
			away.away(t, 5*time.Minute)
		})
		if !sender {
			serr, rerr = rerr, serr
		}
		if !errors.Is(serr, anonshare.ErrCancelled) || !errors.Is(rerr, context.Canceled) {
			t.Fatalf("the paused device: %v; the one that cancelled: %v", serr, rerr)
		}
	})
}

// TestBothPhonesPaused: both apps are suspended, one after the other, and
// come back in the same order.
func TestBothPhonesPaused(t *testing.T) {
	t.Parallel()
	eachPhone(t, func(t *testing.T, sender bool) {
		serr, rerr, same := pauseShare(t, 4<<20, 1<<20, func(s, r *phoneSide) {
			first, second := ends(sender, s, r)
			done := make(chan struct{})
			go func() { defer close(done); first.away(t, 8*time.Minute) }()
			bubbleSleep(3 * time.Minute)
			second.away(t, 9*time.Minute)
			<-done
		})
		if serr != nil || rerr != nil || !same {
			t.Fatalf("sender: %v, receiver: %v, whole: %v", serr, rerr, same)
		}
	})
}

// TestPausedAtTheEnd: the pause comes with the last bytes or up to a few
// round trips after them, before each side has the other's word that the
// files are kept. Both sides still end well: a receiver whose answer was cut
// says it over the box.
func TestPausedAtTheEnd(t *testing.T) {
	t.Parallel()
	for _, after := range []time.Duration{0, time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond, 4 * time.Millisecond, 5 * time.Millisecond, 6 * time.Millisecond, 8 * time.Millisecond, 10 * time.Millisecond, 15 * time.Millisecond, 30 * time.Millisecond} {
		t.Run(after.String(), func(t *testing.T) {
			t.Parallel()
			eachPhone(t, func(t *testing.T, sender bool) {
				paused := false
				serr, rerr, same := pauseShare(t, 1<<20, 1<<20, func(s, r *phoneSide) {
					bubbleSleep(after)
					away, _ := ends(sender, s, r)
					if paused = away.pause(); paused {
						away.sleep(4 * time.Minute)
						bubbleSleep(4 * time.Minute)
						away.resume()
					}
				})
				t.Logf("paused: %v", paused)
				if serr != nil || rerr != nil || !same {
					t.Fatalf("sender: %v, receiver: %v, whole: %v", serr, rerr, same)
				}
			})
		})
	}
}

// TestPausedOnEveryPath: the app of one side is suspended for three minutes
// on a direct path, a relayed one over QUIC and over TCP, and one through a
// second relay; no packet of that device passes meanwhile, and nothing is
// closed, so each connection's other end finds out by itself. The share goes
// on and the file is whole (runSplit compares it).
func TestPausedOnEveryPath(t *testing.T) {
	t.Parallel()
	for _, p := range sharelab.Paths {
		for side, who := range []string{sharelab.Sender: "sender", sharelab.Receiver: "receiver"} {
			t.Run(string(p)+"/"+who, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					var back time.Time
					q := runSplitPhones(t, 1, p, 0, [2]int64{2 << 20, 2 << 20}, 16<<20, 4<<20, false, nil, func(l *sharelab.Lab, sides []phone) {
						if !sides[side].Pause() {
							t.Error("the share could not be paused")
						}
						l.Silence(side, 3*time.Minute)
						bubbleSleep(3 * time.Minute)
						back = time.Now()
						sides[side].Resume()
					})
					if q.serr != nil || q.rerr != nil {
						t.Fatalf("sender: %v, receiver: %v", q.serr, q.rerr)
					}
					if d := time.Since(back); d > 10*time.Second { // 7 s; 16 s to a phone that keeps its connections from before the pause
						t.Errorf("the rest, 12 MiB at 2 MiB/s, took %v after the pause", d)
					}
					said, _ := q.said[1-side].get()
					if !slices.Equal(said, []string{ReasonPeerPaused, ReasonPeerBack}) {
						t.Errorf("the other side said %q", said)
					}
				})
			})
		}
	}
}

// TestPausedOnTheWayBackToQUIC: a relayed share that runs on TCP, as its
// device had no UDP at its start, and the app of one side is suspended for
// three minutes. A pause before the return to QUIC, in the middle of it and
// after it costs neither: the file is whole, the other side hears of the
// pause alone, and the share is on QUIC again soon after the pause, on each
// side's leg: what a session had queued when it began goes the way it
// began.
func TestPausedOnTheWayBackToQUIC(t *testing.T) {
	t.Parallel()
	const size, passes = 96 << 20, 2 << 20
	for _, c := range []struct {
		name  string
		pause time.Duration // from when UDP passes; under 0: it passes in the pause
	}{{"UDP passes in the pause", -time.Minute}, {"at once", 0}, {"as a new session opens", 5100 * time.Millisecond}, {"as the others move", 5400 * time.Millisecond}, {"back on QUIC", 15 * time.Second}} {
		for side, who := range []string{sharelab.Sender: "sender", sharelab.Receiver: "receiver"} {
			t.Run(c.name+"/"+who, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					var lab *sharelab.Lab
					var back time.Time
					var at, soon [2]int64
					quic := func() [2]int64 { return [2]int64{lab.SentQUIC(), lab.GotQUIC()} }
					pass := func() { lab.PassUDP(sharelab.Sender); lab.PassUDP(sharelab.Receiver) }
					q := runSplitPhones(t, 1, sharelab.Relay, 0, [2]int64{1 << 20, 1 << 20}, size, passes, false, func(l *sharelab.Lab) {
						lab = l
						l.BlockUDP(sharelab.Sender)
						l.BlockUDP(sharelab.Receiver)
					}, func(l *sharelab.Lab, sides []phone) {
						if c.pause >= 0 {
							pass()
							bubbleSleep(c.pause)
						}
						if !sides[side].Pause() {
							t.Error("the share could not be paused")
						}
						l.Silence(side, 3*time.Minute)
						bubbleSleep(-min(c.pause, 0))
						pass()
						bubbleSleep(3*time.Minute + min(c.pause, 0))
						back, at = time.Now(), quic()
						sides[side].Resume()
						time.AfterFunc(40*time.Second, func() { soon = quic() })
					})
					if q.serr != nil || q.rerr != nil {
						t.Fatalf("sender: %v, receiver: %v", q.serr, q.rerr)
					}
					t.Logf("over %v after the pause; bytes over QUIC at its end %v, 40 s later %v, in all %v", time.Since(back), at, soon, quic())
					for s := range 2 {
						if soon[s] < at[s]+15<<20 {
							t.Errorf("side %d (0: the sender): %d bytes over QUIC in the 40 s after the pause: it stayed on TCP", s, soon[s]-at[s])
						}
					}
					said, _ := q.said[1-side].get()
					if !slices.Equal(said, []string{ReasonPeerPaused, ReasonPeerBack}) {
						t.Errorf("the other side said %q", said)
					}
				})
			})
		}
	}
}

// TestPausedShareTriesNoQUIC: a receiver with no UDP, on TCP, looks for QUIC
// again while the share runs, and sends nothing for it while the sender's
// phone has the app suspended: those tries would be spent on nothing.
func TestPausedShareTriesNoQUIC(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var before, during, after int64
		q := runSplitPhones(t, 1, sharelab.Relay, 0, [2]int64{1 << 20, 1 << 20}, 48<<20, 8<<20, true, func(l *sharelab.Lab) {
			l.BlockUDP(sharelab.Receiver)
		}, func(l *sharelab.Lab, sides []phone) {
			before = l.Barred()
			if !sides[sharelab.Sender].Pause() {
				t.Error("the share could not be paused")
			}
			bubbleSleep(time.Second) // what is on its way
			during = l.Barred()
			bubbleSleep(3*time.Minute - time.Second)
			during = l.Barred() - during
			sides[sharelab.Sender].Resume()
			after = l.Barred()
			time.AfterFunc(20*time.Second, func() { after = l.Barred() - after })
		})
		if q.serr != nil || q.rerr != nil {
			t.Fatalf("sender: %v, receiver: %v", q.serr, q.rerr)
		}
		t.Logf("%d datagrams found no way before the pause, %d in it, %d in the 20 s after", before, during, after)
		if before == 0 || during != 0 || after == 0 {
			t.Errorf("%d datagrams found no way before the pause, %d in it, %d in the 20 s after; want some, none, some", before, during, after)
		}
	})
}
