// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package share

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// asked is a Pulse whose asks an other device answers: after rtt while it
// is alive; one asked of it while it is stopped waits until it is back.
type asked struct {
	p        *Pulse
	got      told
	t0       time.Time
	mu       sync.Mutex
	rtt      time.Duration
	alive    chan struct{} // closed: it answers
	line     time.Duration // an ask is at the relay after it; negative: never
	open     time.Duration // from its first sign to the open session
	denyFrom time.Time     // deny from then on (zero: not)
	deny     bool          // the relay refuses every ask at once
	told     []time.Duration
	asks     atomic.Int32
	off      atomic.Bool // the transfer is not relayed
	dead     atomic.Bool // this device's network passes nothing, an answer on its way neither
	bytes    atomic.Bool // a byte comes every second
	end      func()
}

func newAsked(rtt time.Duration) *asked {
	synctest.Wait() // in a bubble alone
	a := &asked{t0: time.Now(), rtt: rtt, alive: make(chan struct{})}
	close(a.alive)
	a.p = NewPulse(func(s Stall) { a.got.on(s); a.told = append(a.told, time.Since(a.t0)) })
	a.p.Start()
	a.bytes.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { a.p.Ask(ctx, func() bool { return !a.off.Load() }, a.ask) })
	wg.Go(func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if a.bytes.Load() {
					a.p.Note()
				}
			case <-ctx.Done():
				return
			}
		}
	})
	a.end = func() { a.p.Stop(); cancel(); wg.Wait() }
	return a
}

var errDenied = errors.New("the relay refused")

func (a *asked) ask(ctx context.Context, reached, alive func()) error {
	a.asks.Add(1)
	a.mu.Lock()
	rtt, line, live, deny, open := a.rtt, a.line, a.alive, a.deny || !a.denyFrom.IsZero() && !time.Now().Before(a.denyFrom), a.open
	a.mu.Unlock()
	if deny {
		reached()
		return errDenied
	}
	if line < 0 {
		<-ctx.Done()
		return ctx.Err()
	}
	if !passes(ctx, line) {
		return ctx.Err()
	}
	reached()
	select {
	case <-live:
	case <-ctx.Done():
		return ctx.Err()
	}
	if !passes(ctx, rtt) {
		return ctx.Err()
	}
	if a.dead.Load() {
		<-ctx.Done()
		return ctx.Err()
	}
	alive()
	if !passes(ctx, open) {
		return ctx.Err()
	}
	return nil
}

// passes waits d on the bubble's clock; false: ctx ended first.
func passes(ctx context.Context, d time.Duration) bool {
	c, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	<-c.Done()
	return ctx.Err() == nil
}

func (a *asked) set(f func()) { a.mu.Lock(); f(); a.mu.Unlock() }

// stop is the other device's: nothing answers until back.
func (a *asked) stop() (back func()) {
	c := make(chan struct{})
	a.set(func() { a.alive = c })
	return func() { close(c) }
}

func (a *asked) is(t *testing.T, when string, want ...Stall) {
	t.Helper()
	synctest.Wait()
	if !a.got.is(want...) {
		t.Fatalf("%s: told %v at %v, want %v", when, a.got.all(), a.told, want)
	}
}

// TestAskTellsAStoppedDevice: the other device stops while its bytes still
// come, for minutes. PeerStalled is told 17 to 23 s after the stop,
// wherever between two asks it fell; the bytes that go on coming tell
// nothing, nor does the relay that forgot the device and refuses the asks;
// the device's next answer tells Moving, and a second stop is a second
// stall.
func TestAskTellsAStoppedDevice(t *testing.T) {
	t.Parallel()
	for after := 60 * time.Second; after < 66*time.Second; after += 700 * time.Millisecond {
		synctest.Test(t, func(t *testing.T) {
			a := newAsked(100 * time.Millisecond)
			defer a.end()
			time.Sleep(after)
			a.is(t, "a device that answers")
			back := a.stop()
			time.Sleep(23 * time.Second)
			a.is(t, "stopped for 23 s", PeerStalled)
			if d := a.told[0] - after; d < StallAfter || d > 23*time.Second {
				t.Fatalf("told %v after the stop, want 17 to 23 s", d)
			}
			time.Sleep(time.Minute)
			a.set(func() { a.deny = true })
			time.Sleep(time.Minute)
			a.is(t, "its bytes still coming, the relay refusing", PeerStalled)
			a.set(func() { a.deny = false })
			back()
			time.Sleep(askAgain + time.Second)
			a.is(t, "back", PeerStalled, Moving)
			a.stop()
			time.Sleep(23 * time.Second)
			a.is(t, "stopped again", PeerStalled, Moving, PeerStalled)
		})
	}
}

// TestAskTellsAStoppedDeviceOnASlowLine: where an answer takes 4 s, a stop
// is told within 23 s, where it takes 8 s within 24 s, wherever between two
// asks it fell: the next ask waits from the last one, not from its answer,
// and one on its way as an older one is answered goes on counting.
func TestAskTellsAStoppedDeviceOnASlowLine(t *testing.T) {
	t.Parallel()
	for rtt, bound := range map[time.Duration]time.Duration{4 * time.Second: 23 * time.Second, 8 * time.Second: 24 * time.Second} {
		for after := 60 * time.Second; after < 70*time.Second; after += 700 * time.Millisecond {
			synctest.Test(t, func(t *testing.T) {
				a := newAsked(rtt)
				defer a.end()
				time.Sleep(after)
				a.is(t, "a device that answers")
				a.stop()
				time.Sleep(bound)
				a.is(t, "stopped for "+bound.String()+", answers took "+rtt.String(), PeerStalled)
			})
		}
	}
}

// TestAskCountsThroughARefusal: the relay notices the stopped device before
// this side does, and refuses the asks from then on: the ones the device left
// unanswered still tell it.
func TestAskCountsThroughARefusal(t *testing.T) {
	t.Parallel()
	for after := 60 * time.Second; after < 66*time.Second; after += 700 * time.Millisecond {
		synctest.Test(t, func(t *testing.T) {
			a := newAsked(100 * time.Millisecond)
			defer a.end()
			time.Sleep(after)
			a.stop()
			time.Sleep(12 * time.Second)
			a.set(func() { a.deny = true })
			time.Sleep(11 * time.Second)
			a.is(t, "stopped for 23 s", PeerStalled)
		})
	}
}

// TestAskWaitsForASlowAnswer: answers that suddenly take 12 s, that grow to
// 22 s, that take 25 s from the first on, or that take 23 s at once because
// this side's line does (5 s to the relay), asks given up before their answer, sessions that
// open long after the first sign, or never, and asks that no longer reach
// the relay, tell nothing while the bytes come.
func TestAskWaitsForASlowAnswer(t *testing.T) {
	t.Parallel()
	type step struct{ line, rtt, open time.Duration }
	const s = time.Second
	for name, steps := range map[string][]step{
		"12 s at once":         {{0, s, 0}, {0, 12 * s, 0}},
		"growing":              {{0, s, 0}, {0, 12 * s, 0}, {0, 22 * s, 0}},
		"filling at the start": {{0, s, 0}, {0, 25 * s, 0}},
		"from the first on":    {{0, 25 * s, 0}},
		"this side's line":     {{0, s, 0}, {5 * s, 18 * s, 0}},
		"no relay":             {{0, s, 0}, {-1, s, 0}},
		"slow to open":         {{0, s, 0}, {0, 3 * s, 20 * s}, {0, 3 * s, time.Hour}},
		"past the bound":       {{0, s, 0}, {0, 14 * s, 0}, {8 * s, 32 * s, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := newAsked(steps[0].rtt)
				defer a.end()
				for i, st := range steps {
					a.set(func() { a.line, a.rtt, a.open = st.line, st.rtt, st.open })
					if i == 0 && name == "filling at the start" {
						time.Sleep(8 * time.Second) // one ask
						continue
					}
					time.Sleep(3 * time.Minute)
					a.is(t, "answers after "+st.rtt.String())
				}
			})
		})
	}
}

// TestAskWhereAnswersVary: behind a full queue one answer takes 8 s, another
// 22: the slowest of the last ones is the measure, and nothing is told.
func TestAskWhereAnswersVary(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := newAsked(12 * time.Second)
		defer a.end()
		time.Sleep(time.Minute)
		for range 10 {
			for _, rtt := range []time.Duration{12, 12, 8, 22} {
				a.set(func() { a.rtt = rtt * time.Second })
				for n := a.asks.Load(); a.asks.Load() == n; {
					time.Sleep(100 * time.Millisecond)
				}
			}
		}
		a.is(t, "answers after 8 to 22 s")
	})
}

// TestAskThatLostItsFirstPacket: of the asks a stopped device leaves
// unanswered one was 7 s late at the relay, for a packet lost. The next one
// says that the line is well, and the stop is told in time.
func TestAskThatLostItsFirstPacket(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := newAsked(100 * time.Millisecond)
		defer a.end()
		time.Sleep(61 * time.Second)
		a.stop()
		n := a.asks.Load()
		a.set(func() { a.line = 7 * time.Second })
		for a.asks.Load() == n {
			time.Sleep(100 * time.Millisecond)
		}
		time.Sleep(time.Second)
		a.set(func() { a.line = 100 * time.Millisecond })
		time.Sleep(20 * time.Second)
		a.is(t, "stopped", PeerStalled)
	})
}

// TestAskWhileTheLineFills: an ask was at the relay in 4 s and its answer
// takes 24 s, since this side's line fills its queue meanwhile: the next
// asks take 11 s to the relay, and nothing is told.
func TestAskWhileTheLineFills(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := newAsked(time.Second)
		defer a.end()
		time.Sleep(62 * time.Second)
		n := a.asks.Load()
		a.set(func() { a.line, a.rtt = 4*time.Second, 20*time.Second })
		for a.asks.Load() == n {
			time.Sleep(100 * time.Millisecond)
		}
		a.set(func() { a.line, a.rtt = 11*time.Second, 25*time.Second })
		time.Sleep(3 * time.Minute)
		a.is(t, "a line whose queue filled")
	})
}

// TestAskLeavesTheBytesRule: where asks tell nothing, the stall is the
// bytes' alone, exactly StallAfter after the last: asks that are refused,
// a transfer that is not relayed (no ask goes out), and a device that
// answered until it stopped with its last byte. Its bytes back end it at once.
func TestAskLeavesTheBytesRule(t *testing.T) {
	t.Parallel()
	for name, set := range map[string]func(a *asked){
		"refused": func(a *asked) { // after answers: one that never answered is not silent anyway
			a.set(func() { a.denyFrom = time.Now().Add(20 * time.Second) })
		},
		"not relayed": func(a *asked) { a.off.Store(true) },
		"answered":    func(*asked) {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := newAsked(100 * time.Millisecond)
				defer a.end()
				set(a)
				time.Sleep(3*time.Minute + 2*time.Second + time.Millisecond) // the last answer is older than the last byte
				a.is(t, "bytes come")
				if n := a.asks.Load(); (n == 0) != a.off.Load() || n > 41 {
					t.Fatalf("%d asks in 3 minutes, want one each 5 s at most, none when not relayed", n)
				}
				a.bytes.Store(false)
				back := a.stop()
				time.Sleep(StallAfter - 2*time.Millisecond)
				a.is(t, "before the bound")
				time.Sleep(2 * time.Millisecond)
				a.is(t, "at the bound", NetworkStalled) // no relay to hear
				back()
				a.bytes.Store(true)
				time.Sleep(time.Second)
				a.is(t, "a byte", NetworkStalled, Moving)
			})
		})
	}
}

// TestAskAnsweredIsNoStall: no byte comes for two minutes, since the
// transfer's last sessions open again, while the device answers every ask, in
// 0.1 s or in 15: nothing is told, wherever between two asks the bytes ended.
// Once it stops, the stall is told, StallAfter after its last answer, which
// came one answer's time after the stop at most.
func TestAskAnsweredIsNoStall(t *testing.T) {
	t.Parallel()
	for _, rtt := range []time.Duration{100 * time.Millisecond, 4 * time.Second, 15200 * time.Millisecond} {
		for after := 60 * time.Second; after < 68*time.Second; after += 700 * time.Millisecond {
			synctest.Test(t, func(t *testing.T) {
				a := newAsked(rtt)
				defer a.end()
				time.Sleep(after)
				a.bytes.Store(false)
				time.Sleep(2 * time.Minute)
				a.is(t, "answers after "+rtt.String()+", no byte")
				a.stop()
				time.Sleep(StallAfter + rtt)
				a.is(t, "stopped", NetworkStalled) // no relay to hear
			})
		}
	}
}

// TestAskOfADeadNetwork: this device's own network dies: no byte comes and
// no ask is answered. The asks blame nobody; the bytes' rule tells it.
func TestAskOfADeadNetwork(t *testing.T) {
	t.Parallel()
	for after := 60 * time.Second; after < 66*time.Second; after += 700 * time.Millisecond {
		synctest.Test(t, func(t *testing.T) {
			a := newAsked(100 * time.Millisecond)
			defer a.end()
			time.Sleep(after)
			a.bytes.Store(false)
			a.dead.Store(true)
			a.stop()
			time.Sleep(time.Minute)
			a.is(t, "a dead network", NetworkStalled)
			if d := a.told[0] - after; d > StallAfter {
				t.Fatalf("told %v after the end, want %v at most", d, StallAfter)
			}
		})
	}
}

// TestAskEndsWithItsContext: Ask returns once its asks did, one that
// waits for an answer included, and does nothing on no Pulse.
func TestAskEndsWithItsContext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := newAsked(0)
		a.stop()
		time.Sleep(20 * time.Second)
		at := time.Now()
		a.end()
		if d := time.Since(at); d != 0 {
			t.Fatalf("Ask returned %v after its context ended", d)
		}
		(*Pulse)(nil).Ask(t.Context(), nil, nil)
	})
}
