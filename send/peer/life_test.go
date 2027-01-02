// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
)

// hour is nfltr.xyz's time for a relayed session.
var hour = anonshare.DefaultLimits.AppLife

// brief are the limits of a relay that carries a session for 12 minutes: what
// happens past the relay's hour, with fewer simulated minutes to wait for it.
var brief = func() anonshare.Limits {
	l := anonshare.DefaultLimits
	l.AppLife = 12 * time.Minute
	return l
}()

// cutDirect takes the way between the two sides away, or gives it back.
func (l *simLab) cutDirect(cut bool) {
	drop := func(qsimnet.Packet) bool { return true }
	if !cut {
		drop = nil
	}
	l.n.Router.(*anonrelaytest.LossRouter).SetDrop(drop)
}

// directPair is a pair on a direct path, whose joiner echoes. paired: they
// have a pairing too.
func (l *simLab) directPair(t *testing.T, paired bool) (a, b *Session) {
	t.Helper()
	a, b = l.pair(t, false)
	if paired {
		pairings(t, a, b)
	}
	go echo(b)
	l.untilDirect(t, a, b, true)
	return a, b
}

func (l *simLab) untilDirect(t *testing.T, a, b *Session, direct bool) {
	t.Helper()
	for i := 0; a.Direct() != direct || b.Direct() != direct; i++ {
		if i == 120 || a.Err() != nil || b.Err() != nil {
			t.Fatalf("direct: %v and %v (%v, %v), want %v", a.Direct(), b.Direct(), a.Err(), b.Err(), direct)
		}
		pause(time.Second)
	}
}

// pastTheHour waits until the relay holds nothing for a and b, which go on.
func (l *simLab) pastTheHour(t *testing.T, a, b *Session) {
	t.Helper()
	pause(l.life + 3*time.Minute)
	if a.Err() != nil || b.Err() != nil || !a.Direct() || !b.Direct() {
		t.Fatalf("past the relay's hour: %v and %v, direct %v and %v", a.Err(), b.Err(), a.Direct(), b.Direct())
	}
	if n := l.box.RV.Apps().Sessions; n != 0 {
		t.Fatalf("the relay holds %d places for a direct session past its hour", n)
	}
}

// ended waits for both sides' end, which is want, within d.
func ended(t *testing.T, a, b *Session, want error, d time.Duration) {
	t.Helper()
	began := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()
	for _, s := range []*Session{a, b} {
		select {
		case <-s.Done():
		case <-ctx.Done():
			t.Fatalf("a side has not ended after %v (the other: %v, %v)", d, a.Err(), b.Err())
		}
	}
	t.Logf("both ended within %v", time.Since(began))
	if !errors.Is(a.Err(), want) || !errors.Is(b.Err(), want) {
		t.Errorf("the sides ended with %v (%v) and %v (%v), want %v", a.Err(), errors.Unwrap(a.Err()), b.Err(), errors.Unwrap(b.Err()), want)
	}
}

func notWarned(t *testing.T, sides ...*Session) {
	t.Helper()
	for _, s := range sides {
		select {
		case left := <-s.Ending():
			t.Errorf("told that %v are left", left)
		default:
		}
	}
}

// A direct session has no hour, moving or quiet: it ends when it is closed.
func TestDirectPastTheHour(t *testing.T) {
	t.Parallel()
	for _, moving := range []bool{true, false} {
		t.Run(fmt.Sprintf("moving=%v", moving), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, 0)
				a, b := l.directPair(t, false)
				st, err := a.Open(t.Context(), "")
				if err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 64<<10)
				for began := time.Now(); moving && time.Since(began) < hour; pause(time.Minute) {
					if _, err := st.Write(buf); err != nil {
						t.Fatalf("after %v: %v", time.Since(began), err)
					}
					if _, err := io.ReadFull(st, buf); err != nil {
						t.Fatalf("after %v: %v", time.Since(began), err)
					}
				}
				l.pastTheHour(t, a, b)
				pause(hour)
				exchange(t, a, 3, 100_000)
				if !a.Datagrams() || !b.Datagrams() || a.SendDatagram([]byte("x")) != nil {
					t.Error("no datagrams go on the direct path")
				}
				if p, err := b.ReceiveDatagram(within(t, time.Second)); err != nil || string(p) != "x" {
					t.Errorf("a datagram past the hour: %q, %v", p, err)
				}
				notWarned(t, a, b)
				began := time.Now()
				_ = a.Close()
				<-b.Done()
				if took := time.Since(began); b.Err() != io.EOF || took > time.Second {
					t.Errorf("a Close past the hour: %v after %v, want io.EOF", b.Err(), took)
				}
			})
		})
	}
}

// Two that stored no pairing in the first hour can in the second.
func TestPairingPastTheHour(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, brief, 0)
		a, b := l.directPair(t, false)
		l.pastTheHour(t, a, b)
		pa, pb := pairings(t, a, b)
		_, _ = a.Close(), b.Close()
		a, b = both(t, meets(t.Context(), pa, l.options(false)), meets(t.Context(), pb, l.options(false)))
		go echo(b)
		exchange(t, a, 1, 1000)
	})
}

// A relayed session ends at the relay's time from the join, quiet or moving,
// and both apps are told five minutes before, in time to meet again.
func TestRelayedHour(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		life   time.Duration
		moving bool
		late   time.Duration
	}{{hour, false, 0}, {hour, true, 9 * time.Minute}, {2 * hour, true, 0}, {6 * time.Minute, false, 0}} {
		t.Run(fmt.Sprintf("%+v", c), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				lim := anonshare.DefaultLimits
				lim.AppLife = c.life
				l := newLab(t, lim, 0)
				code, a, err := Offer(t.Context(), l.options(true))
				if err != nil {
					t.Fatal(err)
				}
				pause(c.late)
				start := time.Now()
				b, err := Join(t.Context(), code, l.options(true))
				if err != nil {
					t.Fatal(err)
				}
				go echo(b)
				st, err := a.Open(t.Context(), "")
				if err != nil {
					t.Fatal(err)
				}
				read := make(chan error, 1)
				go func() {
					var err error
					for buf := make([]byte, 64<<10); c.moving && err == nil; pause(time.Minute) {
						if _, err = st.Write(buf); err == nil {
							_, err = io.ReadFull(st, buf)
						}
					}
					if err == nil {
						_, err = st.Read(make([]byte, 1))
					}
					read <- err
				}()
				warned := min(endingSoon, c.life/2)
				for _, s := range []*Session{a, b} {
					select {
					case left := <-s.Ending():
						if at := time.Since(start); left > warned || left < warned-5*time.Second || at > c.life-warned+5*time.Second {
							t.Errorf("told after %v that %v are left", at, left)
						}
					case <-s.Done():
						t.Fatalf("it ended after %v, untold: %v", time.Since(start), s.Err())
					}
				}
				ended(t, a, b, ErrOver, warned+5*time.Second)
				if d := time.Since(start); d < c.life || d > c.life+5*time.Second {
					t.Errorf("ended after %v", d)
				}
				if err := <-read; !errors.Is(err, ErrOver) {
					t.Errorf("the stream ended with %v", err)
				}
			})
		})
	}
}

// The warning is early enough for the next session, which is up before the
// relay ends this one.
func TestMeetsBeforeTheHourEnds(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		code, a, err := Offer(t.Context(), l.options(true))
		if err != nil {
			t.Fatal(err)
		}
		b, err := Join(t.Context(), code, l.options(true))
		if err != nil {
			t.Fatal(err)
		}
		pa, pb := pairings(t, a, b)
		<-a.Ending()
		<-b.Ending()
		a2, b2 := both(t, meets(t.Context(), pa, l.options(true)), meets(t.Context(), pb, l.options(true)))
		if a.Err() != nil || b.Err() != nil {
			t.Errorf("the first session ended before the next was up: %v, %v", a.Err(), b.Err())
		}
		ended(t, a, b, ErrOver, endingSoon)
		go echo(b2)
		exchange(t, a2, 1, 1000)
		_, _ = a2.Close(), b2.Close()
	})
}

// A relay that sets no time keeps a relayed session, quiet or moving.
func TestRelayWithoutTheHour(t *testing.T) {
	t.Parallel()
	for _, moving := range []bool{true, false} {
		t.Run(fmt.Sprintf("moving=%v", moving), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				lim := anonshare.DefaultLimits
				lim.AppLife = 0
				l := newLab(t, lim, 0)
				a, b := l.pair(t, true)
				go echo(b)
				for began := time.Now(); time.Since(began) < 7*time.Hour; pause(50 * time.Minute) {
					if moving {
						exchange(t, a, 1, 100_000)
					}
					if a.Err() != nil || b.Err() != nil {
						t.Fatalf("after %v: %v (%v) and %v (%v)", time.Since(began), a.Err(), errors.Unwrap(a.Err()), b.Err(), b.Err().(failure).cause)
					}
				}
				exchange(t, a, 1, 100_000)
				notWarned(t, a, b)
			})
		})
	}
}

// A direct session whose path dies past the relay's hour goes on there in a
// new box, a stream with it, and can go direct again. That box's hour ends it
// when it stays relayed, told before.
func TestFallsBackPastTheHour(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, brief, 0)
		a, b := l.directPair(t, true)
		st, err := a.Open(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		say := func(w string) {
			t.Helper()
			began := time.Now()
			if _, err := io.WriteString(st, w); err != nil {
				t.Fatalf("write %q: %v", w, err)
			}
			got := make([]byte, len(w))
			if _, err := io.ReadFull(st, got); err != nil || string(got) != w {
				t.Fatalf("read %q of %q: %v", got, w, err)
			}
			t.Logf("%q came back after %v", w, time.Since(began))
			if took := time.Since(began); took > 30*time.Second {
				t.Errorf("%q came back after %v", w, took)
			}
		}
		for range 2 {
			l.pastTheHour(t, a, b)
			say("direct")
			l.cutDirect(true)
			say("relayed")
			l.untilDirect(t, a, b, false)
			if n := l.box.RV.Apps().Sessions; n != 1 {
				t.Errorf("the relay counts %d sessions of apps, want the one it carries", n)
			}
			l.cutDirect(false)
			l.untilDirect(t, a, b, true)
			say("direct again")
		}
		l.pastTheHour(t, a, b)
		l.cutDirect(true)
		fell := time.Now()
		say("relayed for good")
		for _, s := range []*Session{a, b} {
			select {
			case left := <-s.Ending():
				if at := time.Since(fell); at < l.life-endingSoon || at > l.life-endingSoon+time.Minute || left > endingSoon {
					t.Errorf("told %v after the fall that %v are left", at, left)
				}
			case <-s.Done():
				t.Fatalf("it ended untold after %v: %v", time.Since(fell), s.Err())
			}
		}
		ended(t, a, b, ErrOver, endingSoon+10*time.Second)
	})
}

// One that falls back within the last minutes of its first hour is told then.
func TestFallsBackBeforeTheHour(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		start := time.Now()
		a, b := l.directPair(t, false)
		pause(hour - 2*time.Minute - time.Since(start))
		notWarned(t, a, b)
		l.cutDirect(true)
		for _, s := range []*Session{a, b} {
			select {
			case left := <-s.Ending():
				if left > 2*time.Minute || left < time.Minute {
					t.Errorf("told that %v are left", left)
				}
			case <-s.Done():
				t.Fatalf("it ended untold: %v", s.Err())
			}
		}
		ended(t, a, b, ErrOver, 2*time.Minute+10*time.Second)
	})
}

// No new box: with no pairing, and at a relay whose part for apps is taken,
// both sides say so soon after the path died.
func TestNoNewBox(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		full bool
		want error
	}{{"no pairing", false, ErrPathLost}, {"the pool is full", true, ErrFull}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				lim := brief
				lim.Sessions = 4 // apps: 1
				l := newLab(t, lim, 0)
				a, b := l.directPair(t, c.full)
				l.pastTheHour(t, a, b)
				if c.full {
					_, held, err := Offer(t.Context(), l.options(false))
					if err != nil {
						t.Fatalf("the place that a direct session gave back: %v", err)
					}
					defer held.Close() //nolint:errcheck
				}
				l.cutDirect(true)
				ended(t, a, b, c.want, 30*time.Second)
			})
		})
	}
}

// Remove ends the session on both sides at once, whatever it is on.
func TestRemove(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name            string
		relayed, past   bool
		byJoiner, moves bool
	}{{"relayed", true, false, false, false}, {"direct", false, false, true, false}, {"direct, past the hour", false, true, false, false}, {"direct, past the hour, moving", false, true, true, true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, brief, 0)
				a, b := l.pair(t, c.relayed)
				pa, pb := pairings(t, a, b)
				go echo(b)
				if !c.relayed {
					l.untilDirect(t, a, b, true)
				}
				if c.past {
					l.pastTheHour(t, a, b)
				}
				if c.moves {
					st, err := a.Open(t.Context(), "")
					if err != nil {
						t.Fatal(err)
					}
					go io.Copy(io.Discard, st) //nolint:errcheck
					go func() { _, _ = io.Copy(st, io.LimitReader(endless{}, 1<<30)) }()
					pause(time.Second)
				}
				by, other := a, b
				if c.byJoiner {
					by, other = b, a
				}
				began := time.Now()
				removed := make(chan struct{})
				go func() { _ = by.Remove(); close(removed) }()
				<-other.Done()
				if took := time.Since(began); took > time.Second {
					t.Errorf("the other side ended after %v", took)
				}
				<-removed
				ended(t, a, b, ErrRemoved, time.Second)
				l.freed(t)
				_ = pb // the other side kept its own, and meets nobody
				if m := <-meets(within(t, time.Minute), pb, l.options(false)); !errors.Is(m.err, ErrAbsent) {
					t.Errorf("the removed side's Meet: %v", m.err)
				}
				_ = pa
			})
		})
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }

// A side that is gone for good is let go past the hour too, and the relay then
// holds nothing of the session.
func TestSilentPeerPastTheHour(t *testing.T) {
	t.Parallel()
	for _, paired := range []bool{true, false} {
		for _, who := range []string{"offerer", "joiner"} {
			t.Run(fmt.Sprintf("paired=%v/%s", paired, who), func(t *testing.T) {
				t.Parallel()
				inBubble(t, func(t *testing.T) {
					p := newOutagePairOn(t, brief, false, false)
					want := ErrPathLost
					if paired {
						pairings(t, p.a, p.b)
						want = ErrPeerGone
					}
					p.l.pastTheHour(t, p.a, p.b)
					p.lose(who, 100*time.Hour)
					ended(t, p.a, p.b, want, goneWithin+30*time.Second)
					p.l.freed(t)
				})
			})
		}
	}
}

// An outage past the hour that ends the direct path for a while: the session
// goes on once the network is back.
func TestNoNetworkPastTheHour(t *testing.T) {
	t.Parallel()
	for _, who := range []string{"both", "offerer", "joiner"} {
		t.Run(who, func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				p := newOutagePairOn(t, brief, false, false)
				pairings(t, p.a, p.b)
				go echo(p.b)
				p.l.pastTheHour(t, p.a, p.b)
				p.lose(who, 40*time.Second)
				pause(40 * time.Second)
				began := time.Now()
				exchange(t, p.a, 1, 1000)
				t.Logf("back after %v", time.Since(began))
			})
		})
	}
}

// Programs that do not end when the relay says so get nothing more carried:
// the relay ends the session, not they.
func TestChangedProgramCannotOutstayTheRelay(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		o := l.options(true)
		o.lab.stays = true
		code, a, err := Offer(t.Context(), o)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		b, err := Join(t.Context(), code, o)
		if err != nil {
			t.Fatal(err)
		}
		go echo(b)
		st, err := a.Open(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		var last time.Time
		for buf := make([]byte, 64<<10); err == nil; pause(5 * time.Second) {
			if _, err = st.Write(buf); err == nil {
				if _, err = io.ReadFull(st, buf); err == nil {
					last = time.Now()
				}
			}
		}
		if d := last.Sub(start); d < hour-10*time.Second || d > hour+10*time.Second {
			t.Errorf("the relay carried it for %v", d)
		}
		carried := l.box.RV.Apps()
		if carried.Sessions != 0 {
			t.Errorf("it holds %d places", carried.Sessions)
		}
		<-a.Done()
		<-b.Done()
	})
}

// A relay that restarts ends no direct session.
func TestRelayRestartWhileDirect(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		a, b := l.directPair(t, true)
		l.box.Restart()
		pause(10 * time.Minute)
		exchange(t, a, 1, 1000)
		if !a.Direct() || !b.Direct() {
			t.Errorf("direct: %v and %v", a.Direct(), b.Direct())
		}
	})
}
