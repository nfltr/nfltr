// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/spf13/viper"
)

type met struct {
	s   *Session
	err error
}

// meets calls Meet on one side, and is how it ends: in an hour at the latest,
// or a fault that keeps the two apart hangs its test.
func meets(ctx context.Context, p Pairing, o Options) <-chan met {
	c := make(chan met, 1)
	go func() {
		ctx, cancel := context.WithTimeout(ctx, time.Hour)
		defer cancel()
		s, err := Meet(ctx, p, o)
		c <- met{s, err}
	}()
	return c
}

// pairings is what both sides of a session keep.
func pairings(t *testing.T, a, b *Session) (host, guest Pairing) {
	t.Helper()
	c := make(chan error, 1)
	go func() {
		var err error
		guest, err = b.Pairing(t.Context())
		c <- err
	}()
	host, err := a.Pairing(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := <-c; err != nil {
		t.Fatal(err)
	}
	return host, guest
}

// paired is a pair on l that ended, its two programs too: all that is left is
// what each side stored.
func (l *simLab) paired(t *testing.T) (host, guest Pairing) {
	t.Helper()
	a, b := l.pair(t, true)
	host, guest = pairings(t, a, b)
	_, _ = a.Close(), b.Close()
	l.freed(t)
	return host, guest
}

// freed waits until the relay holds no session of an app: one that both sides
// closed at once can keep its place for the minute of anonshare.Abandon.
func (l *simLab) freed(t *testing.T) {
	t.Helper()
	for began := time.Now(); l.box.RV.Apps().Sessions > 0; pause(time.Second) {
		if time.Since(began) > 2*time.Minute {
			t.Fatal("the relay keeps a session that ended")
		}
	}
}

// both is a meeting that came about: its two sessions.
func both(t *testing.T, host, guest <-chan met) (a, b *Session) {
	t.Helper()
	ma, mb := <-host, <-guest
	if ma.err != nil || mb.err != nil {
		t.Fatalf("Meet: the host %v (%v), the guest %v (%v)", ma.err, errors.Unwrap(ma.err), mb.err, errors.Unwrap(mb.err))
	}
	t.Cleanup(func() { _, _ = ma.s.Close(), mb.s.Close() })
	return ma.s, mb.s
}

func within(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), d)
	t.Cleanup(cancel)
	return ctx
}

// absentAfter checks a Meet that waited alone for d.
func absentAfter(t *testing.T, who string, m met, began time.Time, d time.Duration) {
	t.Helper()
	if took := time.Since(began); !errors.Is(m.err, ErrAbsent) || !errors.Is(m.err, context.DeadlineExceeded) || took > d+5*time.Second {
		t.Errorf("%s: %v after %v, want ErrAbsent after %v", who, m.err, took, d)
	}
}

// Two that paired once meet with no code after both restarted, whoever comes
// first, on a direct path and through the relay alone, with loss too. The
// session is an app's at the relay, and nothing is while one waits.
func TestMeet(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		relayOnly   bool
		loss        float64
		host, guest time.Duration // when each comes
	}{
		{false, 0, 0, 0}, {true, 0, 0, 0}, {false, 0.02, 0, 0}, {true, 0.02, 0, 0},
		{false, 0, 0, 10 * time.Minute}, {true, 0, 0, 10 * time.Minute}, {false, 0, 10 * time.Minute, 0}, {true, 0.02, 10 * time.Minute, 0},
	} {
		t.Run(fmt.Sprintf("%+v", c), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, c.loss)
				pa, pb := l.paired(t)
				if c.relayOnly {
					l.udp.Store(0)
				}
				var host, guest <-chan met
				if c.host <= c.guest {
					host = meets(t.Context(), pa, l.options(c.relayOnly))
				} else {
					guest = meets(t.Context(), pb, l.options(c.relayOnly))
				}
				if late := max(c.host, c.guest); late > 0 {
					pause(late)
					if n := l.box.RV.Apps().Sessions; n != 0 {
						t.Errorf("%d sessions at the relay while one side waits", n)
					}
				}
				second := time.Now()
				if host == nil {
					host = meets(t.Context(), pa, l.options(c.relayOnly))
				} else {
					guest = meets(t.Context(), pb, l.options(c.relayOnly))
				}
				a, b := both(t, host, guest)
				if took := time.Since(second); took > askAgain+5*time.Second {
					t.Errorf("met %v after the second came", took)
				}
				if n := l.box.RV.Apps().Sessions; n != 1 {
					t.Errorf("the relay counts %d sessions of apps, want the meeting's", n)
				}
				go echo(b)
				exchange(t, a, 3, 50_000)
				for i := 0; !c.relayOnly && !(a.Direct() && b.Direct()); i++ {
					if i == 60 {
						t.Fatal("no direct path in a minute")
					}
					pause(time.Second)
				}
				if n := l.udp.Load(); c.relayOnly && n != 0 {
					t.Errorf("%d datagrams between two that stay on the relay", n)
				}
				for _, s := range []struct {
					s    *Session
					want Pairing
				}{{a, pa}, {b, pb}} {
					if got, err := s.s.Pairing(t.Context()); err != nil || !bytes.Equal(got, s.want) {
						t.Errorf("a met session's Pairing is another: %v", err)
					}
				}
			})
		})
	}
}

// When the relay's hour is over both call Meet, and have another.
func TestMeetAfterTheHour(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		a, b := l.pair(t, true)
		pa, pb := pairings(t, a, b)
		for hour := range 3 {
			<-a.Done()
			<-b.Done()
			if !errors.Is(a.Err(), ErrOver) || !errors.Is(b.Err(), ErrOver) {
				t.Fatalf("hour %d ended %v and %v", hour, a.Err(), b.Err())
			}
			began := time.Now()
			a, b = both(t, meets(t.Context(), pa, l.options(true)), meets(t.Context(), pb, l.options(true)))
			t.Logf("met again after %v", time.Since(began))
			go echo(b)
			exchange(t, a, 1, 1000)
		}
	})
}

// One side alone waits until its ctx ends, and is told that the other did not
// come, or that there is no relay.
func TestMeetAlone(t *testing.T) {
	t.Parallel()
	for _, who := range []string{"host", "guest"} {
		t.Run(who, func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, 0)
				p, pb := l.paired(t)
				if who == "guest" {
					p = pb
				}
				began := time.Now()
				absentAfter(t, who, <-meets(within(t, 5*time.Minute), p, l.options(false)), began, 5*time.Minute)

				ctx, cancel := context.WithCancel(t.Context())
				c := meets(ctx, p, l.options(false))
				pause(time.Minute)
				cancel()
				if m := <-c; m.err != context.Canceled {
					t.Errorf("a Meet that was cancelled: %v", m.err)
				}

				o := l.options(false)
				down := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no network") }
				o.lab.nf1.DialRelay = func(context.Context, string) (net.Conn, error) { return down(nil, "", "") } //nolint:staticcheck // not read
				o.lab.agent = func(ctx context.Context) context.Context { return agenttest.WithDialRelay(ctx, down) }
				if m := <-meets(within(t, time.Minute), p, o); !errors.Is(m.err, ErrRelay) || !errors.Is(m.err, context.DeadlineExceeded) {
					t.Errorf("with no relay: %v, want ErrRelay", m.err)
				}
			})
		})
	}
}

// A side that deleted the pairing is not reached by the other, while it meets a
// third; a Meet that was ended lets nobody in any more.
func TestMeetRemoved(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		pa, pb := l.paired(t)
		pa2, pc := l.paired(t)
		ctx, forget := context.WithCancel(t.Context())
		waits := meets(ctx, pa, l.options(false))
		pause(time.Minute)
		forget() // and the bytes of pa are gone
		if m := <-waits; m.s != nil {
			t.Fatal("met nobody, and has a session")
		}
		began := time.Now()
		removed := meets(within(t, 3*time.Minute), pb, l.options(false))
		a, c := both(t, meets(t.Context(), pa2, l.options(false)), meets(t.Context(), pc, l.options(false)))
		go echo(c)
		exchange(t, a, 1, 1000)
		absentAfter(t, "the removed guest", <-removed, began, 3*time.Minute)

		began = time.Now() // the guest's side forgot pc
		_, _ = a.Close(), c.Close()
		absentAfter(t, "the removed host", <-meets(within(t, 3*time.Minute), pa2, l.options(false)), began, 3*time.Minute)
	})
}

// Who has the address and not the guest's key gets no session, no answer and no
// address of the host; the guest meets beside them.
func TestMeetStranger(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		pa, pb := l.paired(t)
		k, err := pb.open()
		if err != nil {
			t.Fatal(err)
		}
		k.Key = bytes.Repeat([]byte{7}, ed25519.SeedSize)
		thief, _ := json.Marshal(k)

		host := meets(t.Context(), pa, l.options(false))
		pause(5 * time.Second)
		l.udp.Store(0)
		began := time.Now()
		absentAfter(t, "a stranger", <-meets(within(t, time.Minute), thief, l.options(false)), began, time.Minute)
		d, err := nfnet.NewDialer(l.options(false).config())
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		dctx := l.options(false).lab.agent(within(t, time.Minute))
		if c, err := d.DialTarget(dctx, nfnet.Target{Kind: nfnet.AddressTarget, Address: k.addr}, nfnet.DialOptions{Direct: nfnet.DirectOn}); err == nil {
			_ = c.Reset()
			t.Error("a stranger has a session to the host's address")
		}
		if n := l.udp.Load(); n != 0 {
			t.Errorf("%d datagrams between the host and a stranger", n)
		}
		if n := l.box.RV.Apps().Sessions; n != 0 {
			t.Errorf("%d sessions opened for a stranger", n)
		}
		a, b := both(t, host, meets(t.Context(), pb, l.options(false)))
		go echo(b)
		exchange(t, a, 1, 1000)
	})
}

// Of two calls with one guest's pairing one has the host's session, and the
// other none: no two sessions that each believe they are the one.
func TestMeetTwice(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		pa, pb := l.paired(t)
		one, two := meets(within(t, 2*time.Minute), pb, l.options(false)), meets(within(t, 2*time.Minute), pb, l.options(false))
		host := <-meets(t.Context(), pa, l.options(false))
		m1, m2 := <-one, <-two
		if host.err != nil || (m1.err == nil) == (m2.err == nil) {
			t.Fatalf("the host %v, the two calls %v and %v: want one session", host.err, m1.err, m2.err)
		}
		if m1.err != nil {
			m1, m2 = m2, m1
		}
		defer host.s.Close()
		defer m1.s.Close()
		if !errors.Is(m2.err, ErrAbsent) {
			t.Errorf("the other call: %v, want ErrAbsent", m2.err)
		}
		if n := l.box.RV.Apps().Sessions; n != 1 {
			t.Errorf("%d sessions at the relay, want 1", n)
		}
		go echo(m1.s)
		exchange(t, host.s, 1, 1000)
	})
}

// A guest whose program ended after the host's answer asks again and has the
// same session's code; once that code was spoiled, a new one.
func TestMeetLostAnswer(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		pa, pb := l.paired(t)
		k, err := pb.open()
		if err != nil {
			t.Fatal(err)
		}
		host := meets(t.Context(), pa, l.options(false))
		pause(5 * time.Second)
		o := l.options(false)
		d, err := nfnet.NewDialer(o.config())
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		ask := func() string {
			code, err := o.ask(t.Context(), d, k)
			if err != nil {
				t.Fatal(err)
			}
			return code
		}
		code := ask()
		if again := ask(); again != code {
			t.Error("asked again, the host offers another session beside the first")
		}
		number, _, _ := strings.Cut(code, "-")
		wrong, _, err := anonshare.NewCode(number)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Join(t.Context(), wrong, o); err == nil {
			t.Fatal("joined with a wrong code")
		}
		a, b := both(t, host, meets(within(t, time.Minute), pb, l.options(false)))
		go echo(b)
		exchange(t, a, 1, 1000)
	})
}

// A relay that restarted knows neither side: they meet all the same, also when
// one waited through it.
func TestMeetRelayRestart(t *testing.T) {
	t.Parallel()
	for _, waits := range []string{"nobody", "host", "guest"} {
		t.Run(waits, func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, 0)
				pa, pb := l.paired(t)
				var now atomic.Pointer[relaycoretest.Relay]
				now.Store(l.nf1)
				options := func() Options { // every connection on l.mid, to the relay as it is now
					o := l.options(false)
					via := o.lab.http.Transport.(*http.Transport).DialContext
					o.lab.nf1.DialRelay = func(ctx context.Context, _ string) (net.Conn, error) { return via(ctx, "tcp", now.Load().Proxy) }
					o.lab.agent = func(ctx context.Context) context.Context {
						return agenttest.WithDirectNet(agenttest.WithDialRelay(ctx, func(ctx context.Context, _, _ string) (net.Conn, error) {
							return via(ctx, "tcp", now.Load().GRPC)
						}), func() net.PacketConn { return l.n.ListenUDP() })
					}
					return o
				}
				var host, guest <-chan met
				switch waits {
				case "host":
					host = meets(t.Context(), pa, options())
				case "guest":
					guest = meets(t.Context(), pb, options())
				}
				pause(time.Minute)
				l.box.Restart()
				now.Store(relaycoretest.NewSimShares(t, l.n, "192.0.2.2", l.box.RV))
				l.mid.Cut()
				pause(time.Minute)
				if host == nil {
					host = meets(t.Context(), pa, options())
				}
				if guest == nil {
					guest = meets(t.Context(), pb, options())
				}
				a, b := both(t, host, guest)
				go echo(b)
				exchange(t, a, 1, 1000)
			})
		})
	}
}

// A meeting counts in the apps' part of the relay as any session: with that
// taken both sides are told so, and a share that is no app's completes beside
// it.
func TestMeetFull(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		lim := anonshare.DefaultLimits
		lim.Sessions = 4 // apps: 1
		l := newLab(t, lim, 0)
		pa, pb := l.paired(t)
		_, held, err := Offer(t.Context(), l.options(false))
		if err != nil {
			t.Fatal(err)
		}
		host, guest := meets(t.Context(), pa, l.options(false)), meets(t.Context(), pb, l.options(false))
		if a, b := <-host, <-guest; !errors.Is(a.err, ErrFull) || !errors.Is(b.err, ErrFull) {
			t.Errorf("past the apps' part: %v and %v, want ErrFull", a.err, b.err)
		}

		o := l.options(true)
		o.lab.plain = true
		code, a, err := Offer(t.Context(), o)
		if err != nil {
			t.Fatalf("a share beside a full pool: %v", err)
		}
		b, err := Join(t.Context(), code, l.options(true))
		if err != nil {
			t.Fatalf("a share beside a full pool: %v", err)
		}
		go echo(b)
		exchange(t, a, 2, 1_000_000)
		if n := l.box.RV.Apps().Sessions; n != 1 {
			t.Errorf("the apps hold %d, want the one held", n)
		}
		_, _, _ = a.Close(), b.Close(), held.Close()
		l.freed(t)

		a, b = both(t, meets(t.Context(), pa, l.options(false)), meets(t.Context(), pb, l.options(false)))
		if _, _, err := Offer(t.Context(), l.options(false)); !errors.Is(err, ErrFull) {
			t.Errorf("an Offer beside a meeting that fills the part: %v, want ErrFull", err)
		}
		_, _ = a.Close(), b.Close()
	})
}

// A network has so many addresses waiting at once (nf1.parked.source_max): one
// more is ErrBusy.
func TestMeetManyWait(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		ctx, cancel := context.WithCancel(t.Context())
		var waits []<-chan met
		n := viper.GetInt("nf1.parked.source_max")
		for i := range n + 1 {
			p, _ := l.paired(t)
			pause(2 * time.Minute) // nf1.anon.source_rate
			if i == n {
				if m := <-meets(within(t, time.Minute), p, l.options(false)); !errors.Is(m.err, ErrBusy) {
					t.Errorf("address %d: %v, want ErrBusy", i+1, m.err)
				}
				break
			}
			waits = append(waits, meets(ctx, p, l.options(false)))
		}
		cancel()
		for _, c := range waits {
			if m := <-c; m.err != context.Canceled {
				t.Errorf("one that waited: %v", m.err)
			}
		}
	})
}

// Bytes that are no pairing are refused, and a pairing prints as none.
func TestPairingBytes(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		pa, pb := l.paired(t)
		for _, p := range []Pairing{nil, {}, Pairing("{}"), pa[:len(pa)-1], pb[:len(pb)/2], bytes.Replace(pb, []byte(`"v":1`), []byte(`"v":2`), 1)} {
			if _, err := Meet(t.Context(), p, l.options(false)); !errors.Is(err, ErrPairing) {
				t.Errorf("Meet with %d bytes: %v, want ErrPairing", len(p), err)
			}
		}
		if got := fmt.Sprintf("%v %s", pa, pb); strings.Contains(got, "nf1") || strings.Contains(got, "123") {
			t.Errorf("a pairing prints as %q", got)
		}
	})
}

// A word of the other side that is no pairing's ends the session, and never
// has this side keep another relay's address.
func TestForeignPairWord(t *testing.T) {
	t.Parallel()
	for name, word := range map[string]func(Pairing) string{
		"short key":     func(Pairing) string { return "abc" },
		"empty":         func(Pairing) string { return "" },
		"no address":    func(Pairing) string { return "nf1nothing" },
		"another relay": func(p Pairing) string { k, _ := p.open(); return k.Address },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, 0)
				elsewhere, _ := l.paired(t)
				a, b := l.pair(t, true)
				from, to := a, b
				if name == "short key" || name == "empty" {
					from, to = b, a
				}
				if name == "another relay" {
					to.o.Relay = "other.test"
				}
				if err := from.ready(t.Context()); err != nil {
					t.Fatal(err)
				}
				from.say(wordPair+word(elsewhere), true) // false when the word ended the session first
				synctest.Wait()                          // it is read: the one that this side's own draws does not overtake it
				select {
				case <-to.pairs.got:
					t.Error("it took the word")
				default:
				}
				if p, err := to.Pairing(t.Context()); err == nil || p != nil {
					t.Errorf("Pairing: %v, want an error", err)
				}
				<-to.Done()
			})
		})
	}
}
