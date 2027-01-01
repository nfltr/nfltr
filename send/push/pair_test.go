// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// pairLab is an inbox that shows a QR and what may read it, at a relay in
// memory.
type pairLab struct {
	t    *testing.T
	n    *memnettest.Net
	c    *anonshare.Client
	door inboxgrant.Door
	key  ed25519.PrivateKey
	qr   chan inboxgrant.QR
	end  chan error
	// asked counts the times the inbox asked its person.
	asked int
}

var pairTerms = inboxgrant.Terms{Grant: "g1", Expires: 4102444800, Transfer: 1 << 30, Space: 1 << 31, Senders: 2, RelayDay: 1 << 20}

func newPairLab(t *testing.T) *pairLab {
	n := memnettest.NewNet(1)
	r := anonrelaytest.NewSim(t, n, "pair.sim", anonshare.Limits{Cap: 1 << 20, DayBytes: 1 << 20, PerHour: 100, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 20}, nil)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	a, err := capaddr.New("relay.test", der)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := capaddr.Format(a)
	if err != nil {
		t.Fatal(err)
	}
	return &pairLab{t: t, n: n, c: &anonshare.Client{Base: r.URL, Dial: anonshare.DialUpgrade, HTTP: n.HTTPClient()}, key: key,
		door: inboxgrant.Door{Name: "nas", Address: addr, Key: pub}, qr: make(chan inboxgrant.QR, 1), end: make(chan error, 1)}
}

// show runs the inbox's end and returns its QR.
func (l *pairLab) show(ctx context.Context, decide func(context.Context, inboxgrant.Device) (inboxgrant.Terms, error)) inboxgrant.QR {
	l.t.Helper()
	go func() {
		l.end <- Show(ctx, func(ctx context.Context) (anonshare.Opened, string, error) {
			o, err := l.c.Open(ctx, anonshare.KindPair, 0)
			return o, "relay.test", err
		}, l.door, l.key, func(q inboxgrant.QR) error { l.qr <- q; return nil },
			func(ctx context.Context, d inboxgrant.Device) (inboxgrant.Terms, error) {
				l.asked++
				return decide(ctx, d)
			})
	}()
	select {
	case q := <-l.qr:
		return q
	case err := <-l.end:
		l.t.Fatal(err)
	}
	return inboxgrant.QR{}
}

func aDevice(t *testing.T) inboxgrant.Device {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return inboxgrant.Device{Name: "Anna's phone", Key: pub}
}

func yes(context.Context, inboxgrant.Device) (inboxgrant.Terms, error) { return pairTerms, nil }

func pairTest(t *testing.T, f func(t *testing.T, l *pairLab)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) { f(t, newPairLab(t)) })
}

func TestPairingOverTheRelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPairLab(t)
		me := aDevice(t)
		pressed := make(chan struct{})
		var took inboxgrant.Device
		q := l.show(t.Context(), func(_ context.Context, d inboxgrant.Device) (inboxgrant.Terms, error) {
			<-pressed
			took = d
			return pairTerms, nil
		})
		text, err := inboxgrant.ParseQR(q.URL())
		if err != nil || text != q {
			t.Fatalf("the QR's text reads as another: %v", err)
		}
		d, terms, err := Read(t.Context(), l.c, q, me, func(d inboxgrant.Door) {
			if d.Name != "nas" {
				t.Errorf("asked to press Enter on %q", d.Name)
			}
			time.Sleep(PairWait - time.Second) // a person's time
			close(pressed)
		})
		if err != nil || !reflect.DeepEqual(terms, pairTerms) || d.Address != l.door.Address || !d.Key.Equal(l.door.Key) {
			t.Fatalf("the device has %+v %+v: %v", d, terms, err)
		}
		if err := <-l.end; err != nil || took.Name != me.Name || !took.Key.Equal(me.Key) {
			t.Fatalf("the inbox took %+v: %v", took, err)
		}
		// The QR is spent: whoever has a copy of it gets nothing, and the
		// person learns that it was read.
		if _, _, err := Read(t.Context(), l.c, q, aDevice(t), nil); err == nil || !strings.Contains(err.Error(), "read before") {
			t.Fatalf("a copy of the QR: %v", err)
		}
	})
}

// lateClose is the mailbox of an inbox on a starved machine: its CLOSE goes a
// second late (wait), and the reader that waited for the device to leave still reads.
type lateClose struct {
	*anonshare.HTTPMailbox
	wait func()
}

func (m lateClose) Send(ctx context.Context, f anonshare.Frame) error {
	if f.Kind == anonshare.FrameClose {
		m.wait()
	}
	return m.HTTPMailbox.Send(ctx, f)
}

func (m lateClose) Recv(ctx context.Context) (anonshare.Frame, error) {
	return m.HTTPMailbox.Recv(context.WithoutCancel(ctx))
}

// The device has its terms and ends the session before the inbox does: both are paired.
func TestPairingDeviceEndsFirst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPairLab(t)
		go func() {
			l.end <- Show(t.Context(), func(ctx context.Context) (anonshare.Opened, string, error) {
				o, err := l.c.Open(ctx, anonshare.KindPair, 0)
				if err == nil {
					o.Mailbox = lateClose{o.Mailbox.(*anonshare.HTTPMailbox), func() { time.Sleep(time.Second) }}
				}
				return o, "relay.test", err
			}, l.door, l.key, func(q inboxgrant.QR) error { l.qr <- q; return nil }, yes)
		}()
		_, terms, err := Read(t.Context(), l.c, <-l.qr, aDevice(t), func(inboxgrant.Door) {})
		if end := <-l.end; err != nil || !reflect.DeepEqual(terms, pairTerms) || end != nil {
			t.Fatalf("the device has %+v, %v; the inbox: %v", terms, err, end)
		}
	})
}

// The inbox's last word is held up, or lost with its connection, or never gets
// to the relay: the two always agree on whether they are paired.
func TestPairingLastWord(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		away   time.Duration
		cut    bool
		paired bool
	}{"held up": {away: 5 * time.Second, paired: true}, "lost": {away: time.Second, cut: true}, "no way": {away: time.Hour}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newPairLab(t)
				legs := anonrelaytest.NewLossy(1, 0, 10*time.Millisecond)
				t.Cleanup(legs.Stop)
				phone := &anonshare.Client{Base: l.c.Base, Dial: l.c.Dial, HTTP: l.c.HTTP}
				l.c.HTTP = legs.HTTPClient(l.n)
				q := l.show(t.Context(), func(context.Context, inboxgrant.Device) (inboxgrant.Terms, error) {
					time.Sleep(time.Second) // a person's time
					legs.Blackout(c.away)
					if c.cut {
						go func() {
							time.Sleep(c.away / 2)
							legs.Cut()
						}()
					}
					return pairTerms, nil
				})
				_, terms, err := Read(t.Context(), phone, q, aDevice(t), func(inboxgrant.Door) {})
				if end := <-l.end; (err == nil && reflect.DeepEqual(terms, pairTerms)) != c.paired || (end == nil) != c.paired {
					t.Errorf("the device has %+v, %v; the inbox: %v", terms, err, end)
				}
			})
		})
	}
}

func TestPairingNobodySaysYesTo(t *testing.T) {
	t.Parallel()
	for name, decide := range map[string]func(context.Context, inboxgrant.Device) (inboxgrant.Terms, error){
		"no": func(context.Context, inboxgrant.Device) (inboxgrant.Terms, error) {
			return inboxgrant.Terms{}, ErrNotPressed
		},
		"no answer": func(ctx context.Context, _ inboxgrant.Device) (inboxgrant.Terms, error) {
			<-ctx.Done()
			return inboxgrant.Terms{}, ErrNotPressed
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pairTest(t, func(t *testing.T, l *pairLab) {
				q := l.show(t.Context(), decide)
				began := time.Now()
				if _, _, err := Read(t.Context(), l.c, q, aDevice(t), func(inboxgrant.Door) {}); !errors.Is(err, ErrNotPressed) {
					t.Errorf("the device: %v", err)
				}
				if err := <-l.end; !errors.Is(err, ErrNotPressed) {
					t.Errorf("the inbox: %v", err)
				}
				if d := time.Since(began); d > PairWait+15*time.Second {
					t.Errorf("it took %s to end", d)
				}
			})
		})
	}
}

// A QR that is not the inbox's own is worth nothing, and the person at the
// inbox is not even asked.
func TestPairingWithAnotherQR(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(*inboxgrant.QR)
		device string
	}{
		"another secret": {func(q *inboxgrant.QR) { q.Secret[0]++ }, ""},
		"another key":    {func(q *inboxgrant.QR) { q.FP[0]++ }, "not the one that showed the QR"},
		"another place":  {func(q *inboxgrant.QR) { q.SID[0]++ }, "read before"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pairTest(t, func(t *testing.T, l *pairLab) {
				ctx, stop := context.WithCancel(t.Context())
				q := l.show(ctx, yes)
				c.change(&q)
				_, _, err := Read(t.Context(), l.c, q, aDevice(t), func(inboxgrant.Door) { t.Error("the device's person was asked") })
				if err == nil || !strings.Contains(err.Error(), c.device) || strings.Contains(err.Error(), "nfltr send") {
					t.Errorf("the device: %v", err)
				}
				if name == "another place" { // nobody came: the QR still waits
					stop()
				}
				if err := <-l.end; err == nil || strings.Contains(err.Error(), "nfltr send") {
					t.Errorf("the inbox: %v", err)
				}
				stop()
				if l.asked != 0 {
					t.Error("the inbox's person was asked")
				}
			})
		})
	}
}

func TestPairingEndsWithEitherSide(t *testing.T) {
	t.Parallel()
	t.Run("nobody reads", func(t *testing.T) {
		t.Parallel()
		pairTest(t, func(t *testing.T, l *pairLab) {
			l.show(t.Context(), yes)
			if err := <-l.end; err == nil || !strings.Contains(err.Error(), "10 minutes") || !strings.Contains(err.Error(), "nfltr inbox pair") {
				t.Fatalf("%v", err)
			}
		})
	})
	t.Run("the inbox stops while it asks", func(t *testing.T) {
		t.Parallel()
		pairTest(t, func(t *testing.T, l *pairLab) {
			ctx, stop := context.WithCancel(t.Context())
			q := l.show(ctx, func(ctx context.Context, _ inboxgrant.Device) (inboxgrant.Terms, error) {
				<-ctx.Done()
				return inboxgrant.Terms{}, ErrNotPressed
			})
			began := time.Now()
			_, _, err := Read(t.Context(), l.c, q, aDevice(t), func(inboxgrant.Door) { stop() })
			if err == nil || !strings.Contains(err.Error(), "not paired") || time.Since(began) > 30*time.Second {
				t.Errorf("the device, after %s: %v", time.Since(began), err)
			}
			if <-l.end == nil {
				t.Error("the inbox says it paired")
			}
		})
	})
	t.Run("the device stops while the inbox asks", func(t *testing.T) {
		t.Parallel()
		pairTest(t, func(t *testing.T, l *pairLab) {
			ctx, stop := context.WithCancel(t.Context())
			q := l.show(t.Context(), func(ctx context.Context, _ inboxgrant.Device) (inboxgrant.Terms, error) {
				<-ctx.Done()
				return inboxgrant.Terms{}, ErrNotPressed
			})
			began := time.Now()
			if _, _, err := Read(ctx, l.c, q, aDevice(t), func(inboxgrant.Door) { stop() }); !errors.Is(err, context.Canceled) {
				t.Errorf("the device: %v", err)
			}
			if err := <-l.end; err == nil || !strings.Contains(err.Error(), "stopped before you pressed Enter") || time.Since(began) > 30*time.Second {
				t.Errorf("the inbox, after %s: %v", time.Since(began), err)
			}
		})
	})
}
