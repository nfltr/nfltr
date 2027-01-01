// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
	"github.com/spf13/viper"
)

// exchange opens n streams from a to b (which echoes) at once, sends size
// bytes on each with a half close, and checks what comes back.
func exchange(t *testing.T, a *Session, n, size int) {
	t.Helper()
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			st, err := a.Open(t.Context(), "")
			if err != nil {
				t.Errorf("stream %d: Open: %v", i, err)
				return
			}
			want := bytes.Repeat([]byte(fmt.Sprintf("%04d", i)), size/4)
			wg.Go(func() {
				_, werr := st.Write(want)
				if err := errors.Join(werr, st.CloseWrite()); err != nil {
					t.Errorf("stream %d: write: %v", i, err)
				}
			})
			got, err := io.ReadAll(st)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("stream %d: read %d bytes of %d, %v", i, len(got), len(want), err)
			}
			_ = st.Close()
		})
	}
	wg.Wait()
}

// Many streams carry bytes both ways, opened by either side, on a direct
// path and through the relay alone, with loss on the way too.
func TestStreams(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name      string
		relayOnly bool
		loss      float64
	}{{"direct", false, 0}, {"direct, loss", false, 0.02}, {"relay only", true, 0}, {"relay only, loss", true, 0.02}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, c.loss)
				a, b := l.pair(t, c.relayOnly)
				go echo(b)
				exchange(t, a, 1, 4)
				for i := 0; !c.relayOnly && !(a.Direct() && b.Direct()); i++ {
					if i == 60 {
						t.Fatal("no direct path in a minute")
					}
					pause(time.Second)
				}
				exchange(t, a, 20, 100_000)
				if a.Direct() == c.relayOnly || b.Direct() == c.relayOnly {
					t.Errorf("direct: %v and %v, RelayOnly %v", a.Direct(), b.Direct(), c.relayOnly)
				}
			})
		})
	}
}

// RelayOnly on one side keeps each side's address from the other: neither
// sends the other a datagram, as both do where neither set it.
func TestRelayOnlyOfOneSide(t *testing.T) {
	t.Parallel()
	for _, c := range [][2]bool{{true, false}, {false, true}, {false, false}} {
		t.Run(fmt.Sprintf("offerer=%v joiner=%v", c[0], c[1]), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, 0)
				a, b := l.pairOf(t, c[0], c[1])
				go echo(b)
				for range 12 {
					exchange(t, a, 1, 100_000)
					pause(5 * time.Second)
				}
				want := !c[0] && !c[1]
				if n := l.udp.Load(); (n > 0) != want || a.Direct() != want || b.Direct() != want {
					t.Errorf("%d datagrams between the sides, direct %v and %v; want any: %v", n, a.Direct(), b.Direct(), want)
				}
			})
		})
	}
}

// Both sides open streams, and each Accept gives them in the order they were
// opened though nothing was written on them.
func TestBothOpenInOrder(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		a, b := l.pair(t, true)
		for _, s := range [][2]*Session{{a, b}, {b, a}} {
			var out []*Stream
			for range 50 {
				st, err := s[0].Open(t.Context(), "")
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, st)
			}
			for i := range out {
				st, err := s[1].Accept(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				go func() { _, _ = fmt.Fprint(out[i], i); _ = out[i].Close() }()
				if got, err := io.ReadAll(st); err != nil || string(got) != fmt.Sprint(i) {
					t.Fatalf("stream %d read %q, %v", i, got, err)
				}
			}
		}
	})
}

// The stream past the most a session holds is refused at once, the session
// goes on, and one that closes makes room.
func TestManyStreams(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		a, b := l.pair(t, true)
		go echo(b)
		var first *Stream
		for i := range link.DefaultMaxSessions {
			st, err := a.Open(t.Context(), "")
			if err != nil {
				t.Fatalf("stream %d: %v", i, err)
			}
			if first == nil {
				first = st
			}
		}
		if _, err := a.Open(t.Context(), ""); err != ErrStreams {
			t.Errorf("one more: %v, want ErrStreams", err)
		}
		_ = first.Close()
		pause(time.Second)
		exchange(t, a, 1, 4000)
	})
}

// Close ends both sides: what was written arrives, then the other side's
// Accept is io.EOF.
func TestClose(t *testing.T) {
	t.Parallel()
	for _, relayOnly := range []bool{true, false} {
		t.Run(fmt.Sprintf("relayOnly=%v", relayOnly), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, 0)
				a, b := l.pair(t, relayOnly)
				pause(10 * time.Second)
				st, err := b.Open(t.Context(), "")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(st, "last words"); err != nil {
					t.Fatal(err)
				}
				if err := b.Close(); err != nil {
					t.Fatal(err)
				}
				in, err := a.Accept(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if got, err := io.ReadAll(in); err != nil || string(got) != "last words" {
					t.Errorf("read %q, %v", got, err)
				}
				if _, err := a.Accept(t.Context()); err != io.EOF {
					t.Errorf("Accept after the other side's Close: %v, want io.EOF", err)
				}
				if _, err := b.Open(t.Context(), ""); !errors.Is(err, net.ErrClosed) {
					t.Errorf("Open after Close: %v, want net.ErrClosed", err)
				}
			})
		})
	}
}

// A session ends an hour after its Offer on both sides, a read that waits
// with it, quiet or moving, direct or relayed, joined late or not.
func TestOver(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		relayOnly, moving bool
		late              time.Duration
	}{{true, false, 0}, {true, true, 9 * time.Minute}, {false, false, 9 * time.Minute}, {false, true, 0}} {
		t.Run(fmt.Sprintf("%+v", c), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, 0)
				start := time.Now()
				code, a, err := Offer(t.Context(), l.options(c.relayOnly))
				if err != nil {
					t.Fatal(err)
				}
				pause(c.late)
				b, err := Join(t.Context(), code, l.options(c.relayOnly))
				if err != nil {
					t.Fatal(err)
				}
				go echo(b)
				lasted := make(chan time.Duration, 1)
				go func() { <-a.Done(); <-b.Done(); lasted <- time.Since(start) }()
				st, err := a.Open(t.Context(), "")
				if err != nil {
					t.Fatal(err)
				}
				for buf := make([]byte, 64<<10); c.moving && err == nil; pause(20 * time.Second) {
					if _, err = st.Write(buf); err == nil {
						_, err = io.ReadFull(st, buf)
					}
				}
				if !c.moving {
					_, err = st.Read(make([]byte, 1))
				}
				d := <-lasted
				if !errors.Is(err, ErrOver) || !errors.Is(a.Err(), ErrOver) || !errors.Is(b.Err(), ErrOver) {
					t.Errorf("the stream ended %v, the sides %v and %v; want ErrOver", err, a.Err(), b.Err())
				}
				if d < life || d > life+5*time.Second {
					t.Errorf("ended after %v", d)
				}
			})
		})
	}
}

// A wrong code spends the offer's one attempt: both sides are told, and the
// right code no longer works.
func TestWrongCode(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		code, a, err := Offer(t.Context(), l.options(false))
		if err != nil {
			t.Fatal(err)
		}
		wrong := strings.SplitAfterN(code, "-", 2)[0] + "abandon-abandon-abandon"
		if _, err := Join(t.Context(), wrong, l.options(false)); !errors.Is(err, ErrCode) {
			t.Errorf("Join with a wrong code: %v, want ErrCode", err)
		}
		if _, err := a.Accept(t.Context()); !errors.Is(err, ErrGuess) {
			t.Errorf("the offer after a wrong code: %v, want ErrGuess", err)
		}
		for _, code := range []string{code, "nonsense", "12-abandon-abandon-abandon"} {
			if _, err := Join(t.Context(), code, l.options(false)); !errors.Is(err, ErrCode) {
				t.Errorf("Join %q: %v, want ErrCode", code, err)
			}
		}
	})
}

// The other side hears that its code is wrong also when the offering program
// closes its session and exits at once: Close returns only once the relay has
// the refusal. The other side waited 33 s and then read ErrPeerGone.
func TestWrongCodeThenExit(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		own := anonrelaytest.NewLossy(1, 0, 600*time.Millisecond) // more than the listener takes to close
		o := l.options(false)
		o.lab.http = own.HTTPClient(l.n)
		code, a, err := Offer(t.Context(), o)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			_, _ = a.Accept(context.Background())
			_ = a.Close()
			own.Stop() // the exit: what is on its way is lost
		}()
		start := time.Now()
		wrong := strings.SplitAfterN(code, "-", 2)[0] + "abandon-abandon-abandon"
		if _, err := Join(t.Context(), wrong, l.options(false)); !errors.Is(err, ErrCode) || time.Since(start) > 10*time.Second {
			t.Errorf("Join with a wrong code: %v after %v, want ErrCode", err, time.Since(start))
		}
	})
}

// An offer nobody joins ends after 10 minutes.
func TestUnused(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		_, a, err := Offer(t.Context(), l.options(false))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Accept(t.Context()); !errors.Is(err, ErrUnused) {
			t.Errorf("Accept: %v, want ErrUnused", err)
		}
	})
}

// A relayed session past the relay's bytes for it ends with ErrBudget.
func TestBudget(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		lim := anonshare.DefaultLimits
		lim.Cap = 1 << 20
		l := newLab(t, lim, 0)
		a, b := l.pair(t, true)
		go echo(b)
		st, err := a.Open(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = io.Copy(io.Discard, st) }()
		for err == nil {
			_, err = st.Write(make([]byte, 64<<10))
		}
		<-b.Done()
		if !errors.Is(err, ErrBudget) || !errors.Is(b.Err(), ErrBudget) {
			t.Errorf("the write ended %v, the other side %v; want ErrBudget", err, b.Err())
		}
	})
}

// slowly is o with a data connection to the relay of its own, d each way: the
// relay hears this side's box first.
func (l *simLab) slowly(t *testing.T, o Options, d time.Duration) Options {
	t.Helper()
	slow := anonrelaytest.NewLossy(1, 0, d)
	t.Cleanup(slow.Stop)
	dial := slow.HTTPClient(l.n).Transport.(*http.Transport).DialContext
	o.lab.nf1.DialRelay = func(ctx context.Context, _ string) (net.Conn, error) { return dial(ctx, "tcp", l.nf1.Proxy) }
	return o
}

// blockUDP leaves the sides no direct path.
func (l *simLab) blockUDP() {
	blocked := anonrelaytest.NewLossRouter(1, 0, 0)
	blocked.SetDrop(func(qsimnet.Packet) bool { return true })
	l.n.Router = blocked
}

// Close ends a relayed session's connection before its box: the relay carries
// the one only while the other lives, and cut it in the middle of its end,
// which held Close for 15 s and more.
func TestCloseWithoutADirectPath(t *testing.T) {
	t.Parallel()
	for _, closes := range []string{"both", "offerer", "joiner"} {
		t.Run(closes, func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, 0)
				l.blockUDP()
				code, a, err := Offer(t.Context(), l.options(false))
				if err != nil {
					t.Fatal(err)
				}
				b, err := Join(t.Context(), code, l.slowly(t, l.options(false), 100*time.Millisecond))
				if err != nil {
					t.Fatal(err)
				}
				go echo(a)
				exchange(t, b, 1, 4000)
				var wg sync.WaitGroup
				for name, s := range map[string]*Session{"offerer": a, "joiner": b} {
					wg.Go(func() {
						start := time.Now()
						if closes == name || closes == "both" {
							_ = s.Close()
						}
						<-s.gone
						if d := time.Since(start); d > 3*time.Second {
							t.Errorf("the %s's end took %v", name, d)
						}
					})
				}
				wg.Wait()
			})
		})
	}
}

// A session that ended lets its Close return within seconds, whichever of
// one side's last writes is the last to arrive: a lost acknowledgement, whose
// sender is gone, held it for up to 27 s.
func TestCloseWhenTheLastWritesAreLost(t *testing.T) {
	t.Parallel()
	for arrive := range int64(10) {
		t.Run(fmt.Sprintf("arrive=%d", arrive), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, 0)
				l.blockUDP()
				code, a, err := Offer(t.Context(), l.options(false))
				if err != nil {
					t.Fatal(err)
				}
				var left atomic.Int64
				left.Store(math.MaxInt64)
				o := l.options(false)
				o.lab.nf1.DialRelay = func(ctx context.Context, _ string) (net.Conn, error) {
					c, err := l.dial(ctx, "tcp", l.nf1.Proxy)
					if err != nil {
						return nil, err
					}
					return muted{c, &left}, nil
				}
				b, err := Join(t.Context(), code, o)
				if err != nil {
					t.Fatal(err)
				}
				go echo(a)
				exchange(t, b, 1, 4000)
				left.Store(arrive)
				var wg sync.WaitGroup
				for name, s := range map[string]*Session{"offerer": a, "joiner": b} {
					ended := make(chan time.Time, 1)
					wg.Go(func() { <-s.Done(); ended <- time.Now() })
					wg.Go(func() {
						_ = s.Close()
						if d := time.Since(<-ended); d > 2*closeWait+time.Second {
							t.Errorf("the %s's Close took %v after the session's end, want at most %v", name, d, 2*closeWait)
						}
					})
				}
				wg.Wait()
			})
		})
	}
}

// muted is a connection that loses what is written to it after the next
// left writes.
type muted struct {
	net.Conn
	left *atomic.Int64
}

func (m muted) Write(p []byte) (int, error) {
	if m.left.Add(-1) < 0 {
		return len(p), nil
	}
	return m.Conn.Write(p)
}

// A side that vanished, its program killed, ends the other's session.
func TestPeerGone(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		a, b := l.pair(t, true)
		b.end(errLost) // no Close, no word
		pause(time.Second)
		opened := make(chan error, 1) // Open while the end is not known yet
		go func() { _, err := a.Open(context.Background(), ""); opened <- err }()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		if _, err := a.Accept(ctx); !errors.Is(err, ErrPeerGone) {
			t.Fatalf("Accept: %v, want ErrPeerGone", err)
		}
		if err := <-opened; !errors.Is(err, ErrPeerGone) {
			t.Errorf("Open: %v, want ErrPeerGone", err)
		}
	})
}

// What a session holds stops with it, also what comes up as it ends.
func TestEndStopsWhatComesLate(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		_, a, err := Offer(t.Context(), l.options(false))
		if err != nil {
			t.Fatal(err)
		}
		_ = a.Close()
		stopped := false
		a.onClose(func() error { stopped = true; return nil })
		if !stopped {
			t.Error("a closer added after the end did not run")
		}
	})
}

// Apps past their part of the relay are told so; a share beside them opens.
func TestFull(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		lim := anonshare.DefaultLimits
		lim.Sessions = 4 // apps: 1
		l := newLab(t, lim, 0)
		_, a, err := Offer(t.Context(), l.options(false))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := Offer(t.Context(), l.options(false)); !errors.Is(err, ErrFull) {
			t.Errorf("a second app's Offer: %v, want ErrFull", err)
		}
		c := l.options(false).client()
		c.App = false
		op, err := c.Open(t.Context(), anonshare.KindShare, 0)
		if err != nil {
			t.Fatalf("a share beside a full pool: %v", err)
		}
		_ = op.Mailbox.(*anonshare.HTTPMailbox).Close()
		_ = a.Close()
		_, a, err = Offer(t.Context(), l.options(false))
		if err != nil {
			t.Fatalf("an Offer once the first closed: %v", err)
		}
		_ = a.Close()
	})
}

// A network offers so many sessions at once (nf1.anon.source_max): one more
// is ErrBusy at once, and closing one makes room.
func TestManyOffers(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		var last *Session
		n := viper.GetInt("nf1.anon.source_max")
		for i := range n {
			_, s, err := Offer(t.Context(), l.options(false))
			if err != nil {
				t.Fatalf("offer %d: %v", i, err)
			}
			defer s.Close()
			last = s
		}
		start := time.Now()
		if _, _, err := Offer(t.Context(), l.options(false)); !errors.Is(err, ErrBusy) || time.Since(start) > time.Second {
			t.Errorf("offer %d: %v after %v, want ErrBusy at once", n+1, err, time.Since(start))
		}
		_ = last.Close()
		pause(time.Minute) // nf1.anon.source_rate
		_, s, err := Offer(t.Context(), l.options(false))
		if err != nil {
			t.Fatalf("an offer once one closed: %v (%v)", err, errors.Unwrap(err))
		}
		_ = s.Close()
	})
}
