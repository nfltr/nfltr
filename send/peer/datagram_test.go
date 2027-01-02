// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
)

// wireTap is the sides' network that also hands each packet to on.
type wireTap struct {
	qsimnet.Router
	mu    sync.Mutex
	nodes map[string]qsimnet.PacketReceiver
	on    func(p qsimnet.Packet)
}

func (l *simLab) tap(on func(w *wireTap, p qsimnet.Packet)) *wireTap {
	w := &wireTap{Router: l.n.Router, nodes: map[string]qsimnet.PacketReceiver{}}
	w.on = func(p qsimnet.Packet) { on(w, p) }
	l.n.Router = w
	return w
}

func (w *wireTap) AddNode(a net.Addr, r qsimnet.PacketReceiver) {
	w.mu.Lock()
	w.nodes[a.String()] = r
	w.mu.Unlock()
	w.Router.AddNode(a, r)
}

func (w *wireTap) SendPacket(p qsimnet.Packet) error {
	w.on(p)
	return w.Router.SendPacket(p)
}

// inject gives to's socket data as a packet of from's.
func (w *wireTap) inject(from, to net.Addr, data []byte) {
	w.mu.Lock()
	r := w.nodes[to.String()]
	w.mu.Unlock()
	if r != nil {
		r.RecvPacket(qsimnet.Packet{From: from, To: to, Data: bytes.Clone(data)})
	}
}

// flowing waits until datagrams go both ways.
func flowing(t *testing.T, a, b *Session) {
	t.Helper()
	for i := 0; !a.Datagrams() || !b.Datagrams(); i++ {
		if i == 600 {
			t.Fatalf("after a minute datagrams go: %v and %v", a.Datagrams(), b.Datagrams())
		}
		pause(100 * time.Millisecond)
	}
	pause(time.Second) // the joiner's word that it is there is in
}

// got is the datagrams that came to a side, by number, and how late.
type got struct {
	mu    sync.Mutex
	n     map[uint64]int
	order []uint64
	late  time.Duration // the latest
}

// collect takes s's datagrams until it ends.
func collect(t *testing.T, s *Session) *got {
	g := &got{n: map[uint64]int{}}
	go func() {
		for {
			p, err := s.ReceiveDatagram(context.Background())
			if err != nil {
				return
			}
			if len(p) != 160 {
				t.Errorf("a datagram of %d bytes came, want 160", len(p))
				return
			}
			g.mu.Lock()
			i := binary.BigEndian.Uint64(p)
			g.n[i]++
			g.order = append(g.order, i)
			g.late = max(g.late, time.Since(time.Unix(0, int64(binary.BigEndian.Uint64(p[8:])))))
			g.mu.Unlock()
		}
	}()
	return g
}

// number is the i-th datagram: 160 bytes, a call's 20 ms.
func number(i uint64) []byte {
	p := make([]byte, 160)
	binary.BigEndian.PutUint64(p, i)
	binary.BigEndian.PutUint64(p[8:], uint64(time.Now().UnixNano()))
	return p
}

// Datagrams of a call arrive at once or not at all, both ways: as many are
// lost as the network loses, and none waits for a lost one.
func TestDatagrams(t *testing.T) {
	t.Parallel()
	for _, loss := range []float64{0, 0.02, 0.05} {
		t.Run(fmt.Sprint(loss), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				a, b := newLab(t, anonshare.DefaultLimits, loss).pair(t, false)
				flowing(t, a, b)
				atA, atB := collect(t, a), collect(t, b)
				const n = 1000
				for i := range uint64(n) {
					if err := errors.Join(a.SendDatagram(number(i)), b.SendDatagram(number(i))); err != nil {
						t.Fatalf("datagram %d: %v", i, err)
					}
					pause(20 * time.Millisecond)
				}
				pause(time.Second)
				for _, g := range []*got{atA, atB} {
					g.mu.Lock()
					lost := 1 - float64(len(g.n))/n
					t.Logf("lost %.3f, the latest after %v", lost, g.late)
					if lost > loss*1.5+0.005 || loss > 0 && lost == 0 {
						t.Errorf("lost %.3f of a network that loses %.3f", lost, loss)
					}
					if g.late > 15*time.Millisecond { // 10 ms on the way
						t.Errorf("one came after %v", g.late)
					}
					g.mu.Unlock()
				}
			})
		})
	}
}

// Where the session is on the relay, over QUIC or TCP, no datagram goes and
// SendDatagram says so; none is put on a stream, which carries on.
func TestDatagramsRelayed(t *testing.T) {
	t.Parallel()
	for _, quic := range []bool{true, false} {
		t.Run(fmt.Sprintf("quic=%v", quic), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				p := newOutagePair(t, true, quic)
				atA, atB := collect(t, p.a), collect(t, p.b)
				for i := range uint64(100) {
					for _, s := range []*Session{p.a, p.b} {
						if err := s.SendDatagram(number(i)); !errors.Is(err, ErrNoDatagrams) || s.Datagrams() {
							t.Fatalf("through the relay: %v, Datagrams %v; want ErrNoDatagrams", err, s.Datagrams())
						}
					}
				}
				go echo(p.b)
				exchange(t, p.a, 1, 1000)
				if len(atA.n)+len(atB.n) != 0 {
					t.Errorf("%d and %d datagrams came through the relay", len(atA.n), len(atB.n))
				}
			})
		})
	}
}

// Before the other side joined none go, and nothing waits for it.
func TestDatagramBeforeTheJoin(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		_, a, err := Offer(t.Context(), newLab(t, anonshare.DefaultLimits, 0).options(false))
		if err != nil {
			t.Fatal(err)
		}
		if err := a.SendDatagram(number(0)); !errors.Is(err, ErrNoDatagrams) || a.Datagrams() {
			t.Errorf("before the join: %v, Datagrams %v", err, a.Datagrams())
		}
		_ = a.Close()
		if err := a.SendDatagram(number(0)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("after Close: %v, want net.ErrClosed", err)
		}
		if _, err := a.ReceiveDatagram(t.Context()); !errors.Is(err, net.ErrClosed) {
			t.Errorf("ReceiveDatagram after Close: %v, want net.ErrClosed", err)
		}
	})
}

// A direct path that breaks and one that comes back: a send says which it is,
// never waits, and a datagram of before is not sent after.
func TestDatagramsPathChange(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		p := newOutagePair(t, false, true)
		flowing(t, p.a, p.b)
		atA, atB := collect(t, p.a), collect(t, p.b)
		router := p.l.n.Router.(*anonrelaytest.LossRouter)
		const down, up = 500, 2500 // sends, 20 ms each
		var refused [2]int
		for i := range uint64(6000) {
			switch i {
			case down: // the way between the two sides only
				router.SetDrop(func(q qsimnet.Packet) bool { return p.sides["offerer"].has(q) && p.sides["joiner"].has(q) })
			case up:
				router.SetDrop(nil)
			}
			at := time.Now()
			for side, s := range []*Session{p.a, p.b} {
				switch err := s.SendDatagram(number(i)); {
				case errors.Is(err, ErrNoDatagrams):
					refused[side]++
				case err != nil:
					t.Fatalf("datagram %d: %v", i, err)
				}
			}
			if took := time.Since(at); took != 0 {
				t.Fatalf("datagram %d waited %v", i, took)
			}
			pause(20 * time.Millisecond)
		}
		for side, g := range []*got{atB, atA} {
			g.mu.Lock()
			after := 0
			for i := range g.n {
				if i >= up {
					after++
				}
			}
			t.Logf("refused %d, came %d, %d of them once the way was back, the latest after %v", refused[side], len(g.n), after, g.late)
			if unsaid := up - down - refused[side]; unsaid > 200 { // four seconds
				t.Errorf("%d sends did not say that datagrams stopped", unsaid)
			}
			if after == 0 {
				t.Error("none came once the way was back")
			}
			if g.late > time.Second {
				t.Errorf("one came after %v", g.late)
			}
			g.mu.Unlock()
		}
	})
}

// A path that carries nothing for two seconds: no send waits, at most 64
// datagrams of that time come once it carries again, and two seconds later
// those that follow are on time.
func TestDatagramsStall(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		a, b := l.pair(t, false)
		flowing(t, a, b)
		var mu sync.Mutex
		came, old, late := 0, 0, 0
		var back, steady time.Time // the path carries again, and two seconds after
		go func() {
			for {
				p, err := b.ReceiveDatagram(context.Background())
				if err != nil {
					return
				}
				mu.Lock()
				came++
				sent := time.Unix(0, int64(binary.BigEndian.Uint64(p)))
				if !back.IsZero() && sent.Before(back) {
					old++
				}
				if !steady.IsZero() && sent.After(steady) && time.Since(sent) > 15*time.Millisecond { // 10 ms on the way
					late++
				}
				mu.Unlock()
			}
		}()
		router := l.n.Router.(*anonrelaytest.LossRouter)
		for i := range 1600 {
			switch i {
			case 200:
				router.SetLoss(1)
			case 600:
				router.SetLoss(0)
				mu.Lock()
				back = time.Now()
				steady = back.Add(2 * time.Second)
				mu.Unlock()
			}
			p := make([]byte, MaxDatagram)
			binary.BigEndian.PutUint64(p, uint64(time.Now().UnixNano()))
			at := time.Now()
			if err := a.SendDatagram(p); err != nil {
				t.Fatalf("datagram %d: %v", i, err)
			}
			if took := time.Since(at); took != 0 {
				t.Fatalf("datagram %d waited %v", i, took)
			}
			pause(5 * time.Millisecond)
		}
		pause(time.Second)
		mu.Lock()
		defer mu.Unlock()
		t.Logf("%d of 1600 came, %d of them from the time without, %d late two seconds on", came, old, late)
		if came < 1000 || old == 0 || old > 66 || late != 0 { // 64, and one in each hand
			t.Errorf("%d of 1600 came, %d of them from the time without, %d late two seconds on; want most, at most 64, and none", came, old, late)
		}
	})
}

// A flood of datagrams beside a stream, on a path of 250 kB/s that loses 5 %:
// the stream arrives whole, and in no more than about twice its time alone.
func TestDatagramFlood(t *testing.T) {
	t.Parallel()
	took := func(t *testing.T, flood bool) (d time.Duration) {
		inBubble(t, func(t *testing.T) {
			l := newLab(t, anonshare.DefaultLimits, 0.05)
			a, b := l.pair(t, false)
			flowing(t, a, b)
			l.n.Router.(*anonrelaytest.LossRouter).SetRate(250_000, 0)
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			if flood {
				go func() { // 1 MB a second
					for ctx.Err() == nil {
						for range 10 {
							_ = a.SendDatagram(make([]byte, MaxDatagram))
						}
						pause(10 * time.Millisecond)
					}
				}()
				pause(2 * time.Second)
			}
			st, err := a.Open(t.Context(), "")
			if err != nil {
				t.Fatal(err)
			}
			at := time.Now()
			want := bytes.Repeat([]byte("0123456789abcdef"), 2<<20/16)
			go func() {
				_, _ = st.Write(want)
				_ = st.CloseWrite()
			}()
			other, err := b.Accept(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			h := sha256.New()
			n, err := io.Copy(h, other)
			if err != nil || n != int64(len(want)) || [32]byte(h.Sum(nil)) != sha256.Sum256(want) {
				t.Errorf("the stream: %d bytes, %v, or others than were sent", n, err)
			}
			d = time.Since(at)
			if !a.Direct() {
				t.Error("the session left its direct path")
			}
		})
		return d
	}
	alone, beside := took(t, false), took(t, true)
	t.Logf("2 MiB in %v alone, %v beside the flood", alone, beside)
	if beside > 5*alone/2 {
		t.Errorf("2 MiB took %v beside the flood, %v alone", beside, alone)
	}
}

// The relay's byte limits hold for datagrams as for a stream: neither counts
// on a direct path, and a session that the limit ended says so to both.
func TestDatagramBudget(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.Cap = 1 << 20
	t.Run("direct", func(t *testing.T) {
		t.Parallel()
		inBubble(t, func(t *testing.T) {
			a, b := newLab(t, lim, 0).pair(t, false)
			flowing(t, a, b)
			for range 2 * lim.Cap / MaxDatagram {
				if err := a.SendDatagram(make([]byte, MaxDatagram)); err != nil {
					t.Fatal(err)
				}
				pause(time.Millisecond)
			}
			go echo(b)
			exchange(t, a, 1, 2<<20)
			if a.Err() != nil || b.Err() != nil {
				t.Errorf("the sides ended: %v and %v", a.Err(), b.Err())
			}
		})
	})
	t.Run("relayed", func(t *testing.T) {
		t.Parallel()
		inBubble(t, func(t *testing.T) {
			a, b := newLab(t, lim, 0).pair(t, true)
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
			for _, s := range []*Session{a, b} {
				_, rerr := s.ReceiveDatagram(t.Context())
				if err := s.SendDatagram(number(0)); !errors.Is(err, ErrBudget) || !errors.Is(rerr, ErrBudget) {
					t.Errorf("past the limit: send %v, receive %v; want ErrBudget", err, rerr)
				}
			}
		})
	})
}

// A datagram of MaxDatagram bytes passes a path of the smallest packets, in
// one packet; a larger one is refused by an error that names the limit.
func TestDatagramSize(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		l.n.Router.(*anonrelaytest.LossRouter).SetDrop(func(p qsimnet.Packet) bool { return len(p.Data) > 1280 }) // IPv6's least
		a, b := l.pair(t, false)
		flowing(t, a, b)
		want := bytes.Repeat([]byte("d"), MaxDatagram)
		if err := a.SendDatagram(want); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if p, err := b.ReceiveDatagram(ctx); err != nil || !bytes.Equal(p, want) {
			t.Errorf("one of %d bytes: %d came, %v", len(want), len(p), err)
		}
		err := a.SendDatagram(append(want, 'd'))
		if !errors.Is(err, ErrDatagramSize) {
			t.Errorf("one of %d bytes: %v, want ErrDatagramSize", len(want)+1, err)
		}
	})
	if limit := fmt.Sprintf("%d,%03d bytes", MaxDatagram/1000, MaxDatagram%1000); !strings.Contains(ErrDatagramSize.Error(), limit) {
		t.Errorf("%q does not name the limit, %s", ErrDatagramSize, limit)
	}
}

// Datagrams come in the order they arrive, and none twice, on a network that
// reorders them and delivers each packet two times.
func TestDatagramOrder(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		var n int
		l.tap(func(w *wireTap, p qsimnet.Packet) {
			w.mu.Lock()
			n++
			i := n
			w.mu.Unlock()
			d, first := 15*time.Millisecond, 10*time.Millisecond
			if i%3 == 0 {
				d = 60 * time.Millisecond
			}
			if i%5 == 0 { // behind those after it
				first = 40 * time.Millisecond
			}
			w.Router.(*anonrelaytest.LossRouter).SetDelay(first)
			time.AfterFunc(d, func() { w.inject(p.From, p.To, p.Data) })
		})
		a, b := l.pair(t, false)
		flowing(t, a, b)
		g := collect(t, b)
		for i := range uint64(500) {
			if err := a.SendDatagram(number(i)); err != nil {
				t.Fatal(err)
			}
			pause(5 * time.Millisecond)
		}
		pause(time.Second)
		g.mu.Lock()
		defer g.mu.Unlock()
		early := 0
		for i, x := range g.order {
			if i > 0 && x < g.order[i-1] {
				early++
			}
			if g.n[x] != 1 {
				t.Errorf("datagram %d came %d times", x, g.n[x])
			}
		}
		t.Logf("%d of 500 came, %d behind a later one", len(g.n), early)
		if len(g.n) < 490 || early == 0 {
			t.Errorf("%d of 500 came, %d behind a later one: want nearly all, and some", len(g.n), early)
		}
	})
}

// More datagrams than anyone takes: the newest are kept.
func TestDatagramsKept(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		a, b := newLab(t, anonshare.DefaultLimits, 0).pair(t, false)
		flowing(t, a, b)
		const n = 1000
		for i := range uint64(n) {
			if err := a.SendDatagram(number(i)); err != nil {
				t.Fatal(err)
			}
			pause(time.Millisecond)
		}
		pause(time.Second)
		g := collect(t, b)
		pause(time.Second)
		g.mu.Lock()
		defer g.mu.Unlock()
		if len(g.order) != datagramsKept || g.order[0] != n-datagramsKept {
			t.Errorf("%d were kept, from the %v; want the last %d", len(g.order), g.order[:min(1, len(g.order))], datagramsKept)
		}
	})
}

// What a side sent is refused when it comes from anywhere else: again on its
// own session, back at its sender, on a later session of the same two (a
// Meet's), and on a session of two others; also with the connection id those
// take.
func TestDatagramReplay(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		var seen []qsimnet.Packet // of the session under way, short headers only
		tapOn := false
		w := l.tap(func(w *wireTap, p qsimnet.Packet) {
			w.mu.Lock()
			defer w.mu.Unlock()
			if tapOn && len(p.Data) > 20 && p.Data[0]&0x80 == 0 {
				p.Data = bytes.Clone(p.Data)
				seen = append(seen, p)
			}
		})
		record := func(on bool) []qsimnet.Packet {
			w.mu.Lock()
			defer w.mu.Unlock()
			s := seen
			seen, tapOn = nil, on
			return s
		}
		// run has each side send 50 and returns the packets of it.
		run := func(a, b *Session, from uint64) []qsimnet.Packet {
			flowing(t, a, b)
			record(true)
			for i := range uint64(50) {
				if err := errors.Join(a.SendDatagram(number(from+i)), b.SendDatagram(number(from+1000+i))); err != nil {
					t.Fatal(err)
				}
				pause(5 * time.Millisecond)
			}
			pause(time.Second)
			return record(false)
		}
		a, b := l.pair(t, false)
		pa, err := a.Pairing(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		pb, err := b.Pairing(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		atA, atB := collect(t, a), collect(t, b)
		old := run(a, b, 0)
		for _, p := range old {
			w.inject(p.From, p.To, p.Data) // again
			w.inject(p.To, p.From, p.Data) // back at its sender
		}
		pause(time.Second)
		for side, g := range []*got{atA, atB} {
			g.mu.Lock()
			for i, n := range g.n {
				if n != 1 || (i >= 1000) != (side == 0) {
					t.Errorf("side %d: datagram %d came %d times", side, i, n)
				}
			}
			if len(g.n) != 50 {
				t.Errorf("side %d: %d of 50 came", side, len(g.n))
			}
			g.mu.Unlock()
		}
		_, _ = a.Close(), b.Close()

		e, f := both(t, meets(t.Context(), pa, l.options(false)), meets(t.Context(), pb, l.options(false)))
		c, d := l.pair(t, false)
		for _, s := range [][2]*Session{{e, f}, {c, d}} {
			at0, at1 := collect(t, s[0]), collect(t, s[1])
			now := run(s[0], s[1], 5000)
			ways := map[string]qsimnet.Packet{}
			for _, p := range now {
				ways[p.From.String()+p.To.String()] = p
			}
			if len(ways) < 2 {
				t.Fatalf("%d ways between the sides, want 2", len(ways))
			}
			for _, p := range old {
				for _, to := range ways {
					w.inject(to.From, to.To, p.Data)
					for id := 4; id <= 20; id += 4 { // its connection id, whatever its length
						b := bytes.Clone(p.Data)
						copy(b[1:1+id], to.Data[1:1+id])
						w.inject(to.From, to.To, b)
					}
				}
			}
			pause(time.Second)
			for _, g := range []*got{at0, at1} {
				g.mu.Lock()
				for i, n := range g.n {
					if i < 5000 || n != 1 {
						t.Errorf("datagram %d of the first session came", i)
					}
				}
				g.mu.Unlock()
			}
			if s[0].Err() != nil || !s[0].Datagrams() {
				t.Errorf("the session did not go on: %v", s[0].Err())
			}
		}
	})
}
