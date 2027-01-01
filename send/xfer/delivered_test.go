// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// nap waits d on the bubble's clock.
func nap(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	<-ctx.Done()
	cancel()
}

// relayBuf is what a relay holds of one direction of a session.
const relayBuf = 128 << 10

// hop copies from to to through a buffer of buf bytes, as a relay's leg
// does, at rate bytes a second (0: at once); with stalls, about one
// write in 40 waits 200 ms first (a lost packet's retransmission). It
// closes to at from's end.
func hop(from io.Reader, to io.WriteCloser, buf int, rate int64, stalls *mrand.Rand) {
	const piece = 4 << 10
	q := make(chan []byte, buf/piece)
	go func() {
		defer close(q)
		for {
			b := make([]byte, piece)
			n, err := from.Read(b)
			if n > 0 {
				q <- b[:n]
			}
			if err != nil {
				return
			}
		}
	}()
	for b := range q {
		if stalls != nil && stalls.IntN(40) == 0 {
			nap(200 * time.Millisecond)
		}
		if rate > 0 {
			nap(time.Duration(len(b)) * time.Second / time.Duration(rate))
		}
		if _, err := to.Write(b); err != nil {
			for range q {
			}
			break
		}
	}
	_ = to.Close()
}

// relayed is a session through joints relays (0: the ends' own pipe), its
// last leg towards the receiver at rate bytes a second; lossy: every leg
// stalls now and then, both ways.
func relayed(joints int, rate int64, lossy bool) (sender, receiver net.Conn) {
	sender, far := net.Pipe()
	for j := range joints {
		a, b := net.Pipe()
		var down, up *mrand.Rand
		if lossy {
			down, up = mrand.New(mrand.NewPCG(1, uint64(j))), mrand.New(mrand.NewPCG(2, uint64(j)))
		}
		r := int64(0)
		if j == joints-1 {
			r = rate
		}
		go hop(far, a, relayBuf, r, down)
		go hop(a, far, relayBuf, 0, up)
		far = b
	}
	return sender, far
}

// bigFile is a file of size random bytes.
func bigFile(t *testing.T, size int) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "f")
	b := make([]byte, size)
	_, _ = rand.Read(b)
	must(t, os.WriteFile(src, b, 0o600))
	return src
}

// shown records what a sender shows against what the receiver wrote.
type shown struct {
	t       *testing.T
	total   int64
	written atomic.Int64 // the receiver's: held at the start, then written
	sent    atomic.Int64 // the sender's bytes written to its sessions (the count it showed before)
	mu      sync.Mutex
	last    int64 // the last Delivered
	calls   int
	ahead   int64 // the most the bytes written were ahead of the receiver
	at100   int64 // what the receiver had written when the sender had written everything
}

func (x *shown) serving() Serving {
	return Serving{
		Delivered: func(n int64) {
			w := x.written.Load()
			x.mu.Lock()
			defer x.mu.Unlock()
			if n > w {
				x.t.Errorf("the sender shows %d bytes delivered; the receiver wrote %d", n, w)
			}
			if n < x.last {
				x.t.Errorf("the sender's count went back: %d after %d", n, x.last)
			}
			x.last = n
			x.calls++
		},
		File: func(_ int, n int64) {
			s, w := x.sent.Add(n), x.written.Load()
			x.mu.Lock()
			defer x.mu.Unlock()
			x.ahead = max(x.ahead, s-w)
			if s == x.total {
				x.at100 = w
			}
		},
	}
}

// count is the last count shown.
func (x *shown) count() int64 {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.last
}

func (x *shown) receiving(dir string) Receiving {
	var held int64
	return Receiving{Dir: dir,
		Start:    func(_, h int64) { held = h; x.written.Store(h) },
		Progress: func(w int64) { x.written.Store(held + w) }}
}

// The sender's count is what the receiver wrote, never what left the
// sender's buffers (spec Delivered.tla Truth, EndsEqual): over a relay
// that holds 128 KiB in front of a slow leg the bytes written run ahead
// and reach the total while the receiver still writes; the count shown
// never passes the receiver's, follows it while the transfer runs, and
// is the total only with the answer. Direct, one relay and a chain of
// two, each also with legs that stall.
func TestDeliveredIsWhatTheReceiverWrote(t *testing.T) {
	t.Parallel()
	const size = 6 << 20
	src := bigFile(t, size)
	for _, c := range []struct {
		name   string
		joints int
		lossy  bool
	}{{"direct", 0, false}, {"one relay", 1, false}, {"chained", 2, false},
		{"one relay, loss", 1, true}, {"chained, loss", 2, true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s, err := NewSource([]string{src})
				must(t, err)
				x := &shown{t: t, total: size}
				a, b := relayed(c.joints, 1<<20, c.lossy)
				w := a
				if c.joints == 0 {
					// No leg paces it: a count the receiver has not written yet
					// gives way to a newer one, so each write waits on the
					// bubble's clock, which moves once the last echo was read.
					w = slow{a, time.Millisecond}
				}
				var sr result
				done := make(chan struct{})
				go func() {
					sr.a, sr.sent, sr.err = s.ServeContext(t.Context(), w, x.serving())
					_ = a.Close()
					close(done)
				}()
				ans, err := ReceiveFrom(t.Context(), one{b}, x.receiving(t.TempDir()))
				<-done
				if err != nil || !ans.OK || sr.err != nil || !sr.a.OK {
					t.Fatalf("receiver %+v, %v; sender %+v, %v", ans, err, sr.a, sr.err)
				}
				t.Logf("bytes written ran %d ahead; the receiver had %d of %d when all were written; %d counts shown", x.ahead, x.at100, x.total, x.calls)
				if x.count() != size {
					t.Errorf("the sender ends showing %d of %d", x.last, size)
				}
				if c.joints > 0 && (x.ahead < relayBuf || x.at100 >= size) {
					t.Errorf("the bytes written were never ahead of the receiver by a relay's buffer (%d ahead, %d at the end): the test's path holds nothing", x.ahead, x.at100)
				}
				// the want, an echo per MiB or 250 ms, the answer
				if x.calls < size>>20 {
					t.Errorf("%d counts shown for %d MiB: the count does not follow the receiver", x.calls, size>>20)
				}
			})
		})
	}
}

// A session cut mid-file and the next one that resumes it: the count
// never goes back, starts again from what the receiver holds, and ends at
// the total (spec Delivered.tla Monotone, Reopen).
func TestDeliveredAcrossAReconnect(t *testing.T) {
	t.Parallel()
	const size = 6 << 20
	src := bigFile(t, size)
	synctest.Test(t, func(t *testing.T) {
		s, err := NewSource([]string{src})
		must(t, err)
		x := &shown{t: t, total: size}
		dir := t.TempDir()
		run := func(cut int64) (result, Answer, error) {
			a, b := relayed(1, 1<<20, false)
			var w io.ReadWriter = a
			if cut > 0 {
				w = &cutter{Conn: a, left: cut}
			}
			var sr result
			done := make(chan struct{})
			go func() {
				sr.a, sr.sent, sr.err = s.ServeContext(t.Context(), w, x.serving())
				_ = a.Close()
				close(done)
			}()
			ans, err := ReceiveFrom(t.Context(), one{b}, x.receiving(dir))
			<-done
			return sr, ans, err
		}
		if sr, _, err := run(3 << 20); err == nil || sr.err == nil {
			t.Fatalf("the cut session ended with no error: sender %+v, receiver %v", sr, err)
		}
		before := x.count()
		if before == 0 || before >= size {
			t.Fatalf("the cut session showed %d: want a part of the file", before)
		}
		x.sent.Store(0)
		sr, ans, err := run(0)
		if err != nil || !ans.OK || sr.err != nil {
			t.Fatalf("resumed: receiver %+v, %v; sender %+v", ans, err, sr)
		}
		if sr.sent >= size {
			t.Errorf("the resumed session sent all %d bytes", sr.sent)
		}
		if x.count() != size {
			t.Errorf("the sender ends showing %d of %d", x.last, size)
		}
	})
}

// dropEchoes drops every echo the receiver writes.
type dropEchoes struct {
	net.Conn
	dropped atomic.Int64
}

func (d *dropEchoes) Write(p []byte) (int, error) {
	if p[0] == frameHave {
		d.dropped.Add(1)
		return len(p), nil
	}
	return d.Conn.Write(p)
}

// The transfer does not need the echoes: with every one dropped it
// completes, and the sender shows the total with the answer (spec
// Delivered.tla Done, WitnessNoEcho; mutant done-waits-for-echo).
func TestTransferCompletesWithEveryEchoDropped(t *testing.T) {
	t.Parallel()
	const size = 3 << 20
	src := bigFile(t, size)
	synctest.Test(t, func(t *testing.T) {
		s, err := NewSource([]string{src})
		must(t, err)
		x := &shown{t: t, total: size}
		a, b := net.Pipe()
		d := &dropEchoes{Conn: b}
		var sr result
		done := make(chan struct{})
		go func() {
			sr.a, sr.sent, sr.err = s.ServeContext(t.Context(), a, x.serving())
			_ = a.Close()
			close(done)
		}()
		ans, err := ReceiveFrom(t.Context(), one{d}, x.receiving(t.TempDir()))
		<-done
		if err != nil || !ans.OK || sr.err != nil || !sr.a.OK {
			t.Fatalf("receiver %+v, %v; sender %+v, %v", ans, err, sr.a, sr.err)
		}
		if d.dropped.Load() == 0 {
			t.Fatal("no echo was written")
		}
		if x.count() != size || x.calls != 2 { // the want's count and the answer's
			t.Errorf("%d counts shown, the last %d: want the want's and the answer's %d", x.calls, x.last, size)
		}
	})
}

// unread holds the reverse direction's reads until open closes: a sender
// that does not read what the receiver writes.
type unread struct {
	net.Conn
	open chan struct{}
	want sync.Once
	pass chan struct{} // the first read (the want) goes through
}

func (h *unread) Read(p []byte) (int, error) {
	select {
	case <-h.pass:
		<-h.open
	default:
	}
	return h.Conn.Read(p)
}

// An echo never holds the receive (spec Delivered.tla Received; mutant
// blocking-echo): while nothing reads the receiver's echoes (here the
// session's reverse direction stands still once the want went), every
// byte is still received and written; the answer goes once the reverse
// direction moves again.
func TestAnEchoNobodyReadsDoesNotHoldTheReceive(t *testing.T) {
	t.Parallel()
	const size = 3 << 20
	src := bigFile(t, size)
	synctest.Test(t, func(t *testing.T) {
		s, err := NewSource([]string{src})
		must(t, err)
		x := &shown{t: t, total: size}
		a, b := net.Pipe()
		h := &unread{Conn: a, open: make(chan struct{}), pass: make(chan struct{})}
		var sr result
		done := make(chan struct{})
		sv := x.serving()
		count := sv.Delivered
		sv.Delivered = func(n int64) { // the want was read: hold every read after it
			h.want.Do(func() { close(h.pass) })
			count(n)
		}
		go func() {
			sr.a, sr.sent, sr.err = s.ServeContext(t.Context(), h, sv)
			_ = a.Close()
			close(done)
		}()
		o := x.receiving(t.TempDir())
		progress := o.Progress
		var once sync.Once
		o.Progress = func(w int64) {
			progress(w)
			if w == size { // every byte written with no echo read: now the sender reads
				once.Do(func() { close(h.open) })
			}
		}
		ans, err := ReceiveFrom(t.Context(), one{b}, o)
		<-done
		if err != nil || !ans.OK || sr.err != nil || !sr.a.OK {
			t.Fatalf("receiver %+v, %v; sender %+v, %v", ans, err, sr.a, sr.err)
		}
		if x.count() != size {
			t.Errorf("the sender ends showing %d of %d", x.last, size)
		}
	})
}

// left is the receiver's end of a session whose path goes away after n
// bytes were read (ErrMoved) and that the receiver cannot reset: a
// browser page moving to another path leaves its relayed session open,
// and the sender streams on into what the relay still takes for it.
type left struct {
	net.Conn
	n atomic.Int64
}

func (l *left) Read(p []byte) (int, error) {
	if l.n.Load() <= 0 {
		return 0, fmt.Errorf("the page moved: %w", ErrMoved)
	}
	k, err := l.Conn.Read(p[:min(int64(len(p)), l.n.Load())])
	l.n.Add(-int64(k))
	return k, err
}

func (l *left) Close() error { return nil }
func (l *left) Reset() error { return nil }

// A send to a page whose path moves: the page cannot reset the session
// it leaves, so the sender streams up to 4 MiB more into it, and what the
// page had not read is sent again on its next session. The bytes the
// sender wrote pass the offer's size (the old count: "74 MB of 50 MB");
// the count it shows is the page's own, so it never passes what the page
// wrote, never the offer's size, and both ends finish on the same number.
func TestDeliveredWhenAMovedPathSendsAgain(t *testing.T) {
	t.Parallel()
	movedPathSendsAgain(t, func(c net.Conn) net.Conn { return c })
}

// The same with a first sender slower than the page's next session (a
// loaded machine): it has written little past what the page read when the
// page leaves.
func TestDeliveredWhenASlowMovedPathSendsAgain(t *testing.T) {
	t.Parallel()
	movedPathSendsAgain(t, func(c net.Conn) net.Conn { return slow{c, time.Millisecond} })
}

// movedPathSendsAgain is the transfer of TestDeliveredWhenAMovedPathSendsAgain,
// its first session's sender end wrapped by wrap.
func movedPathSendsAgain(t *testing.T, wrap func(net.Conn) net.Conn) {
	t.Helper()
	const size, window, read = 12 << 20, 4 << 20, 3 << 20 // read: what the page reads before it leaves
	src := bigFile(t, size)
	synctest.Test(t, func(t *testing.T) {
		s, err := NewSource([]string{src})
		must(t, err)
		var (
			written atomic.Int64 // the page's bar
			wrote   atomic.Int64 // the bytes the sender wrote to its sessions
			mu      sync.Mutex
			top     int64 // the sender's bar: the largest count its sessions told
			served  sync.WaitGroup
			once    sync.Once
			ahead   = make(chan struct{}) // the first session's sender is half a window past what the page read
		)
		sv := Serving{
			Delivered: func(n int64) {
				w := written.Load()
				mu.Lock()
				defer mu.Unlock()
				if top = max(top, n); top > w || top > size {
					t.Errorf("the sender shows %d of %d bytes; the page wrote %d", top, size, w)
				}
			},
			File: func(_ int, n int64) {
				if wrote.Add(n) >= read+window/2 {
					once.Do(func() { close(ahead) })
				}
			},
		}
		serve := func(c net.Conn) {
			served.Go(func() {
				_, _, _ = s.ServeContext(t.Context(), c, sv)
				_ = c.Close()
			})
		}
		// The first session: the relay holds a window of the sender's bytes
		// for the page, which leaves after read bytes. The page's next
		// session opens once the first sender is ahead: else that session
		// may send the rest before the first sender wrote on.
		a, far := net.Pipe()
		mid, b := net.Pipe()
		go hop(far, mid, window, 0, nil)
		go hop(mid, far, relayBuf, 0, nil)
		first := &left{Conn: b}
		first.n.Store(read)
		serve(wrap(a))
		ans, err := ReceiveFrom(t.Context(), first, Receiving{Dir: t.TempDir(), K: 1,
			Open: func(ctx context.Context) (Session, error) {
				select {
				case <-ahead:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				x, y := net.Pipe()
				serve(x)
				return one{y}, nil
			},
			Progress: func(w int64) {
				if w > size {
					t.Errorf("the page shows %d of %d bytes", w, size)
				}
				written.Store(w)
			}})
		_ = a.Close() // the session the page left
		_ = b.Close()
		served.Wait()
		if err != nil || !ans.OK {
			t.Fatalf("receive: %+v, %v", ans, err)
		}
		if w := wrote.Load(); w < size+window/2 {
			t.Errorf("the sender wrote %d bytes of %d: the moved session sent nothing again, the test shows no overcount", w, size)
		} else {
			t.Logf("the sender wrote %d bytes of an offer of %d; it shows %d, the page %d", w, size, top, written.Load())
		}
		if top != size || written.Load() != size {
			t.Errorf("the sender ends showing %d and the page %d of %d", top, written.Load(), size)
		}
	})
}
