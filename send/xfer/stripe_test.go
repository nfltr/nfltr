// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// striped serves s over every session the receive opens (pipes), each
// sender side wrapped by wrap(n, conn) for the nth session (1: the
// first); it returns the receive's result and what each session sent.
type striped struct {
	t     *testing.T
	s     *Source
	wrap  func(n int, c net.Conn) io.ReadWriter
	mu    sync.Mutex
	sent  []int64
	parts int // sessions answered Part
	oks   int // sessions answered with the commit
	cuts  int // sessions cut before their want: nothing asked, nothing sent
	wg    sync.WaitGroup
	helds []int64         // each want's held (a session's first Serving.Delivered)
	fed   atomic.Int64    // the bytes Serving.File counted
	hold  func(fed int64) // when set, runs in Serving.File: the session sends no more until it returns
	run   int64           // Receiving.run (0: the default)
	tail  int64           // Receiving.tail (0: the default)
	// ended, when set, runs after the nth session's serve returned a.
	ended func(n int, a Answer)
}

func (x *striped) open(context.Context) (Session, error) {
	a, b := net.Pipe()
	x.mu.Lock()
	n := len(x.sent) + 1
	x.sent = append(x.sent, 0)
	x.mu.Unlock()
	var w io.ReadWriter = a
	if x.wrap != nil {
		w = x.wrap(n, a)
	}
	x.wg.Go(func() {
		first := true
		ans, sent, err := x.s.ServeWith(w, Serving{
			Delivered: func(held int64) {
				if first {
					first = false
					x.mu.Lock()
					x.helds = append(x.helds, held)
					x.mu.Unlock()
				}
			},
			File: func(_ int, n int64) {
				if fed := x.fed.Add(n); x.hold != nil {
					x.hold(fed)
				}
			}})
		_ = a.Close()
		x.mu.Lock()
		x.sent[n-1] = sent
		switch {
		case err != nil && first && sent == 0: // first: no want came
			x.cuts++
		case err == nil && ans.Part:
			x.parts++
		case err == nil && ans.OK:
			x.oks++
		}
		x.mu.Unlock()
		if x.ended != nil {
			x.ended(n, ans)
		}
	})
	return one{b}, nil
}

func (x *striped) receive(ctx context.Context, dir string, k int) (Answer, error) {
	first, _ := x.open(ctx)
	a, err := ReceiveFrom(ctx, first, Receiving{Dir: dir, K: k, Open: x.open, run: x.run, tail: x.tail})
	x.wg.Wait()
	return a, err
}

func (x *striped) total() (n int64) {
	for _, s := range x.sent {
		n += s
	}
	return n
}

// sentOnce checks a receive of size bytes over k sessions at once that
// cut none it gave a want (run 2, no slow tail): the sum is the file once,
// one session commits, and every other is answered Part, but one still in
// its opening exchange at the commit, which is cut with nothing asked of
// it (stripe's openCtx; spec Stripe.tla Spare). How many sessions open
// depends on the order sessions end and open in (one that ends before the
// others opened lets the receive open another), so the count is bounded,
// not fixed: at least k, and at most one per run of the pool plus the k-1
// opens still waiting when the pool empties.
func (x *striped) sentOnce(size int64, k int) {
	x.t.Helper()
	runs := (size + 2*maxData - 1) / (2 * maxData)
	n := int64(len(x.sent))
	if n < int64(k) || n > runs+int64(k)-1 || x.oks != 1 || x.cuts > k-1 || x.oks+x.parts+x.cuts != len(x.sent) || x.total() != size+5 {
		x.t.Fatalf("sessions %v (%d committed, %d parts, %d cut before their want): want %d to %d, one committed, the others answered Part or (at most %d) cut before their want, the bytes sent once",
			x.sent, x.oks, x.parts, x.cuts, k, runs+int64(k)-1, k-1)
	}
}

// A file striped over K sessions: each sends its share only (the sum is
// the file once), every session given a want but the last is answered
// Part, the last commits (spec Stripe.tla Open, Read, Finish).
func TestStripedReceiveSendsEachChunkOnce(t *testing.T) {
	t.Parallel()
	src := tree(t, 20*maxData+7)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	x := &striped{t: t, s: s, run: 2, tail: 1 << 40} // tail: no slow-tail close, every byte sent once
	a, err := x.receive(t.Context(), dst, 3)
	if err != nil || !a.OK {
		t.Fatalf("receive %+v, %v", a, err)
	}
	x.sentOnce(20*maxData+7, 3)
	if digest(t, src) != digest(t, dst+"/data") {
		t.Fatal("differs from the source")
	}
}

// held passes writes only once go is closed: a session whose sender is
// slow to start.
type held struct {
	net.Conn
	go_ <-chan struct{}
}

func (h held) Write(p []byte) (int, error) { <-h.go_; return h.Conn.Write(p) }

// The first session ends before the others open (a loaded machine): the
// receive opens another session for the pool (4 here, not K) and every
// byte is still sent once.
func TestStripedReceiveWithLateOpensSendsEachChunkOnce(t *testing.T) {
	t.Parallel()
	src := tree(t, 20*maxData+7)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	first := make(chan struct{})
	x := &striped{t: t, s: s, run: 2, tail: 1 << 40,
		ended: func(n int, _ Answer) {
			if n == 1 {
				close(first)
			}
		},
		wrap: func(n int, c net.Conn) io.ReadWriter {
			if n == 1 {
				return c
			}
			return held{c, first}
		}}
	a, err := x.receive(t.Context(), dst, 3)
	if err != nil || !a.OK {
		t.Fatalf("receive %+v, %v", a, err)
	}
	x.sentOnce(20*maxData+7, 3)
	if digest(t, src) != digest(t, dst+"/data") {
		t.Fatal("differs from the source")
	}
}

// A session whose opening exchange is still under way when the transfer
// commits is cut, not answered: nothing reads it any more (spec
// Stripe.tla Spare). The order is forced: the third session's sender
// writes its manifest only once another was answered with the commit.
// Every byte is still sent once, over the sessions that got a want.
func TestStripedReceiveCutsASessionStillOpeningAtTheCommit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := tree(t, 20*maxData+7)
		s, err := NewSource([]string{src})
		must(t, err)
		dst := t.TempDir()
		committed := make(chan struct{})
		x := &striped{t: t, s: s, run: 2, tail: 1 << 40,
			ended: func(_ int, a Answer) {
				if a.OK {
					close(committed)
				}
			},
			wrap: func(n int, c net.Conn) io.ReadWriter {
				if n == 3 {
					return held{c, committed}
				}
				return c
			}}
		a, err := x.receive(t.Context(), dst, 3)
		if err != nil || !a.OK {
			t.Fatalf("receive %+v, %v", a, err)
		}
		x.sentOnce(20*maxData+7, 3)
		if x.cuts < 1 || x.sent[2] != 0 { // a later session may still open then too
			t.Fatalf("sessions %v, %d cut before their want: want the third cut", x.sent, x.cuts)
		}
		if digest(t, src) != digest(t, dst+"/data") {
			t.Fatal("differs from the source")
		}
	})
}

// A connection cut mid-chunk: its session's unwritten rest goes back into
// the pool and another session fetches it; the transfer commits, every
// chunk written once (spec Stripe.tla Die, Notice; mutant lost-on-death).
func TestStripedReceiveSurvivesAConnectionCutMidChunk(t *testing.T) {
	t.Parallel()
	src := tree(t, 20*maxData)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	x := &striped{t: t, s: s, run: 2, wrap: func(n int, c net.Conn) io.ReadWriter {
		if n == 2 {
			return &cutter{Conn: c, left: 3*maxData + 1000} // inside its third chunk
		}
		return c
	}}
	a, err := x.receive(t.Context(), dst, 3)
	if err != nil || !a.OK {
		t.Fatalf("receive %+v, %v", a, err)
	}
	if len(x.sent) < 4 {
		t.Fatalf("sessions %v: want the cut one replaced", x.sent)
	}
	if digest(t, src) != digest(t, dst+"/data") {
		t.Fatal("differs from the source")
	}
}

// flip corrupts one byte of the data it passes after skip bytes: a chunk
// that does not verify on one session.
type flip struct {
	net.Conn
	mu   sync.Mutex
	skip int64
}

func (f *flip) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.skip >= 0 && f.skip < int64(len(p)) {
		q := append([]byte(nil), p...)
		q[f.skip] ^= 0xff
		f.skip = -1
		return f.Conn.Write(q)
	}
	if f.skip >= 0 {
		f.skip -= int64(len(p))
	}
	return f.Conn.Write(p)
}

// A chunk that does not verify ends its session only (Resume.tla Bad):
// the chunk and the rest of the set go back into the pool, another
// session fetches them, and the transfer commits the offered bytes (spec
// Stripe.tla Corrupt, Read; mutant accept-unverified).
func TestStripedReceiveRefusesABadChunkOnOneSession(t *testing.T) {
	t.Parallel()
	src := tree(t, 20*maxData)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	x := &striped{t: t, s: s, run: 2, wrap: func(n int, c net.Conn) io.ReadWriter {
		if n == 2 {
			return &flip{Conn: c, skip: 2*maxData + 4096} // inside its second chunk
		}
		return c
	}}
	a, err := x.receive(t.Context(), dst, 3)
	if err != nil || !a.OK {
		t.Fatalf("receive %+v, %v", a, err)
	}
	if len(x.sent) < 4 {
		t.Fatalf("sessions %v: want the refused one replaced", x.sent)
	}
	if digest(t, src) != digest(t, dst+"/data") {
		t.Fatal("differs from the source")
	}
}

// A receive that commits while an Open it started still waits returns
// only once that Open returned (its context cancelled): no call of the
// caller's Opener outlives ReceiveFrom (the striped tests'
// opener ran on past it, a data race with their wait).
func TestStripedReceiveReturnsAfterItsOpens(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := tree(t, 8*maxData)
		s, err := NewSource([]string{src})
		must(t, err)
		x := &striped{t: t, s: s}
		var calls, running atomic.Int64
		opener := func(ctx context.Context) (Session, error) {
			running.Add(1)
			defer running.Add(-1)
			if calls.Add(1) == 1 { // the second session's Open: a dial that never connects
				<-ctx.Done()
				time.Sleep(50 * time.Millisecond) // a dial slow to give up
				return nil, ctx.Err()
			}
			return x.open(ctx)
		}
		first, _ := x.open(t.Context())
		a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: t.TempDir(), K: 3, Open: opener, run: 2})
		if n := running.Load(); n != 0 {
			t.Fatalf("ReceiveFrom returned with %d Open calls still running", n)
		}
		x.wg.Wait()
		if err != nil || !a.OK {
			t.Fatalf("receive %+v, %v", a, err)
		}
	})
}

// slow delays every write: a session on a slow path.
type slow struct {
	net.Conn
	d time.Duration
}

func (s slow) Write(p []byte) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.d) // the bubble's clock
	<-ctx.Done()
	cancel()
	return s.Conn.Write(p)
}

// The slow tail: once the pool is empty, a session with two runs or more
// left is closed (tailRuns) and its rest split among new sessions (spec Stripe.tla
// Close); nothing is written twice and the transfer commits.
func TestStripedReceiveClosesTheSlowTail(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := tree(t, 24*maxData)
		s, err := NewSource([]string{src})
		must(t, err)
		dst := t.TempDir()
		var slowSent atomic.Int64
		x := &striped{t: t, s: s, run: 2, wrap: func(n int, c net.Conn) io.ReadWriter {
			if n == 1 {
				return slow{c, 20 * time.Millisecond}
			}
			return c
		}}
		a, err := x.receive(t.Context(), dst, 2)
		_ = slowSent.Load()
		if err != nil || !a.OK {
			t.Fatalf("receive %+v, %v", a, err)
		}
		if len(x.sent) < 3 {
			t.Fatalf("sessions %v: want the slow one closed and replaced", x.sent)
		}
		if digest(t, src) != digest(t, dst+"/data") {
			t.Fatal("differs from the source")
		}
	})
}

// allIn is a receiver's session whose data is all on its way when the
// receive closes it: from the first chunk on it reads nothing until its
// Reset, then all the rest, as a session's bytes already here are. Its
// Reset ends its writes, and the sender reads the session's end. A session
// with too little left to be closed for the slow tail is slow, not stuck: it
// goes on by itself.
type allIn struct {
	Session
	held  atomic.Bool // past the opening exchange (its want is out)
	reset chan struct{}
	slow  <-chan struct{} // closed: it goes on by itself
	once  sync.Once
}

func (s *allIn) Write(p []byte) (int, error) {
	select {
	case <-s.reset:
		return 0, net.ErrClosed
	default:
	}
	s.held.Store(true)
	return s.Session.Write(p)
}

func (s *allIn) Read(p []byte) (int, error) {
	if s.held.Load() {
		select {
		case <-s.reset:
		case <-s.slow:
		}
	}
	return s.Session.Read(p)
}

func (s *allIn) Reset() error {
	first := false
	s.once.Do(func() { close(s.reset); first = true })
	if first {
		return nil
	}
	return s.Session.Reset()
}

// A session closed for the slow tail whose bytes were all in by then gave
// its whole set, and the receive has nothing left to fetch: it commits on
// a new session, never on the one it reset, whose sender reads no answer
// (a share's sender then waited for the relay to call the receiver gone,
// and said it had left, with every file landed).
func TestStripedReceiveNeverCommitsOnASessionItClosed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := tree(t, 24*maxData)
		s, err := NewSource([]string{src})
		must(t, err)
		dst := t.TempDir()
		x := &striped{t: t, s: s, run: 2}
		var opens atomic.Int64
		slow, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		first, _ := x.open(t.Context())
		a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: 2, run: 2, Open: func(ctx context.Context) (Session, error) {
			c, err := x.open(ctx)
			if opens.Add(1) > 1 {
				return c, err
			}
			return &allIn{Session: c, reset: make(chan struct{}), slow: slow.Done()}, err
		}})
		x.wg.Wait()
		if err != nil || !a.OK {
			t.Fatalf("receive %+v, %v", a, err)
		}
		if x.oks != 1 {
			t.Fatalf("%d senders read the commit's answer, want 1 (sessions sent %v, %d answered Part)", x.oks, x.sent, x.parts)
		}
		if got := x.total(); got != 24*maxData+5 {
			t.Errorf("%d bytes sent, want each once: %d", got, 24*maxData+5)
		}
		if digest(t, src) != digest(t, dst+"/data") {
			t.Fatal("differs from the source")
		}
	})
}

// A receiver stopped mid-transfer (its context: a crash's in-process
// stand-in) cuts every session and returns once none writes; the next
// receive verifies the stage and fetches only what is not on it
// (spec Stripe.tla Crash, Restart; mutant resume-trust-log). The senders
// hold once ten chunks went out, until the receive returned: a stop takes
// effect when the receive's loop sees it, and by then sessions that go on
// can have written the whole file.
func TestStripedReceiveResumesAfterAStop(t *testing.T) {
	t.Parallel()
	src := tree(t, 30*maxData)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	var written atomic.Int64
	stopped := make(chan struct{})
	x := &striped{t: t, s: s, hold: func(fed int64) {
		if fed >= 10*maxData {
			<-stopped
		}
	}}
	first, _ := x.open(ctx)
	_, err = ReceiveFrom(ctx, first, Receiving{Dir: dst, K: 3, Open: x.open, run: 2, Progress: func(n int64) {
		if written.Store(n); n >= 10*maxData {
			cancel()
		}
	}})
	close(stopped)
	x.wg.Wait()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped receive: %v, want context.Canceled", err)
	}
	y := &striped{t: t, s: s}
	var total, held, wrote int64
	first, _ = y.open(t.Context())
	// what the receive told, in order: B, b its work on what it holds
	// begun and ended (Busy), S Start, p a chunk written (the first only)
	var tmu sync.Mutex
	var told []byte
	tell := func(c byte) {
		tmu.Lock()
		defer tmu.Unlock()
		if c != 'p' || told[len(told)-1] != 'p' {
			told = append(told, c)
		}
	}
	a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: 3, Open: y.open, run: 2,
		Busy: func(on bool) {
			if on {
				tell('B')
			} else {
				tell('b')
			}
		},
		Start: func(t, h int64) { total, held = t, h; tell('S') }, Progress: func(n int64) { wrote = n; tell('p') }})
	y.wg.Wait()
	if err != nil || !a.OK {
		t.Fatalf("resumed receive %+v, %v", a, err)
	}
	// Busy brackets the stage's check, before Start and the first chunk,
	// and the verify and commit, after the last: the two stretches in
	// which no session moves a byte
	if string(told) != "BbSpBb" {
		t.Fatalf("the receive told %q, want BbSpBb: its stage's check, Start, the chunks, its verify and commit", told)
	}
	// Start: the offer's bytes and those verified on the stage, the rest
	// what this receive wrote (cmd's progress line)
	if total != 30*maxData+5 || held == 0 || held != total-y.total() || held+wrote != total {
		t.Fatalf("Start(%d, %d), %d written, %d sent: want the offer's bytes and what the stage held", total, held, wrote, y.total())
	}
	// the sender's progress: each want carries what the stage held, and
	// Sent counts what Serve sent
	for _, h := range y.helds {
		if h != held {
			t.Fatalf("wants' held %v, want %d each", y.helds, held)
		}
	}
	if len(y.helds) == 0 || y.fed.Load() != y.total() {
		t.Fatalf("%d wants, File counted %d of %d sent", len(y.helds), y.fed.Load(), y.total())
	}
	if got := y.total(); got > 30*maxData+5-written.Load()+5 || got >= 30*maxData {
		t.Fatalf("resumed sent %d of %d, %d written before: want only what was not", got, 30*maxData, written.Load())
	}
	if digest(t, src) != digest(t, dst+"/data") {
		t.Fatal("differs from the source")
	}
}

// A stage that holds every byte (a receive cut before the sender's done
// frame) is committed by the next receive on one session that is asked for
// nothing: its check, Start with all held, no chunk, its commit.
func TestReceiveCommitsAWholeStage(t *testing.T) {
	t.Parallel()
	src := tree(t, 5*maxData)
	s, err := NewSource([]string{src})
	must(t, err)
	const enough = 1 << 40
	var sent *cutter
	x := &striped{t: t, s: s, wrap: func(_ int, c net.Conn) io.ReadWriter {
		sent = &cutter{Conn: c, left: enough}
		return sent
	}}
	if a, err := x.receive(t.Context(), t.TempDir(), 1); err != nil || !a.OK {
		t.Fatalf("the whole transfer: %+v, %v", a, err)
	}
	const done = 5 // the done frame: a header, no payload
	all := enough - sent.left - done
	dst := t.TempDir()
	first, _ := (&striped{t: t, s: s, wrap: func(_ int, c net.Conn) io.ReadWriter { return &cutter{Conn: c, left: all} }}).open(t.Context())
	if a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: 1}); err == nil {
		t.Fatalf("a receive cut before the done frame: %+v, want an error", a)
	}
	y := &striped{t: t, s: s}
	first, _ = y.open(t.Context())
	var told string
	var total, held int64
	a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: 3, Open: y.open,
		Busy:  func(on bool) { told += map[bool]string{true: "B", false: "b"}[on] },
		Start: func(t, h int64) { total, held = t, h; told += "S" }, Progress: func(int64) { told += "p" }})
	y.wg.Wait()
	if err != nil || !a.OK {
		t.Fatalf("the receive of a whole stage: %+v, %v", a, err)
	}
	if told != "BbSBb" || held != total || total != 5*maxData+5 || y.total() != 0 || len(y.sent) != 1 {
		t.Fatalf("told %q, Start(%d, %d), sessions sent %v: want BbSBb, all held, one session that sent nothing", told, total, held, y.sent)
	}
	if digest(t, src) != digest(t, dst+"/data") {
		t.Fatal("differs from the source")
	}
}

// The pool's arithmetic: shares interleave runs; rest is a set past its
// written prefix; putBack keeps the pool in order.
func TestPoolShares(t *testing.T) {
	t.Parallel()
	pool := []piece{{0, [2]int64{0, 2}}, {0, [2]int64{2, 4}}, {0, [2]int64{4, 5}}, {1, [2]int64{0, 2}}}
	set, left := take(pool, 2)
	if len(set) != 2 || set[0] != pool[0] || set[1] != pool[2] || len(left) != 2 {
		t.Fatalf("take 2: %v, %v", set, left)
	}
	if r := rest(set, 3); len(r) != 0 {
		t.Fatalf("rest of all written: %v", r)
	}
	if r := rest(set, 1); len(r) != 2 || r[0] != (piece{0, [2]int64{1, 2}}) {
		t.Fatalf("rest past 1: %v", r)
	}
	if p := putBack(left, set); len(p) != 4 || p[0] != pool[0] || p[3] != pool[3] {
		t.Fatalf("putBack: %v", p)
	}
}

// A sender that dials (nfltr cp to serve --recv): the receive's Open waits
// for the sender's next session, which the sender opens only after its
// last one was answered. A session that ends with chunks left asks for
// one more while an earlier Open still waits; the session that empties
// the pool with none other open commits (spec Stripe.tla Finish), not
// answered Part while that Open waits (nfltr cp of two small files
// never committed).
func TestStripedReceiveCommitsWithAnOpenWaiting(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := tree(t, 3*maxData)
		s, err := NewSource([]string{src})
		must(t, err)
		dst := t.TempDir()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		dials := make(chan Session)
		open := func(ctx context.Context) (Session, error) {
			select {
			case c := <-dials:
				return c, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		type result struct {
			a   Answer
			err error
		}
		got := make(chan result, 1)
		c, r := net.Pipe()
		go func() {
			a, err := ReceiveFrom(ctx, one{r}, Receiving{Dir: dst, K: 2, Open: open, run: 1})
			got <- result{a, err}
		}()
		for n := 1; ; n++ {
			a, _, err := s.ServeWith(c, Serving{})
			_ = c.Close()
			if err != nil {
				t.Fatalf("session %d: %v", n, err)
			}
			if !a.Part {
				break
			}
			if n == 6 {
				t.Fatalf("%d sessions answered Part, none the commit", n)
			}
			var next net.Conn
			c, next = net.Pipe()
			select {
			case dials <- one{next}:
			case <-ctx.Done():
				t.Fatalf("the receive opened no session after %d answered Part", n)
			}
		}
		res := <-got
		if res.err != nil || !res.a.OK {
			t.Fatalf("receive %+v, %v", res.a, res.err)
		}
		if digest(t, src) != digest(t, dst+"/data") {
			t.Fatal("differs from the source")
		}
	})
}

// endCut forwards a sender's frames and cuts the connection at the first
// file's end frame: every chunk of that file arrived, its end did not.
type endCut struct {
	net.Conn
	hdr  []byte
	left uint32
	cut  bool
}

func (e *endCut) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if e.cut {
			return 0, io.ErrClosedPipe
		}
		if e.left > 0 {
			k := min(uint32(len(p)), e.left) // #nosec G115 -- len(p) is a write's
			if _, err := e.Conn.Write(p[:k]); err != nil {
				return 0, err
			}
			e.left -= k
			p = p[k:]
			continue
		}
		e.hdr, p = append(e.hdr, p[0]), p[1:]
		if len(e.hdr) < 5 {
			continue
		}
		if e.hdr[0] == frameEnd {
			e.cut = true
			_ = e.Conn.Close()
			return 0, io.ErrClosedPipe
		}
		if _, err := e.Conn.Write(e.hdr); err != nil {
			return 0, err
		}
		e.left, e.hdr = binary.BigEndian.Uint32(e.hdr[1:]), nil
	}
	return n, nil
}

// Every file is on stable storage before the commit, on every OS: a file
// whose chunks all arrived on a session cut before its end (so never
// synced at its end) is synced by the commit (on macOS
// such a file was never fsynced).
func TestCommitSyncsAFileCutBeforeItsEnd(t *testing.T) {
	//serial: sets a package-level test hook (fileSync, fsyncName, stageSync); parallel once they are per receive
	base := t.TempDir()
	var srcs, want []string
	for _, n := range []string{"a", "b", "c", "d"} {
		p := filepath.Join(base, n)
		must(t, os.WriteFile(p, []byte("content of "+n), 0o644))
		srcs, want = append(srcs, p), append(want, n)
	}
	s, err := NewSource(srcs)
	must(t, err)
	var mu sync.Mutex
	synced := map[string]bool{}
	note := func(name string) { mu.Lock(); synced[filepath.Base(name)] = true; mu.Unlock() }
	defer func(f func(*os.File) error, g func(*os.Root, string) error) { fileSync, fsyncName = f, g }(fileSync, fsyncName)
	fileSync = func(f *os.File) error {
		if syncedAtEnd {
			note(f.Name())
		}
		return syncFile(f)
	}
	fsyncName = func(sr *os.Root, name string) error { note(name); return nil }
	var cut *endCut
	x := &striped{t: t, s: s, wrap: func(n int, c net.Conn) io.ReadWriter {
		if n == 1 {
			cut = &endCut{Conn: c}
			return cut
		}
		return c
	}}
	a, err := x.receive(t.Context(), t.TempDir(), 2)
	if err != nil || !a.OK || cut == nil || !cut.cut {
		t.Fatalf("receive %+v, %v; first session cut at an end: %v", a, err, cut != nil && cut.cut)
	}
	for _, n := range want {
		if !synced[n] {
			t.Fatalf("synced %v: %q never reached stable storage", synced, n)
		}
	}
}
