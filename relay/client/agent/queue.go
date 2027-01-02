// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
)

// DefaultBacklog is a SessionQueue's backlog when NewSessionQueue is given
// none.
const DefaultBacklog = 16

// SessionQueue is a tcp service's target in this process (Service.Queue,
// instead of Service.Target): a net.Listener whose Accept returns the
// service's sessions. A session waits in the queue unanswered, its
// client's open held, until Accept takes it: only then is it answered
// open. A session that finds the backlog full, or the queue closed, is
// refused (ERROR_REASON_TARGET_REFUSED: its client's open fails, nfnet
// CodeRefused), so a client never sees its session open and then reset
// because nobody accepted it (TestQueueAnswersAtAccept, mutant
// answer-at-enqueue).
//
// What Accept returns is a *QueueConn joined to the session the way a
// target's connection is (peerlink.Join): its half close, reset,
// organisation TLS and revocation cut as for any target, without a
// loopback port.
type SessionQueue struct {
	backlog int
	mu      sync.Mutex
	pending []*queued
	sig     chan struct{} // closed at each change of pending or closed
	closed  bool
	done    chan struct{}
}

// queued is one session waiting for Accept, with both ends of its pipe:
// Accept closes taken and returns user; the session's goroutine joins
// agentEnd to the session.
type queued struct {
	user, agentEnd *QueueConn
	taken          chan struct{}
}

// ErrBacklogFull refuses a session that found its queue's backlog full.
var ErrBacklogFull = errors.New("the service's backlog is full: no session accepted in time")

// errQueueClosed refuses a session that reached a closed queue.
var errQueueClosed = errors.New("the service is closed")

// NewSessionQueue returns a queue that holds at most backlog sessions
// waiting for Accept (DefaultBacklog when backlog <= 0).
func NewSessionQueue(backlog int) *SessionQueue {
	if backlog <= 0 {
		backlog = DefaultBacklog
	}
	return &SessionQueue{backlog: backlog, sig: make(chan struct{}), done: make(chan struct{})}
}

// Accept waits for the next session, answers it open and returns it: a
// *QueueConn. After Close it returns net.ErrClosed.
func (q *SessionQueue) Accept() (net.Conn, error) {
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return nil, net.ErrClosed
		}
		if len(q.pending) > 0 {
			e := q.pending[0]
			q.pending = q.pending[1:]
			q.mu.Unlock()
			close(e.taken) // the session's goroutine answers the open, then joins agentEnd
			return e.user, nil
		}
		sig := q.sig
		q.mu.Unlock()
		<-sig
	}
}

// Close refuses the sessions waiting and every later one; Accept returns
// net.ErrClosed. The sessions accepted before go on: their QueueConns are
// their owners'.
func (q *SessionQueue) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.closed = true
		close(q.done)
		q.changed()
	}
	return nil
}

func (q *SessionQueue) isClosed() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.closed
}

// Addr is the queue's address: a pipe's, no port.
func (q *SessionQueue) Addr() net.Addr { return pipeAddr{} }

func (q *SessionQueue) changed() {
	close(q.sig)
	q.sig = make(chan struct{})
}

// enter is a session's dial of its queue: it waits until Accept took it
// (the agent's end of its pipe), the queue closed or ctx ended (refused:
// the answer's reason and why). It answers nothing: the caller answers
// the open once enter returned a conn, as after a target's dial.
func (q *SessionQueue) enter(ctx context.Context, caller *pb.CallerIdentity, message bool) (net.Conn, relayv1.ErrorReason, error) {
	refused := relayv1.ErrorReason_ERROR_REASON_TARGET_REFUSED
	q.mu.Lock()
	switch {
	case q.closed:
		q.mu.Unlock()
		return nil, refused, errQueueClosed
	case len(q.pending) >= q.backlog:
		q.mu.Unlock()
		return nil, refused, ErrBacklogFull
	}
	e := &queued{taken: make(chan struct{})}
	e.user, e.agentEnd = newQueuePipe()
	e.user.cs = newCloseSync() // undecided until the session's goroutine joins or drops it
	e.agentEnd.cs = e.user.cs
	e.user.caller, e.user.message = Session{caller: caller}, message
	q.pending = append(q.pending, e)
	q.changed()
	q.mu.Unlock()
	if err := q.wait(ctx, e); err != nil {
		return nil, refused, err
	}
	return e.agentEnd, 0, nil
}

// wait waits until Accept took e (nil), the queue closed or ctx ended.
func (q *SessionQueue) wait(ctx context.Context, e *queued) error {
	select {
	case <-e.taken:
		return nil
	case <-q.done:
	case <-ctx.Done():
	}
	if q.remove(e) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errQueueClosed
	}
	if ctx.Err() != nil { // Accept took it as the tunnel ended
		_ = e.agentEnd.Reset()
		return ctx.Err()
	}
	return nil
}

// remove takes e out of the queue; false: Accept took it.
func (q *SessionQueue) remove(e *queued) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, p := range q.pending {
		if p == e {
			q.pending = append(q.pending[:i], q.pending[i+1:]...)
			q.changed()
			return true
		}
	}
	return false
}

// queuePipeWindow is how many bytes one direction of a QueueConn holds
// unread: a Write past it waits for the reader (backpressure, as a
// session's credit).
const queuePipeWindow = 64 << 10

// QueueConn is a session a SessionQueue accepted: a net.Conn with a half
// close (CloseWrite) and a failed end (Reset), as a peerlink.Session.
// Read returns io.EOF at the client's half close (or clean end), and
// link.ErrReset at a cut (the client's reset, the agent's stop, an
// organisation admission that ended). Deadlines work for both Read and
// Write; a Write past 64 KiB of unread bytes waits.
type QueueConn struct {
	r, w   *pipeDir // r: bytes to this end; w: bytes from it
	rd, wd pipeDeadline
	once   sync.Once
	done   chan struct{}
	caller Session
	// message: a small message (nf1.HintMessage), on Accept's conn.
	message bool
	// cut, shared by both ends, runs at either end's Reset: the direct
	// session the pair is joined to (setDirect) is reset at once, not only
	// when Join's copy toward it reads the reset, which a write to a
	// killed peer's full window keeps it from (TestDirectTargetResetResetsTheSession)
	cut *atomic.Pointer[func()]
	// path, shared by both ends: the path of the direct session the pair
	// is joined to (setDirect); none: the session has the relay's only
	path *atomic.Pointer[func() string]
	// dg, shared by both ends: that session's datagrams
	dg *atomic.Pointer[sessionDatagrams]
	// leg, shared by both ends: the agent link's connection the session is
	// on, for a share's session on a TCP one (setLeg); none: any other
	leg *atomic.Pointer[sessionLeg]
	// cs, shared by both ends: the delivery of Accept's conn's end, when
	// its session reports one (joinTarget); its Close waits for it. The
	// agent's end (agentSide) decides there is none at its first use.
	cs        *closeSync
	agentSide bool
}

// pipeDir is one direction of a QueueConn pair.
type pipeDir struct {
	mu      sync.Mutex
	buf     pipeBuf
	eof     bool   // the writer ended (CloseWrite, Close)
	err     error  // a reset: the reader's and the writer's error
	rclosed bool   // the reader closed: writes fail io.ErrClosedPipe
	taken   func() // run once the reader took err (a Reset's cut waits for it: end)
	ended   bool   // the reader took eof or err: it reads no more
	sig     chan struct{}
}

// pipeBuf holds a direction's unread bytes in one array used circularly,
// taken from pipeBufs at the first byte and given back at the last: a
// slice that was appended to at its end and cut at its front moved to a
// new array at nearly every write (about two bytes allocated per byte
// sent), and an idle session holds none (BenchmarkQueueConn).
type pipeBuf struct {
	b       *[queuePipeWindow]byte
	head, n int
}

var pipeBufs = sync.Pool{New: func() any { return new([queuePipeWindow]byte) }}

// push takes what fits of p.
func (q *pipeBuf) push(p []byte) int {
	p = p[:min(len(p), queuePipeWindow-q.n)]
	if len(p) == 0 {
		return 0
	}
	if q.b == nil {
		q.b = pipeBufs.Get().(*[queuePipeWindow]byte)
	}
	k := copy(q.b[(q.head+q.n)%queuePipeWindow:], p)
	copy(q.b[:], p[k:])
	q.n += len(p)
	return len(p)
}

// pop moves the oldest bytes to p.
func (q *pipeBuf) pop(p []byte) int {
	p = p[:min(len(p), q.n)]
	if len(p) == 0 {
		return 0
	}
	k := copy(p, q.b[q.head:])
	copy(p[k:], q.b[:])
	q.head, q.n = (q.head+len(p))%queuePipeWindow, q.n-len(p)
	if q.n == 0 {
		q.drop()
	}
	return len(p)
}

func (q *pipeBuf) drop() {
	if q.b != nil {
		pipeBufs.Put(q.b)
	}
	*q = pipeBuf{}
}

func newPipeDir() *pipeDir { return &pipeDir{sig: make(chan struct{})} }

// changed wakes the waiters (d.mu held).
func (d *pipeDir) changed() {
	close(d.sig)
	d.sig = make(chan struct{})
}

// fail makes err the direction's end, unless one is set.
func (d *pipeDir) fail(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err == nil {
		d.err = err
		d.changed()
	}
}

// queueCutWait bounds how long a Reset of Accept's conn waits for Join's
// copy to pass on what it wrote before the direct session is cut (end).
const queueCutWait = 250 * time.Millisecond

func newQueuePipe() (user, agentEnd *QueueConn) {
	a, b := newPipeDir(), newPipeDir()
	cut, path, cs := new(atomic.Pointer[func()]), new(atomic.Pointer[func() string]), newCloseSync()
	leg, dg := new(atomic.Pointer[sessionLeg]), new(atomic.Pointer[sessionDatagrams])
	cs.decide(false) // a bare pipe: nothing reports
	user = &QueueConn{leg: leg, dg: dg, r: a, w: b, rd: makePipeDeadline(), wd: makePipeDeadline(), done: make(chan struct{}), cut: cut, path: path, cs: cs}
	agentEnd = &QueueConn{leg: leg, dg: dg, r: b, w: a, rd: makePipeDeadline(), wd: makePipeDeadline(), done: make(chan struct{}), cut: cut, path: path, cs: cs, agentSide: true}
	return user, agentEnd
}

// Done is closed at this end's Close or Reset.
func (c *QueueConn) Done() <-chan struct{} { return c.done }

// Caller is who opened the session, as the relay authenticated it; ok is
// false when the relay named no caller.
func (c *QueueConn) Caller() (Caller, bool) { return c.caller.Caller() }

// Message is whether the session is a small message to an address served
// with no account (nf1.HintMessage): it stays on the relay.
func (c *QueueConn) Message() bool { return c.message }

// Path is the session's path now, PathRelayed or PathDirect (after its
// end, the last one). PathDirect here says only that it left the relay's
// sessions: that it is PathPunched, only the dialer can tell.
func (c *QueueConn) Path() string {
	if p := c.path.Load(); p != nil {
		return (*p)()
	}
	return PathRelayed
}

// SessionDatagrams is the datagrams of the direct session the pair is joined
// to, once a byte of it was read; nil: the session has the relay's path only.
func (c *QueueConn) SessionDatagrams() *SessionDatagrams {
	d := c.dg.Load()
	if d == nil {
		return nil
	}
	return datagramsOf(d, false)
}

func (c *QueueConn) Read(b []byte) (int, error) {
	c.used()
	d := c.r
	for {
		select {
		case <-c.done:
			return 0, net.ErrClosed
		case <-c.rd.wait():
			return 0, os.ErrDeadlineExceeded
		default:
		}
		d.mu.Lock()
		switch {
		case d.buf.n > 0: // before a reset: the bytes its writer gave first (Reset)
			n := d.buf.pop(b)
			d.changed()
			d.mu.Unlock()
			return n, nil
		case d.err != nil:
			err, taken := d.err, d.taken
			d.taken, d.ended = nil, true
			d.mu.Unlock()
			if taken != nil {
				taken()
			}
			return 0, err
		case d.eof:
			d.ended = true
			d.mu.Unlock()
			return 0, io.EOF
		}
		sig := d.sig
		d.mu.Unlock()
		select {
		case <-sig:
		case <-c.rd.wait():
		case <-c.done:
		}
	}
}

func (c *QueueConn) Write(b []byte) (int, error) {
	c.used()
	d := c.w
	n := 0
	for {
		select {
		case <-c.done:
			return n, net.ErrClosed
		case <-c.wd.wait():
			return n, os.ErrDeadlineExceeded
		default:
		}
		d.mu.Lock()
		switch {
		case d.err != nil:
			d.mu.Unlock()
			return n, d.err
		case d.rclosed || d.eof:
			d.mu.Unlock()
			return n, io.ErrClosedPipe
		}
		if k := d.buf.push(b[n:]); k > 0 {
			n += k
			d.changed()
		}
		if n == len(b) {
			d.mu.Unlock()
			return n, nil
		}
		sig := d.sig
		d.mu.Unlock()
		select {
		case <-sig:
		case <-c.wd.wait():
		case <-c.done:
		}
	}
}

// CloseWrite ends this end's writes: the peer reads io.EOF after them.
func (c *QueueConn) CloseWrite() error {
	c.used()
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	if !c.w.eof && c.w.err == nil {
		c.w.eof = true
		c.w.changed()
	}
	return nil
}

// Close ends both directions: the peer reads io.EOF after this end's
// bytes (as a TCP target's FIN: a session its client closed whole keeps
// its tail) and its writes fail. A failure is Reset. On a session that
// reports its delivery (a direct path's) it returns once the peer acknowledged every byte and the
// end, link.ErrReset when it could not (closeSync.wait).
func (c *QueueConn) Close() error {
	c.end(nil)
	err := c.cs.wait()
	if err == errUnacked { // within psCloseBound: the session is cut
		c.end(link.ErrReset)
		return link.ErrReset
	}
	return err
}

// Reset ends the session as failed: the peer reads the bytes this end
// wrote, then link.ErrReset (link's reset counts them: they arrive before
// it); this end's unread bytes are dropped. Also during a Close that
// waits for its session (TestQueueResetCutsAWaitingClose).
func (c *QueueConn) Reset() error {
	c.end(link.ErrReset)
	return nil
}

// EndDelivered (peerlink.EndNotifier): Join's CloseWriteSync of the
// agent's end onto a relayed agent-link session returned: the relay read
// every byte and the end.
func (c *QueueConn) EndDelivered() {
	if c.agentSide {
		c.cs.report(nil)
	}
}

// endReport is the agent's end's report at its end: nil when Join closed
// it cleanly with nothing Accept's conn wrote left in the pipe (its peer
// closed the session whole, and every byte had gone on: nettest's
// BasicIO), else link.ErrReset.
func (c *QueueConn) endReport(reset error) error {
	c.r.mu.Lock()
	pending := c.r.buf.n > 0
	c.r.mu.Unlock()
	if reset != nil || pending {
		return link.ErrReset
	}
	return nil
}

// used: the agent's end in use without joinTarget's report (a plain
// Join): Accept's conn's Close waits for none.
func (c *QueueConn) used() {
	if c.agentSide {
		c.cs.decide(false)
	}
}

func (c *QueueConn) end(reset error) {
	if c.agentSide { // a report not given by now never comes
		c.cs.decide(false)
		c.cs.report(c.endReport(reset))
	}
	if reset != nil {
		// Before done, which wakes this end's Read: its caller may Close at
		// once, and the peer must not read that clean end before the reset.
		// What this end wrote still reaches the peer first.
		c.w.fail(reset)
	}
	c.once.Do(func() {
		close(c.done)
		c.rd.set(time.Time{})
		c.wd.set(time.Time{})
	})
	for _, d := range []*pipeDir{c.r, c.w} {
		d.mu.Lock()
		switch {
		case reset != nil:
			if d.err == nil { // c.r: this end's unread bytes go (c.w failed above, its bytes kept)
				d.err = reset
				d.buf.drop()
			}
		case d == c.w:
			d.eof = true
		default:
			d.rclosed = true
			d.buf.drop()
		}
		d.changed()
		d.mu.Unlock()
	}
	if f := c.cut.Load(); reset != nil && f != nil {
		// What Accept's conn wrote goes on first: the cut waits until
		// Join's copy took the reset after it (it gave pathswitch every
		// byte it read, which the reset counts; it may hold some read
		// but not written yet, so an empty pipe is not enough), at most
		// queueCutWait, for a copy stuck on a killed peer's full window.
		c.w.mu.Lock()
		var taken chan struct{}
		if !c.agentSide && !c.w.ended {
			taken = make(chan struct{})
			c.w.taken = func() { close(taken) }
		}
		c.w.mu.Unlock()
		if taken != nil {
			t := time.NewTimer(queueCutWait)
			select {
			case <-taken:
			case <-t.C:
			}
			t.Stop()
		}
		(*f)()
	}
}

func (c *QueueConn) SetDeadline(t time.Time) error {
	c.rd.set(t)
	c.wd.set(t)
	return nil
}
func (c *QueueConn) SetReadDeadline(t time.Time) error  { c.rd.set(t); return nil }
func (c *QueueConn) SetWriteDeadline(t time.Time) error { c.wd.set(t); return nil }
func (c *QueueConn) LocalAddr() net.Addr                { return pipeAddr{} }
func (c *QueueConn) RemoteAddr() net.Addr               { return pipeAddr{} }

// pipeDeadline is net.Pipe's deadline: a channel closed once it passed.
type pipeDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func makePipeDeadline() pipeDeadline { return pipeDeadline{cancel: make(chan struct{})} }

func (d *pipeDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // the timer fired: wait for its close
	}
	d.timer = nil
	closed := isClosedChan(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}
	if dur := time.Until(t); dur > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		cancel := d.cancel
		d.timer = time.AfterFunc(dur, func() { close(cancel) })
		return
	}
	if !closed {
		close(d.cancel)
	}
}

func (d *pipeDeadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// dropTarget ends a target its session never used (a refused answer or
// handshake, a cut admission): a queued session's is reset, so its
// Accept's conn never reads a clean, empty session; any other is closed.
func dropTarget(c net.Conn) {
	if q, ok := c.(*QueueConn); ok {
		_ = q.Reset()
		return
	}
	_ = c.Close()
}

// resetTarget ends a session's target as failed where it can tell one:
// an RST on a TCP conn, Reset on a queued session's (its Accept's conn
// reads link.ErrReset); false, c untouched, for any other conn.
func resetTarget(c net.Conn) bool {
	switch v := c.(type) {
	case *net.TCPConn:
		_ = v.SetLinger(0)
		_ = v.Close()
	case *QueueConn:
		_ = v.Reset()
	default:
		return false
	}
	return true
}
