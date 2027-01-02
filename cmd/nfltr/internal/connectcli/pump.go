// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"cmp"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/catproto"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// session is what Pump runs: an *nfnet.Conn (Done: closed once the
// session has ended, the peer ended it whole or both sides half-closed).
type session interface {
	io.ReadWriteCloser
	CloseWrite() error
	Reset() error
	Done() <-chan struct{}
}

// Pump runs s against a local side until both directions end: in's
// bytes to s (s.CloseWrite at in's EOF) and s's to out (closeOut at s's
// EOF). A local side that fails (a read or write error, not EOF) resets
// the session, so the far end reads a reset, never a clean end, and Pump returns nil: the session did not fail; a session
// cut (s's Read or Write fails) returns an *nfnet.Error (CodeReset, (Reason
// "drain_deadline" when a leaving relay's drain deadline cut it). The
// caller closes s.
func Pump(s session, in io.Reader, out io.Writer, closeOut func()) (sent, received int64, err error) {
	type result struct {
		reset error
		local bool // the local side went away: the session is over
	}
	// Each direction counts the bytes whose write returned. Pump returns
	// when the session is over, which can be while a copy is still
	// running (stdin open after the remote ended): its count is read
	// under the writer's lock and sealed, so the returned counts are final
	// and no byte is written (and left uncounted) after them. A write to
	// s still in flight then is waited for: the session is over, so it
	// returns, and its bytes may already have arrived (the peer's echo of
	// them read); a write to out is not: a local side
	// not reading would stall Pump.
	upCount, downCount := &countWriter{w: s, waitSeal: true}, &countWriter{w: out}
	up, down := make(chan result, 1), make(chan result, 1)
	var localGone atomic.Bool // a local failure closed s: the other side's error is not a reset
	go func() {
		w := &errWriter{w: upCount}
		_, err := io.CopyBuffer(w, in, make([]byte, 32<<10))
		switch {
		case w.err != nil:
			up <- result{w.err, false}
		case err == nil:
			_ = s.CloseWrite()
			up <- result{nil, false}
		default: // the local side failed: reset the session
			localGone.Store(true)
			_ = s.Reset()
			up <- result{nil, true}
		}
	}()
	go func() {
		r := &errReader{r: s}
		_, err := io.CopyBuffer(downCount, r, make([]byte, 32<<10))
		switch {
		case r.err != nil:
			down <- result{r.err, false}
		case err == nil:
			closeOut()
			down <- result{nil, false}
		default: // the local side stopped reading: reset the session
			localGone.Store(true)
			_ = s.Reset()
			down <- result{nil, true}
		}
	}()
	defer func() { sent, received = upCount.seal(), downCount.seal() }()
	reset := func(err error) error {
		if err == nil || localGone.Load() {
			return nil
		}
		return resetError(err)
	}
	wc := s.Done()
	upDone, downDone, writeClosed := false, false, false
	var closedErr error // a write after the peer closed the session whole
	// Done when both directions ended, or the remote ended the session
	// entirely while the local side still could send.
	for !(upDone && downDone) && !(downDone && writeClosed) {
		select {
		case r := <-up:
			upDone = true
			if errors.Is(r.reset, io.ErrClosedPipe) && !downDone {
				// The peer closed the session whole (a plain ErrClosedPipe:
				// link's writeErr): its reads say how it ended (a refusal's
				// alert, a cut), so they decide.
				closedErr = r.reset
				continue
			}
			if err := reset(r.reset); err != nil || r.local {
				return 0, 0, err
			}
		case r := <-down:
			downDone = true
			if err := reset(cmp.Or(r.reset, closedErr)); err != nil || r.local {
				return 0, 0, err
			}
		case <-wc:
			wc, writeClosed = nil, true
		}
	}
	return 0, 0, nil
}

// execPump is Pump with s's stream decoded by dec (catproto): once an
// exec service's exit status arrived and its stream ended, the session is
// over whatever the local input still does, so the service's end (its
// session_timeout's too) ends the client with it.
func execPump(s session, in io.Reader, dec *catproto.Decoder, closeOut func()) (sent, received int64, err error) {
	over := make(chan struct{})
	return Pump(execSession{s, over}, in, dec, func() {
		closeOut()
		if dec.Exec() && dec.Exit() != nil {
			close(over)
		}
	})
}

// execSession is a session whose Done also fires at over.
type execSession struct {
	session
	over chan struct{}
}

func (e execSession) Done() <-chan struct{} {
	done := make(chan struct{})
	go func() {
		select {
		case <-e.session.Done():
		case <-e.over:
		}
		close(done)
	}()
	return done
}

// countWriter counts the bytes written through it, after each write
// returns. seal returns the final count and fails every later write, so a
// copy still running when the session ends cannot move a byte past it.
// With waitSeal, seal waits for a write in flight and counts it (w is the
// ended session: the write returns); without, a write stalled in w (a
// local side not reading) does not stall seal: that write is the one in
// flight, counted by nobody.
type countWriter struct {
	w        io.Writer
	waitSeal bool
	mu       sync.Mutex
	n        atomic.Int64
	sealed   atomic.Bool
}

func (c *countWriter) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sealed.Load() {
		return 0, io.ErrClosedPipe
	}
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

func (c *countWriter) seal() int64 {
	c.sealed.Store(true)
	if c.waitSeal {
		c.mu.Lock() // TestPumpCountsAWriteThatReturnsAfterTheEnd
		c.mu.Unlock()
	} else if c.mu.TryLock() { // no write in flight: the count is final
		c.mu.Unlock()
	}
	return c.n.Load()
}

// resetError types a session's cut: the *nfnet.Error the Conn returned,
// else CodeReset.
func resetError(err error) *nfnet.Error {
	if e, ok := errors.AsType[*nfnet.Error](err); ok {
		return e
	}
	return &nfnet.Error{Code: nfnet.CodeReset, Message: "session reset: " + err.Error(), Err: err}
}

// errWriter records the first write error (the session's).
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	n, err := e.w.Write(p)
	if err != nil && e.err == nil {
		e.err = err
	}
	return n, err
}

// errReader records a read error other than io.EOF (the session's cut).
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF && e.err == nil {
		e.err = err
	}
	return n, err
}
