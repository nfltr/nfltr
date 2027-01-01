// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package xfertest is an in-memory implementation of the session xfer
// runs over: what a transport
// must give xfer, and nothing else. Each session is ordered and reliable;
// a Close ends the peer's reads with io.EOF (the clean end: the peer read
// everything), a Reset ends them with ErrReset (a cut). It holds no keys:
// the authentication a real transport gives is the caller's to model.
package xfertest

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/nfltr/nfltr/send/xfer"
)

// ErrReset is what a peer's reads and writes return after a Reset.
var ErrReset = errors.New("xfertest: session reset")

// Conn is one end of a session.
type Conn struct {
	r *half // what the peer wrote
	w *half // what this end writes
}

// Pipe is one session: a's writes are b's reads and the other way. Each
// direction buffers up to window bytes, as a socket's buffers do: a
// write returns once its bytes are buffered, not once the peer read them
// (an unbuffered pipe makes each small frame a round trip between the
// goroutines, and small files look slower than over a real transport).
func Pipe() (a, b *Conn) {
	ab, ba := newHalf(), newHalf()
	return &Conn{r: ba, w: ab}, &Conn{r: ab, w: ba}
}

func (c *Conn) Read(p []byte) (int, error)  { return c.r.read(p) }
func (c *Conn) Write(p []byte) (int, error) { return c.w.write(p) }

// Close is the clean end: the peer reads io.EOF after what was written.
func (c *Conn) Close() error {
	c.r.closeRead(io.ErrClosedPipe)
	c.w.closeWrite(io.EOF)
	return nil
}

// Reset cuts the session: the peer's reads and writes fail with ErrReset.
func (c *Conn) Reset() error {
	c.r.closeRead(ErrReset)
	c.w.closeWrite(ErrReset)
	return nil
}

// window is a direction's buffer.
const window = 1 << 20

// half is one direction of a session.
type half struct {
	mu   sync.Mutex
	c    sync.Cond
	buf  []byte
	werr error // the writer's end: io.EOF (after buf) or a cut (at once)
	rerr error // the reader's end: writes fail with it
}

func newHalf() *half {
	h := &half{}
	h.c.L = &h.mu
	return h
}

func (h *half) read(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(h.buf) == 0 && h.werr == nil && h.rerr == nil {
		h.c.Wait()
	}
	switch {
	case h.rerr != nil:
		return 0, h.rerr
	case len(h.buf) == 0:
		return 0, h.werr
	}
	n := copy(p, h.buf)
	h.buf = h.buf[n:]
	h.c.Broadcast()
	return n, nil
}

func (h *half) write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for len(p) > 0 {
		for len(h.buf) >= window && h.werr == nil && h.rerr == nil {
			h.c.Wait()
		}
		switch {
		case h.rerr != nil:
			return n, h.rerr
		case h.werr != nil:
			return n, io.ErrClosedPipe
		}
		k := min(len(p), window-len(h.buf))
		h.buf = append(h.buf, p[:k]...)
		p, n = p[k:], n+k
		h.c.Broadcast()
	}
	return n, nil
}

func (h *half) closeWrite(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.werr == nil {
		h.werr = err
	}
	if h.werr != io.EOF {
		h.buf = nil
	}
	h.c.Broadcast()
}

func (h *half) closeRead(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rerr == nil {
		h.rerr = err
	}
	h.buf = nil
	h.c.Broadcast()
}

// Sender serves an offer over every session its Open opens, as
// nfltr-send's serve does over its listener's connections.
type Sender struct {
	// Source serves the session; the nth (1: the first) when Sources
	// names one for it.
	Source  *xfer.Source
	Sources map[int]*xfer.Source
	// Wrap, when set, is the sender's end of the nth session as Serve
	// sees it (a test cuts or corrupts it).
	Wrap func(n int, c *Conn) io.ReadWriter

	mu      sync.Mutex
	results []Served
	wg      sync.WaitGroup
}

// Served is one session's result at the sender.
type Served struct {
	Answer xfer.Answer
	Sent   int64
	Err    error
}

// Open is an xfer.Opener: one more session, served in a goroutine.
func (s *Sender) Open(ctx context.Context) (xfer.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a, b := Pipe()
	s.mu.Lock()
	s.results = append(s.results, Served{})
	n := len(s.results)
	src := s.Source
	if o := s.Sources[n]; o != nil {
		src = o
	}
	s.mu.Unlock()
	var rw io.ReadWriter = a
	if s.Wrap != nil {
		rw = s.Wrap(n, a)
	}
	s.wg.Go(func() {
		ans, sent, err := src.Serve(rw)
		_ = a.Close() // the sender's clean end after the answer (cmd's serve)
		s.mu.Lock()
		s.results[n-1] = Served{Answer: ans, Sent: sent, Err: err}
		s.mu.Unlock()
	})
	return b, nil
}

// Wait waits for every session served and returns their results, in the
// order they were opened.
func (s *Sender) Wait() []Served {
	s.wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Served(nil), s.results...)
}

// Receive receives the offer into dir over up to k sessions at once
// (xfer.ReceiveFrom), each opened with s.Open, ending as nfltr-send's
// receive does: after an OK answer it waits for the sender's clean end.
func (s *Sender) Receive(ctx context.Context, dir string, k int) (xfer.Answer, error) {
	first, err := s.Open(ctx)
	if err != nil {
		return xfer.Answer{}, err
	}
	return xfer.ReceiveFrom(ctx, first, xfer.Receiving{Dir: dir, K: k, Open: s.Open,
		End: func(c xfer.Session) error { _, err := io.Copy(io.Discard, c); return err }})
}
