// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// errHeadTooLarge ends a session whose request head is over its bound.
var errHeadTooLarge = errors.New("request header fields too large")

// headTooLarge answers a session's first request when its head is over the
// bound, as net/http's server does.
const headTooLarge = "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n431 Request Header Fields Too Large"

// headReader is the reader under a session's bufio.Reader. Between begin
// and end it reads one request head: at most maxRequestHead, and what is
// past ownRequestHead charged to requestHeads until done.
type headReader struct {
	r       io.Reader
	source  string
	inHead  bool
	read    int   // of this head
	charged int64 // to requestHeads
}

func newHeadReader(r io.Reader, visitor netip.Addr) *headReader {
	return &headReader{r: r, source: sourceKey(visitor)}
}

func (h *headReader) begin() { h.inHead, h.read = true, 0 }
func (h *headReader) end()   { h.inHead = false }

// done gives back the charge: the request went on, or the session ended.
func (h *headReader) done() {
	if h.charged > 0 {
		requestHeads.give(h.source, h.charged)
		h.charged = 0
	}
}

func (h *headReader) Read(p []byte) (int, error) {
	if !h.inHead {
		return h.r.Read(p)
	}
	if h.read >= maxRequestHead {
		return 0, errHeadTooLarge
	}
	n, err := h.r.Read(p[:min(len(p), maxRequestHead-h.read)])
	h.read += n
	if over := int64(h.read-ownRequestHead) - h.charged; over > 0 {
		if !requestHeads.take(h.source, over) {
			return 0, errHeadTooLarge
		}
		h.charged += over
	}
	return n, err
}

// visitorPace sets the read deadlines of an E2EE session's visitor for what
// the session waits for: the next request (e2eeIdleTimeout, only while no
// response is owed), a request's head (header) or its body
// (bodyStallTimeout for each read).
type visitorPace struct {
	conn   net.Conn
	header time.Duration

	untracked atomic.Bool // the responses are no longer told apart

	mu      sync.Mutex
	owed    int  // requests passed on whose response has not ended
	waiting bool // for the next request's first byte
}

func (p *visitorPace) idleFrom(now time.Time) { _ = p.conn.SetReadDeadline(now.Add(e2eeIdleTimeout)) }

// awaitRequest: the session waits for a request's first byte.
func (p *visitorPace) awaitRequest() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.waiting = true
	if p.owed == 0 || p.untracked.Load() {
		p.idleFrom(time.Now())
	} else {
		_ = p.conn.SetReadDeadline(time.Time{})
	}
}

// readHead: the request's first byte came.
func (p *visitorPace) readHead() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.waiting = false
	_ = p.conn.SetReadDeadline(time.Now().Add(p.header))
}

// passOn: a request was read, and its response is owed.
func (p *visitorPace) passOn() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.owed++
	_ = p.conn.SetReadDeadline(time.Time{})
}

// answered: the oldest response owed ended (tracked), or the responses can
// no longer be told apart: from here each write to the visitor is what
// keeps the session from being idle (wrote).
func (p *visitorPace) answered(tracked bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if tracked {
		p.owed--
	} else {
		p.untracked.Store(true)
	}
	if p.waiting && (p.owed == 0 || !tracked) {
		p.idleFrom(time.Now())
	}
}

// wrote: response bytes went to the visitor.
func (p *visitorPace) wrote() {
	if !p.untracked.Load() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.waiting {
		p.idleFrom(time.Now())
	}
}

// pacedWriter is the visitor's end, whose writes p sees.
type pacedWriter struct {
	io.Writer
	p *visitorPace
}

func (w pacedWriter) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	w.p.wrote()
	return n, err
}

// stallBody is a request's body whose every read waits at most
// bodyStallTimeout for the visitor.
type stallBody struct {
	io.ReadCloser
	conn net.Conn
}

func (b stallBody) Read(p []byte) (int, error) {
	_ = b.conn.SetReadDeadline(time.Now().Add(bodyStallTimeout))
	return b.ReadCloser.Read(p)
}

// boundBody is req's body read through stallBody.
func boundBody(req *http.Request, conn net.Conn) {
	if req.Body != http.NoBody {
		req.Body = stallBody{req.Body, conn}
	}
}

// goneReader reads a session's backend connection; once its visitor is gone
// each read waits at most goneQuietTimeout.
type goneReader struct {
	net.Conn
	gone atomic.Bool
}

func (r *goneReader) Read(p []byte) (int, error) {
	if r.gone.Load() {
		r.bound()
	}
	return r.Conn.Read(p)
}

func (r *goneReader) bound() { _ = r.SetReadDeadline(time.Now().Add(goneQuietTimeout)) }

// visitorGone: the visitor ended its side.
func (r *goneReader) visitorGone() {
	r.gone.Store(true)
	r.bound() // the read in progress too
}

// visitorHere takes visitorGone back.
func (r *goneReader) visitorHere() {
	r.gone.Store(false)
	_ = r.SetReadDeadline(time.Time{})
}

// watchVisitor runs wait, which waits for the backend's answer and leaves
// the visitor unread, while it reads ahead into br: at the visitor's end, or
// once br is full (no client sends that much before the answer), the backend
// may be quiet for goneQuietTimeout only.
func watchVisitor(visitor net.Conn, br *bufio.Reader, backend *goneReader, wait func()) {
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		if _, err := br.Peek(br.Size()); !errors.Is(err, os.ErrDeadlineExceeded) {
			backend.visitorGone()
		}
	}()
	wait()
	_ = visitor.SetReadDeadline(time.Unix(1, 0)) // ends the read; what it read stays in br
	<-stopped
	_ = visitor.SetReadDeadline(time.Time{})
	backend.visitorHere() // the next read finds the end again
}

// lastRequestWatch is goneReader's bound for a request on a pooled backend
// connection: it cancels the request once the visitor is gone and the
// session has waited goneQuietTimeout for the backend.
type lastRequestWatch struct {
	cancel context.CancelFunc

	mu            sync.Mutex
	gone, waiting bool
	over          bool
	timer         *time.Timer // runs while gone and waiting
}

func (w *lastRequestWatch) set(change func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	change()
	if w.gone && w.waiting && !w.over {
		w.timer = time.AfterFunc(goneQuietTimeout, w.cancel)
	}
}

func (w *lastRequestWatch) visitorGone()    { w.set(func() { w.gone = true }) }
func (w *lastRequestWatch) wait(waits bool) { w.set(func() { w.waiting = waits }) }
func (w *lastRequestWatch) end()            { w.set(func() { w.over = true }) }

// watchedBody is a last request's response body: w knows when its reader
// waits for the backend.
type watchedBody struct {
	io.ReadCloser
	w *lastRequestWatch
}

func (b watchedBody) Read(p []byte) (int, error) {
	b.w.wait(true)
	defer b.w.wait(false)
	return b.ReadCloser.Read(p)
}
