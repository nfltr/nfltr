// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package writeprogress bounds how long a relay's HTTP server waits for a
// client that takes nothing of its answer, or sends nothing of its body.
package writeprogress

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// writeProgressSlice caps how much one write may carry under one deadline, so
// a slow but steady client (a 4 MB chunk at 50 KB/s) is not taken for a
// stalled one.
const writeProgressSlice = 64 << 10

// Handler gives every response a write deadline that each
// write extends by d, in place of http.Server.WriteTimeout, which caps the
// whole response: with it a download through the relay was cut d after it
// started (every share download cut at 60 s). A response that keeps
// making progress now streams for as long as it needs; one whose client
// stops reading for d is still cut. Reading the request body is progress
// too: an upload that keeps arriving is never cut before its response.
//
// A request body gets the mirror rule: each read of it has d to return, so
// a client that stops sending for d while the relay waits for its body is
// cut, and what the request holds (its place in the upload buffer, its
// connection) is given back. The deadline is set only while something
// waits for the body: a handler that pauses between reads, or streams a
// response after the body ended, is not cut by it. quietBody names the
// requests whose body is a session's stream, silent for as long as the
// session has nothing to say; their reads have no deadline. A connection a
// handler takes over (Hijack) has none either.
//
// Once the handler has returned, an HTTP/1 server reads what is left of the
// request's body before it answers or takes the connection's next request:
// that wait has d too, for every body (finish), so a connection whose
// request was answered is not kept for a body that never comes.
func Handler(d time.Duration, quietBody func(*http.Request) bool, next http.Handler) http.Handler {
	if d <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pw := &progressWriter{ResponseWriter: w, rc: http.NewResponseController(w), d: d}
		pw.extend()
		if r.Body != nil && r.Body != http.NoBody {
			timed := quietBody == nil || !quietBody(r)
			pw.unread = r.ProtoMajor == 1
			pw.drains = timed && r.ProtoMajor == 1
			r.Body = &progressBody{ReadCloser: r.Body, pw: pw, timed: timed}
		}
		defer pw.finish()
		next.ServeHTTP(pw, r)
	})
}

// progressBody extends the write deadline as request body bytes arrive, at
// most every d/4, and gives each read d to return (timed).
type progressBody struct {
	io.ReadCloser
	pw    *progressWriter
	last  time.Time
	timed bool
}

// Unwrap is the body it reads (a tunnel's stream reads it directly).
func (b *progressBody) Unwrap() io.ReadCloser { return b.ReadCloser }

func (b *progressBody) Read(p []byte) (int, error) {
	if b.timed {
		b.pw.awaitBody()
	}
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.pw.bodyEnded()
	}
	if b.timed {
		b.pw.bodyAnswered()
	}
	if n > 0 && time.Since(b.last) >= b.pw.d/4 {
		b.last = time.Now()
		b.pw.extend()
	}
	return n, err
}

type progressWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
	d  time.Duration

	// mu orders extends against finish: a request body may still be read
	// (and extend the deadline) by a goroutine that outlives the handler,
	// the proxy's chunk reader after a timeout, and once the handler has
	// returned the response is gone (HTTP/2 released the stream, which
	// crashed the relay; HTTP/1 may be serving the conn's next request).
	mu   sync.Mutex
	done bool

	// The read deadline (mu): waiting counts the calls that wait for the
	// request body now, and the deadline is cleared when the last returns,
	// so it never outlasts them: an HTTP/2 stream's deadline ends its body
	// for good once it passes, and an HTTP/1 connection's would end the
	// request (its context) while the server watches the connection after
	// the body. unread is an HTTP/1 request whose body has not ended: the
	// server reads what is left of it when it writes the response's
	// headers, inside a Write or Flush (drains: unread, and not a quiet
	// body) or after the handler (finish).
	waiting int
	unread  bool
	drains  bool
}

func (p *progressWriter) extend() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.done {
		_ = p.rc.SetWriteDeadline(time.Now().Add(p.d))
	}
}

// awaitBody gives the wait for the request body that starts now d.
func (p *progressWriter) awaitBody() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.waiting++
	if !p.done {
		_ = p.rc.SetReadDeadline(time.Now().Add(p.d))
	}
}

// bodyEnded notes the end of the request body.
func (p *progressWriter) bodyEnded() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.unread, p.drains = false, false
}

// bodyAnswered ends a wait awaitBody started.
func (p *progressWriter) bodyAnswered() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.waiting--; p.waiting == 0 && !p.done {
		_ = p.rc.SetReadDeadline(time.Time{})
	}
}

// drainsBody is whether a write may wait for the request body (drains).
func (p *progressWriter) drainsBody() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.drains
}

// finish ends extends once the handler has returned. The server's read of
// a body the handler left (unread) gets d, set here and left set: the
// server sets the connection's next deadlines itself once it has the
// body. The answer is written after that read, so it gets d more.
func (p *progressWriter) finish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.unread && !p.done {
		_ = p.rc.SetReadDeadline(time.Now().Add(p.d)) // the last one this request sets
		_ = p.rc.SetWriteDeadline(time.Now().Add(2 * p.d))
	}
	p.done = true
}

func (p *progressWriter) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return p.ResponseWriter.Write(b)
	}
	if p.drainsBody() {
		p.awaitBody()
		defer p.bodyAnswered()
	}
	n := 0
	for len(b) > 0 {
		p.extend()
		m, err := p.ResponseWriter.Write(b[:min(len(b), writeProgressSlice)])
		n += m
		if err != nil {
			return n, err
		}
		b = b[m:]
	}
	return n, nil
}

func (p *progressWriter) Flush() {
	if p.drainsBody() {
		p.awaitBody()
		defer p.bodyAnswered()
	}
	p.extend()
	_ = p.rc.Flush()
}

// Hijack keeps websocket, terminal and CONNECT upgrades working through the
// wrapper; the hijacked connection keeps the deadline set so far, as it kept
// the server's WriteTimeout before.
// allow:wrapper — the wrapper must expose http.Hijacker itself.
func (p *progressWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, rw, err := p.rc.Hijack()
	if err == nil {
		p.done = true // the connection's deadlines are its new owner's
	}
	return c, rw, err
}

// Unwrap lets http.ResponseController reach the server's writer.
func (p *progressWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }
