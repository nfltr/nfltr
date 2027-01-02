// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package share

import (
	"errors"
	"net"
	"sync"
	"time"
)

// The share's end bounds on its nf1 sessions (relaycore/spec/ShareDuplex.tla): AckWait (A) since the last
// progress while a write waits, A plus a quiet wait (Q) since the last
// progress always, on both sides. EndBound is their maximum.
const (
	AckWait   = 60 * time.Second
	QuietWait = 10 * time.Second
	EndBound  = AckWait + QuietWait
)

// ErrNoProgress ends a share session that moved nothing within its bound.
var ErrNoProgress = errors.New("the share stopped moving: nothing arrived or was taken for over a minute; it ends here (ask the sender to share again)")

// Watch is c under the share's end bounds. Progress is a read that
// returned bytes (TLS 1.3 delivers each byte once, authenticated, in
// records of at most 16 KiB, RFC 8446 5.1: a duplicate or a lone
// keepalive is never progress) or a write that handed bytes on and
// returned no error (the session's flow control takes them only as the
// peer reads; what a failed write counts went nowhere, handed); with
// WatchPulse, also the transfer's work on what it holds (Pulse.Work). A break is
// no progress either: the transfer resumes on a new session, whose first
// byte is. When a bound passes, Watch closes c, and every Read and Write
// returns ErrNoProgress.
func Watch(c net.Conn) net.Conn { return WatchPulse(c, nil) }

type watched struct {
	net.Conn
	mu      sync.Mutex
	t       *time.Timer
	last    time.Time // the last progress
	writing int       // writes waiting
	ended   bool
	pulse   *Pulse // the transfer's, told this session's progress (nil: none)
}

// due is when the bound passes: A after the last progress while a write
// waits (ShareDuplex AckWait), A+Q after it always (its silence bound).
// The transfer's work on what it holds (Pulse.Work) counts as the
// session's progress: the bounds run from the later of the two.
func (w *watched) due() time.Time {
	from := w.last
	if at := w.pulse.worked(); at.After(from) {
		from = at
	}
	if w.writing > 0 {
		return from.Add(AckWait)
	}
	return from.Add(EndBound)
}

// check ends the session past its bound, else arms the timer again.
func (w *watched) check() {
	w.mu.Lock()
	if w.ended {
		w.mu.Unlock()
		return
	}
	if d := time.Until(w.due()); d > 0 {
		w.t.Reset(d)
		w.mu.Unlock()
		return
	}
	w.ended = true
	w.mu.Unlock()
	_ = w.Conn.Close()
}

// note records progress (n > 0) and a write's start (+1) or end (-1).
func (w *watched) note(n, writing int) {
	if n > 0 {
		w.pulse.Note()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if n > 0 {
		w.last = time.Now()
	}
	w.writing += writing
	if !w.ended {
		w.t.Reset(max(time.Until(w.due()), 0))
	}
}

// err is err as the share sees it: ErrNoProgress once this side's bound
// passed, also when the peer's equal bound closed the session first (both
// sides silent past it: the share stopped moving, not a clean end).
func (w *watched) err(err error) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil && (w.ended || !time.Now().Before(w.due())) {
		return ErrNoProgress
	}
	return err
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	w.note(n, 0)
	return n, w.err(err)
}

// quantum is the most a write hands on as one unit of progress: one
// TLS record's plaintext (RFC 8446 5.1). A larger write moves in quanta,
// so a slow leg shows progress every quantum, not once a whole buffer is
// taken (ShareDuplex finding 2, code-crawl).
const quantum = 16 << 10

// handed is how much of a write that returned n and err is progress: n
// of a write that returned whole, nothing of one that failed. A write
// that waited on the session's flow control and then failed (the link's
// liveness timeout reset the session, 15 s after its network died)
// returns the bytes that went into the session's window before it
// waited: nobody acknowledged them, and they are no progress now.
func handed(n int, err error) int {
	if err != nil { // failed: what it counts reached nobody
		return 0
	}
	return n
}

func (w *watched) Write(p []byte) (int, error) {
	var done int
	for len(p) > 0 {
		q := p[:min(len(p), quantum)]
		w.note(0, 1)
		n, err := w.Conn.Write(q)
		w.note(handed(n, err), -1)
		done += n
		if err != nil {
			return done, w.err(err)
		}
		p = p[n:]
	}
	return done, nil
}

// CloseWrite is c's half close (its clean end, the peer's still read)
// where c has one, else nothing.
func (w *watched) CloseWrite() error {
	if hc, ok := w.Conn.(interface{ CloseWrite() error }); ok {
		return hc.CloseWrite()
	}
	return nil
}

func (w *watched) Close() error {
	w.mu.Lock()
	w.ended = true
	w.t.Stop()
	w.mu.Unlock()
	return w.Conn.Close()
}
