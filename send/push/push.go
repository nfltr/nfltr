// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package push is the sending half of a transfer into a machine that
// receives (nfltr serve --recv, an inbox): the first words of each session,
// and the sessions at once until the receiver's answer. nfltr cp and
// nfltr-send send to a grant run on it.
package push

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/send/xfer"
	"github.com/nfltr/nfltr/send/xfer/verified"
)

// run is a stripe of the receive (xfer's run of 256 chunks of
// verified.GroupSize): one session per run at most is useful.
const run = 256 * verified.GroupSize

// MaxAtOnce is a transfer's sessions at once: nfltr-send's receive
// default (--connections 4); Tries the sessions opened again after a cut
// one (nfltr-send's --tries 10).
const (
	MaxAtOnce = 4
	Tries     = 10
	askAgain  = 500 * time.Millisecond // before a receive that has all its bytes is asked how it ended
)

// wantWait is how long a service may take without a sign that anything moves: it
// has the sender wait for a place (an inbox: half an hour at most), then reads
// back what it holds of the files, and checks all of them at the end. Its
// connection may be alive all the while.
func wantWait(src *xfer.Source) time.Duration {
	_, total := src.Files()
	return time.Hour + time.Duration(total/(10<<20))*time.Second
}

// errQuiet ends a transfer whose service did nothing for wantWait.
var errQuiet = errors.New("the other machine took the offer and did nothing with it for a long time")

// AtOnce is src's sessions at once: one per stripe run of its files,
// at most MaxAtOnce.
func AtOnce(src *xfer.Source) int {
	n := 0
	for _, e := range src.Manifest.Entries {
		if !e.Dir {
			n += int(max(1, (e.Size+run-1)/run))
		}
		if n >= MaxAtOnce {
			return MaxAtOnce
		}
	}
	return max(1, n)
}

// Said is what a sender knows of its files when no answer settles it
// (send spec/CopyEnd.tla): a session that ended after its last byte had gone
// and before the answer may have landed them.
type Said struct {
	waiting atomic.Int32 // sessions that wait for the answer now
	lost    atomic.Bool  // one of them was cut
	cut     atomic.Bool  // a session was cut
}

// MayHaveLanded is whether the files may be there though no answer said so.
// refused: the service refused the transfer. That settles the sessions that
// still wait, one receive's, but none that was cut: another process may
// answer since.
func (c *Said) MayHaveLanded(refused bool) bool {
	return c.lost.Load() || c.waiting.Load() > 0 && (!refused || c.cut.Load())
}

// Offline is whether err is the relay's word, once the open bound passed,
// that the machine is not online: asked again at once, it says so again.
func Offline(err error) bool {
	e, ok := errors.AsType[*nfnet.Error](err)
	return ok && e.Reason == relayv1.ErrorReason_ERROR_REASON_AGENT_OFFLINE.String()
}

// Conn is a session of a transfer (an *nfnet.Conn; a test's pipe).
type Conn interface {
	io.ReadWriter
	Close() error
	Reset() error
}

// Result is one session's end: the service's answer, the bytes it sent.
type Result[S Conn] struct {
	Answer xfer.Answer
	Sent   int64
	Err    error
	S      S    // the session, not ended yet when it is Stripe's final one
	ok     bool // S is set (a session that opened)
	// asked: everything it was asked for had gone (Serving.Asked).
	asked bool
}

// Stripe serves src over first and k-1 more sessions at once (open
// opens one up to the service's hello and the Transfer written) until a
// session gets the service's answer (final, not yet ended), every session
// ended without it (final nil, last the last cut one's error), or ctx
// ends. A cut session is opened again, at most Tries times with
// nothing received between them, and one
// answered Part after its set, so k run until the answer. A machine that is
// not online ends it (last), unless another session runs: the open waited
// for it already. said keeps what an end without the answer may say. end
// ends each other session (ok: it carried its part). onTick runs at each
// tick.
func Stripe[S Conn](ctx context.Context, src *xfer.Source, k int, first S, open func() (S, error), end func(S, bool), said *Said, progress *atomic.Int64, tick <-chan time.Time, onTick func()) (final *Result[S], sent int64, last error) {
	return stripe(ctx, src, k, first, open, end, said, progress, tick, onTick, nil, nil)
}

// sourceFailed is whether err is of this end's files: another session would
// only repeat it.
func sourceFailed(err error) bool {
	return errors.Is(err, xfer.ErrChanged) || errors.Is(err, xfer.ErrUnread)
}

// stripe is Stripe that tells file each entry's bytes as they are written
// (xfer.Serving.File; nil: nobody), from several sessions at once, and asks
// leave (xfer.Serving.Leave; nil: none) whether a session is to be opened anew.
func stripe[S Conn](ctx context.Context, src *xfer.Source, k int, first S, open func() (S, error), end func(S, bool), said *Said, progress *atomic.Int64, tick <-chan time.Time, onTick func(), file func(index int, n int64), leave func(left int64, over <-chan struct{}) bool) (final *Result[S], sent int64, last error) {
	results := make(chan Result[S])
	done := make(chan struct{}) // nothing reads results any more
	defer close(done)
	report := func(r Result[S]) {
		select {
		case results <- r:
		case <-done:
			if r.ok {
				_ = r.S.Reset()
			}
		}
	}
	var live atomic.Int32 // the sessions being served
	limit := wantWait(src)
	quiet := time.NewTimer(limit)
	defer quiet.Stop()
	serve := func(s S) {
		live.Add(1)
		asked := false
		// progress is what the service holds, as its sessions tell it: of
		// their counts, the largest.
		a, n, err := src.ServeWith(s, xfer.Serving{File: file, Leave: leave, Delivered: func(n int64) {
			quiet.Reset(limit)
			for p := progress.Load(); n > p && !progress.CompareAndSwap(p, n); p = progress.Load() {
			}
		}, Asked: func() { asked = true; said.waiting.Add(1) }})
		live.Add(-1)
		report(Result[S]{Answer: a, Sent: n, Err: err, S: s, ok: true, asked: asked})
	}
	more := func() {
		s, err := open()
		if err != nil {
			report(Result[S]{Err: err})
			return
		}
		serve(s)
	}
	again := func() { // the bytes of a cut session are still being taken: its end comes soon
		select {
		case <-time.After(askAgain):
		case <-ctx.Done():
		}
		more()
	}
	go serve(first)
	for range k - 1 {
		go more()
	}
	running, tries, at := k, Tries, int64(0)
	_, all := src.Files()
	parts := int64(0) // sent to sessions answered Part
	for final == nil && running > 0 {
		select {
		case <-ctx.Done():
			return nil, sent, last
		case <-quiet.C:
			return nil, sent, errQuiet
		case <-tick:
			onTick()
		case r := <-results:
			running--
			sent += r.Sent
			if r.ok && r.Err != nil && !sourceFailed(r.Err) {
				said.cut.Store(true)
				if r.asked {
					said.lost.Store(true)
				}
			}
			if r.asked {
				said.waiting.Add(-1)
			}
			if r.Err == nil && r.Answer.Part {
				// Each has the set it asked for, and the sets are apart: a
				// service that took them all twice asks without end.
				if parts += r.Sent; parts > 2*all {
					r.Err = fmt.Errorf("%w: the service took all of it and asks for it again", xfer.ErrProtocol)
					final = &r
				}
			}
			switch {
			case final != nil:
			case r.Err == nil && r.Answer.Part: // its set is in: another session commits
				// The receive opens a session for the slot this one freed
				// (nfltr-send's receiver dials it; here it waits for ours)
				// and sized the sets of those still to come for it: open
				// it, else chunks may be left that no session asks for. One
				// that carried nothing (opened with none left) frees none.
				if r.Sent > 0 && ctx.Err() == nil {
					running++
					go more()
				} else if running == 0 && tries > 0 && ctx.Err() == nil {
					// The last one, and it had nothing to send: another, cut
					// since, had it all, and the receive has yet to say how
					// it ended (send spec/CopyEnd.tla part-is-the-end).
					tries--
					running++
					go again()
				}
			case r.Err == nil, sourceFailed(r.Err):
				final = &r // the answer: committed, or refused; or a source changed, or cannot be read
			default:
				last = r.Err
				if Offline(r.Err) && live.Load() == 0 {
					return nil, sent, last
				}
				if p := progress.Load(); p > at { // the transfer moves on: only cuts in a row end it
					at, tries = p, Tries
				}
				if tries > 0 && ctx.Err() == nil {
					tries--
					running++
					go more()
				}
			}
			if r.ok && final != &r {
				end(r.S, r.Err == nil)
			}
		}
	}
	return final, sent, last
}
