// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package share

import (
	"context"
	"errors"
	"math/rand/v2" // nosemgrep: math-random-used -- a retry's jitter, not a secret
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
)

// The wait before a receive asks a relay again that refused a connection
// for its source address's limit (nf1.ErrTooMany): openBase, twice as long
// after each further refusal, openMax at most, less up to half of it in
// jitter; openWait bounds one open's waits.
const (
	openBase = 250 * time.Millisecond
	openMax  = 2 * time.Second
	openWait = 4 * time.Minute
)

// Opens opens the sessions of one receive so that receives behind one
// address (an office's NAT) do not shut each other out at the relay, which
// limits the connections of an address:
//
//   - at most one session at a time is a first one, the rest say they are
//     extra (nfnet.DialOptions.Extra), and the relay counts those apart;
//   - a refusal for the address's limit fails no open: it waits and asks
//     again, one of the receive's opens at a time, so a receive that has a
//     session goes on with those it has.
//
// The zero value is ready; Open is the body of an xfer.Opener.
type Opens struct {
	first atomic.Bool // a session, or an open, is the receive's first one
	once  sync.Once
	line  chan struct{} // held by the open that asks again
}

// Open runs dial until it opens a session, fails for another reason than
// the address's limit, ctx ends or openWait passed (then its error is the
// last refusal). extra is what dial passes as nfnet.DialOptions.Extra. The
// caller calls ended when the session it opened ended.
func (o *Opens) Open(ctx context.Context, dial func(ctx context.Context, extra bool) error) (ended func(), err error) {
	o.once.Do(func() { o.line = make(chan struct{}, 1) })
	var late <-chan struct{} // openWait since the first refusal
	inLine := false
	for wait := openBase; ; wait = min(2*wait, openMax) {
		// Asked at each try: the first session may have ended meanwhile.
		extra := !o.first.CompareAndSwap(false, true)
		err := dial(ctx, extra)
		if err == nil && extra {
			ended = func() {}
		} else if err == nil {
			ended = sync.OnceFunc(func() { o.first.Store(false) })
		} else if !extra {
			o.first.Store(false)
		}
		if err == nil || !errors.Is(err, nf1.ErrTooMany) {
			if inLine {
				<-o.line
			}
			return ended, err
		}
		if late == nil {
			bound, cancel := context.WithTimeout(ctx, openWait)
			defer cancel()
			late = bound.Done()
		}
		if !inLine {
			select {
			case o.line <- struct{}{}:
				inLine = true
			case <-late:
				return nil, err
			}
		}
		t := time.NewTimer(wait - rand.N(wait/2+1)) // #nosec G404 -- a retry's jitter, not a secret
		select {
		case <-t.C:
		case <-late:
			t.Stop()
			<-o.line
			return nil, err
		}
	}
}
