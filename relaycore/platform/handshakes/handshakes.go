// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package handshakes counts a QUIC socket's unfinished handshakes, so that
// its sources prove their addresses while many run: a forged source costs
// the relay a half-open connection until its timeout, and no limit per
// source sees it.
package handshakes

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/nfltr/quic-go"
)

// validateFrom is the count of unfinished handshakes from which a new one
// is answered with a Retry (RFC 9000 section 8.1.2: stateless, and one
// round trip more for an honest client) before anything is held for it.
const validateFrom = 32

type doneKey struct{}

// Open counts one socket's unfinished handshakes; the zero Open is ready.
type Open struct{ n atomic.Int64 }

// ConnContext is the Transport's ConnContext, or part of it: the handshake
// that starts counts until Done, or until ctx ends with it.
func (o *Open) ConnContext(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
	o.n.Add(1)
	done := sync.OnceFunc(func() { o.n.Add(-1) })
	context.AfterFunc(ctx, done)
	return context.WithValue(ctx, doneKey{}, done), nil
}

// Verify is the Transport's VerifySourceAddress.
func (o *Open) Verify(net.Addr) bool { return o.n.Load() >= validateFrom }

// Done says q's handshake finished: its address is proved.
func Done(q *quic.Conn) {
	if done, ok := q.Context().Value(doneKey{}).(func()); ok {
		done()
	}
}
