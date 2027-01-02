// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// TestDirectFallbackChosenStreamDiesBeforeItsMove: the fallback chose a
// relayed stream (its dial returned) and that stream dies before the
// fallback's Move takes it (after the re-attach's own TLS handshake on
// it: a stream dead before that is a dial that failed, tried again), the window the link simulator's harness lost
// a session in (it gave up with no stream until the
// detach bound). Here the Move takes the dead stream as the session's,
// so its end is the session's next fallback: the session re-attaches on
// another relayed stream, every byte back once, in order.
func TestDirectFallbackChosenStreamDiesBeforeItsMove(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := newDirectRig(t, DirectOn, rigMem)
		var kill atomic.Bool
		dial := r.d.cfg.Relayed
		r.d.cfg.Relayed = func(ctx context.Context, route string) (net.Conn, error) {
			c, err := dial(ctx, route)
			if err == nil && kill.CompareAndSwap(true, false) {
				c = &diesAtItsMove{Conn: c} // chosen, then dead before the Move
			}
			return c, err
		}
		ds, tc, events := r.session(t)
		echo(t, tc, 4<<20, func() {
			waitPath(t, events, PathDirect)
			kill.Store(true)
			p := r.d.pair("web", "web")
			p.mu.Lock()
			_ = p.q.CloseWithError(0, "the direct path dies")
			p.mu.Unlock()
			if e := waitPath(t, events, PathRelayed); e.Reason != ReasonDirectLost {
				t.Fatalf("fallback reason %q", e.Reason)
			}
			if e := waitPath(t, events, PathRelayed); e.Reason != ReasonRelayLost {
				t.Fatalf("re-attach reason %q", e.Reason)
			}
			if kill.Load() {
				t.Fatal("the fallback never dialled a relayed stream")
			}
		})
		select {
		case <-ds.Done():
			t.Fatal("the session ended")
		case <-after(t, 10*time.Millisecond):
		}
	})
}

// diesAtItsMove is a relayed re-attach's stream that dies once its TLS
// handshake ended: the handshake is its first two writes (crypto/tls
// writes each flight of a TLS 1.3 client at once), the third is the
// Move's OPEN, which finds it dead.
type diesAtItsMove struct {
	net.Conn
	writes atomic.Int32
}

func (c *diesAtItsMove) Write(p []byte) (int, error) {
	if c.writes.Add(1) > 2 {
		_ = c.Conn.Close()
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}
