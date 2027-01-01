// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// toldConn is a relayed stream whose reset carries why, as the relay's
// connection passes the agent's abort on (the rig's pipe resets bare).
type toldConn struct {
	net.Conn
	why *link.Abort
}

func (c toldConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, errMemReset) {
		err = c.why
	}
	return n, err
}

func (c toldConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if errors.Is(err, errMemReset) {
		err = c.why
	}
	return n, err
}

// TestDirectTargetDownEndsTheSession: a session whose service's target does
// not answer (its program is stopped) ends at once with the agent's reason,
// not after re-attaching once a second until the detach bound: a browser
// waited 30 s for a page whose web server was off. Once a session has
// re-attached its target was reached, so the same code on a later stream is
// a hop's word on that stream: the agent holds the session, which goes on.
func TestDirectTargetDownEndsTheSession(t *testing.T) {
	t.Parallel()
	for _, reason := range []relayv1.ErrorReason{relayv1.ErrorReason_ERROR_REASON_TARGET_REFUSED, relayv1.ErrorReason_ERROR_REASON_TARGET_UNREACHABLE} {
		why := &link.Abort{Code: dataplane.AbortCode(reason), Msg: "connection refused"}
		told := func(c net.Conn) net.Conn { return toldConn{Conn: c, why: why} }
		t.Run(reason.String()+"/first stream", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r := newDirectRig(t, DirectOn, rigMem)
				down := make(chan struct{})
				r.l.targets.services.dial = func(context.Context, string, string) (net.Conn, error) {
					<-down
					return nil, errors.New("connection refused")
				}
				r.wrap = told
				ds, _, _ := r.session(t)
				close(down)
				select {
				case <-ds.Done():
				case <-after(t, 5*time.Second):
					t.Fatal("the session re-attaches to an agent whose target is down")
				}
				if a, ok := errors.AsType[*link.Abort](ds.Err()); !ok || a.Code != why.Code {
					t.Fatalf("the session ended with %v, want the agent's reason", ds.Err())
				}
			})
		})
		t.Run(reason.String()+"/later stream", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				g := &gate{}
				g.shut.Store(true) // no direct path: the relayed stream is the one that ends
				r := newDirectRig(t, DirectOn, rigMem)
				relayed := r.d.cfg.Relayed
				r.d.cfg.Relayed = func(ctx context.Context, route string) (net.Conn, error) {
					return g.open(ctx, func() (net.Conn, error) { return relayed(ctx, route) })
				}
				r.wrap = told
				ds, tc, _ := r.session(t)
				s := &restarting{ds: ds, tc: tc}
				s.ping(t)
				ds.mu.Lock()
				ds.moveAt = time.Now()
				ds.mu.Unlock()
				g.shut.Store(false)
				_ = r.l.targets.services.direct.liveSessions()[0].c.Current().(pathStream).Reset()
				s.ping(t)
				if err := ds.Err(); err != nil {
					t.Fatalf("the session goes on with an end's reason: %v", err)
				}
			})
		})
	}
}
