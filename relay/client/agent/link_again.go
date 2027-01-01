// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
	"github.com/nfltr/quic-go"
)

// A share's agent link that settled on TCP (its first QUIC dial failed, or
// this network's memory of one skipped it) goes back to QUIC while the share
// runs. QUIC is dialled again beside the TCP connection, at quicfirst.Again's
// pace; one that comes up is bound to the link as another connection of it,
// and the relay opens every new session on a link's QUIC connection when it
// has one. The sessions that are open stay on TCP, which stays up: the
// share's sender ends them (QueueConn.OnTCPLeg, LeaveLeg), at a point where
// it still has bytes to send, and the receiver opens each again (relay
// spec/RelayLeg.tla BDial, Back). So does a session the relay opened on the
// agent's gRPC stream because the link was not up in time. Only a share's
// agent does this: another service's sessions are not its to end, and its
// link moves at the agent's next connection.

// again dials QUIC beside the link's TCP connection until ctx ends, the
// relay refused it, or the dials ran out, and serves each connection that
// comes up with accept until it ends.
func (l *agentLink) again(ctx context.Context, accept func(string, []byte, peerlink.Session)) {
	pace := new(quicfirst.Again)
	if l.dial.park != nil { // the agent's, over the links of all its primaries
		pace = &l.dial.park.again
	}
	for {
		wait, ok := pace.Wait()
		if !ok {
			return
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return
		}
		if l.refused.Load() {
			return
		}
		began := time.Now()
		err := l.beside(ctx, accept)
		if ctx.Err() != nil || quicAnswered(err) {
			return
		}
		pace.Failed()
		if key := l.quicKey(); err != nil && key != "" {
			quicfirst.Failed(l.dial.QUIC.udpFailures(), key, began)
		}
	}
}

// errBesideOnce: a connection beside the TCP one is dialled once (beside).
var errBesideOnce = errors.New("agent link: the QUIC connection beside the TCP one ended")

// beside makes one QUIC connection of the link and serves it until it ended
// or ctx did (nil), or fails: the dial, or a relay that refused the
// connection as it was bound.
func (l *agentLink) beside(ctx context.Context, accept func(string, []byte, peerlink.Session)) error {
	b := &agentLink{dial: l.dial, token: l.token, offer: l.offer, logger: l.logger, growth: l.growth}
	var dialled atomic.Bool
	drain := sync.OnceFunc(func() { drainNow(b.quicNode) })
	var err error
	b.quicNode, err = quiclink.New(quiclink.Config{
		// The connection it is given, once: a further dial says that one
		// ended, and the pace is again's, not the Node's.
		Dial: func(ctx context.Context, peer string, qc *quic.Config) (*quic.Conn, error) {
			if dialled.Swap(true) {
				go drain()
				return nil, errBesideOnce
			}
			return b.dialQUICNode(ctx, peer, qc)
		},
		Connect:  []string{linkRelayPeer},
		Liveness: l.dial.Liveness,
		Window:   tcpDataWindow, MaxSessions: tcpDataMaxSessions,
	})
	if err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(ctx, quicfirst.AgainBound)
	q, err := b.dialQUIC(dctx, b.quicNode.QUICConfig(), nil)
	cancel()
	if err != nil {
		drainNow(b.quicNode)
		return err
	}
	b.preQUIC.Store(q)
	stop := context.AfterFunc(ctx, drain)
	defer stop()
	b.serve(b.quicNode, accept)
	if why := context.Cause(q.Context()); !b.bound.Load() && quicAnswered(why) && ctx.Err() == nil {
		return why
	}
	return nil
}

// quicUp counts q, a QUIC connection of a share's link just made, as one the
// relay opens new sessions on (linkPark.quic), until it ends. The relay says
// nothing when it binds a connection, only when it refuses one, within a
// round trip of the hello: q counts from two of them on.
func (l *agentLink) quicUp(q *quic.Conn) {
	p := l.dial.park
	if !l.dial.share || p == nil {
		return
	}
	up := time.AfterFunc(max(2*q.ConnectionStats().SmoothedRTT, 50*time.Millisecond), func() {
		if q.Context().Err() != nil {
			return
		}
		l.bound.Store(true)
		if key := l.quicKey(); key != "" {
			quicfirst.Passed(l.dial.QUIC.udpFailures(), key)
		}
		p.quic.Add(1)
		context.AfterFunc(q.Context(), func() { p.quic.Add(-1) })
	})
	context.AfterFunc(q.Context(), func() { up.Stop() })
}

// quicKey names the network for the memory of QUIC's failures; "": none is
// kept (TransportAuto's alone).
func (l *agentLink) quicKey() string {
	if l.dial.linkTransport() != TransportAuto {
		return ""
	}
	return l.dial.QUIC.networkKey(context.Background(), l.offer.QUICPort)
}

// sessionLeg is the TCP connection under a share's session.
type sessionLeg struct {
	link  *linkPark
	still func() bool // the session is on it still (nil: it never moves)
	leave func()
}

// leftLegAbort ends a share's session for the client to open another
// (QueueConn.LeaveLeg). Its code is one a client takes as the session's end:
// it does not re-attach (DirectSession.fallback), which would put the
// session on a TCP connection again.
var leftLegAbort = &link.Abort{Code: endedAbort.Code, Msg: "this session's sender goes on over a better connection to the relay"}

// setLeg tells target, a queued service's session p's end, of the TCP
// connection the session is on, if it is a share's.
func setLeg(target net.Conn, p sessionPlan, still func() bool, leave func()) {
	if q, ok := target.(*QueueConn); ok && p.link != nil {
		q.leg.Store(&sessionLeg{link: p.link, still: still, leave: leave})
	}
}

// OnTCPLeg reports whether the session, a share's, is relayed on a TCP
// connection of its agent (the link's, or the gRPC stream) while the link has
// a QUIC one, on which the relay opens every new session.
func (c *QueueConn) OnTCPLeg() bool {
	l := c.leg.Load()
	return l != nil && l.link.quic.Load() > 0 && (l.still == nil || l.still())
}

// LeaveLeg ends the session, one OnTCPLeg said yes of, at once, as failed at
// both ends: nothing waits for what is on its way. Its client opens another
// in its place and re-attaches nothing. Any other session is left as it is.
func (c *QueueConn) LeaveLeg() {
	if l := c.leg.Load(); l != nil {
		l.leave()
	}
}

// abortSession resets s with a, or without a where s carries none.
func abortSession(s net.Conn, a *link.Abort) {
	if r, ok := s.(interface{ AbortWith(*link.Abort) error }); ok {
		_ = r.AbortWith(a)
		return
	}
	_ = pathStream{Conn: s}.Reset()
}
