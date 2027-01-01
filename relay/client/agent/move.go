// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/connend"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/grpc"
)

// Moving off a leaving relay replica, make-before-break (pb.Move): the relay
// sends MOVE_RECONNECT on the ConnectHTTP stream; the agent opens a new
// connection (another replica answers it) and serves both; once the new one
// is up it sends MOVE_CONNECTED on the old stream; the relay routes nothing
// new to the old stream and answers MOVE_DONE; the agent closes the old
// stream once the requests it received there are answered, and the old
// connection once its TCP sessions have ended. No request in flight is lost,
// where letting the agent go (and the agent redialling) fails the requests
// the leaving replica had routed to it. An agent advertises it with
// agentwire.MoveKey; a relay that predates it never sends MOVE_RECONNECT.

// errMoved ends a connection the agent moved off.
var errMoved = errors.New("moved to another relay connection")

// errNoWelcome: a move's new stream whose headers carry no Welcome.
var errNoWelcome = errors.New("no welcome")

// moveTCPQuiet is how long the old connection's TCP tunnel must have no
// session before the connection closes, and moveTCPBound how long an agent
// that goes on waits for that at most (a session longer than that is cut);
// one that stops waits for its drain instead (Config.Drain).
const (
	moveTCPQuiet = 500 * time.Millisecond
	moveTCPBound = 30 * time.Second
)

// A move's new connection is tried again while a replica refuses it: the
// relay's load balancer can hand it to the replica moving the agent, or to
// another one above the fleet's mean, and those refuse new agents. The
// relay waits 10 s for MOVE_CONNECTED before it gives up on the move;
// moveRetryFor is the agent's default (agent.moveRetryFor).
const (
	moveRetryEvery = 200 * time.Millisecond
	moveRetryFor   = 8 * time.Second
)

// move is one connection's part in a move.
type move struct {
	// reconnect takes a value on MOVE_RECONNECT: the relay asks again
	// after a move whose tries all failed (its stay ended: relay-core
	// spec/README.md finding 52, Move.tla RecvAgent), so one ask is kept
	// until the connection loop takes it, and a later one dials again.
	reconnect chan struct{}
	connected chan struct{} // closed once the new connection is up
	// letGo: the relay ended this connection's stream without a move
	// (relayLetGo), so no relay waits for the new connection by a time.
	letGo atomic.Bool
	tcp   *tcpStreamGrowth
}

func newMove() *move {
	return &move{reconnect: make(chan struct{}, 1), connected: make(chan struct{}), tcp: &tcpStreamGrowth{}}
}

func (m *move) askReconnect() {
	select {
	case m.reconnect <- struct{}{}:
	default: // one ask already waits
	}
}

// waitsForTCPSessions reports a connection end after which the connection
// stays open until its TCP sessions ended (waitIdle): the agent moved off it,
// or another process with the same agent ID and key took over (a rolling
// update's new pod), which the relay sends every new session.
func waitsForTCPSessions(err error) bool {
	return errors.Is(err, errMoved) || connend.IsSessionReplaced(err)
}

// relayLetGo reports a ConnectHTTP end by which the relay let the
// connection go without a move: a leaving replica that gave up moving the
// agent ends the stream Canceled, a graceful stop (GOAWAY) ends it too. Its
// TCP sessions are not over: the agent connects again at once and closes
// the connection once they ended, as after a move.
func relayLetGo(err error) bool { return err == nil || isGracefulStopError(err) }

// waitIdle returns once the connection's TCP tunnel has had no session for
// moveTCPQuiet (none at all, once no service takes one any more: closing),
// or once ctx ends, which bounds the wait: a stop's by Config.Drain, any
// other by moveTCPBound (waitIdleDraining). It ends the watches meanwhile
// (unwatch), which would last to that bound.
func (g *tcpStreamGrowth) waitIdle(ctx context.Context) {
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	quietSince := time.Now()
	for {
		if g.unwatch != nil {
			g.unwatch()
		}
		if g.active.Load() > 0 || g.held != nil && g.held() {
			quietSince = time.Now()
		} else if time.Since(quietSince) >= moveTCPQuiet || g.closing() {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// waitIdleDraining is waitIdle for a connection that ended while it still
// carries TCP sessions: moved off, let go, or taken over by another process
// (connend.IsSessionReplaced: the relay sends that process the new
// sessions). It closes once they ended, or after moveTCPBound. A stop
// meanwhile (ctx ending: nfltr up's SIGTERM in a rolling update's old pod)
// drains them for drain from then on, as it does a live connection's
// (Config.Drain), whatever is left of moveTCPBound; without a drain the
// stop ends the wait. Guards TestWaitIdleDrainsOnStop,
// TestStopDrainsAsLongAsItSays and nfltr's TestOrgTakeoverKeepsOpenStream.
//
// taken, set, is when another process took the agent over: the relay keeps
// this connection from then for a time of its own (the other process at
// another of its replicas); a stop says how long is left when that is less
// than the drain (sayShortDrain).
func (g *tcpStreamGrowth) waitIdleDraining(ctx context.Context, drain time.Duration, taken time.Time, logger *slog.Logger) {
	if drain <= 0 {
		wctx, cancel := context.WithTimeout(ctx, moveTCPBound)
		defer cancel()
		g.waitIdle(wctx)
		return
	}
	wctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	bound := time.AfterFunc(moveTCPBound, cancel)
	defer bound.Stop()
	defer context.AfterFunc(ctx, func() {
		if bound.Stop() {
			if !taken.IsZero() {
				g.sayShortDrain(drain, taken, logger)
			}
			time.AfterFunc(drain, cancel)
		}
	})()
	g.waitIdle(wctx)
}

// sayShortDrain says at a stop that the relay may end the open sessions
// before drain does (relay-core spec/ReplacedDrain.tla Stop): when the
// other process reached another of its replicas, which this one cannot
// know, it keeps the replaced connection for what it answered
// (growth.keeps), or for dataplane.ReplacedWait when it predates the
// answer. taken is when another process took the agent over, zero for not
// yet.
func (g *tcpStreamGrowth) sayShortDrain(drain time.Duration, taken time.Time, logger *slog.Logger) {
	keeps := time.Duration(g.keeps.Load())
	why := "the relay's limit"
	if keeps == 0 {
		keeps, why = dataplane.ReplacedWait, "this relay's version keeps them no longer, whatever the drain: update the relay"
	}
	left := keeps
	if !taken.IsZero() {
		left -= time.Since(taken)
	}
	if left >= drain || g.active.Load() == 0 {
		return
	}
	msg := "another process serves this agent now: if it reached another replica of the relay, the relay ends this one's open sessions before the drain is over"
	if taken.IsZero() {
		msg = "if another process takes this agent over at another replica of the relay, the relay ends this one's open sessions before the drain is over"
	}
	logger.Warn(msg, "drain", drain, "sessions end within", max(left, 0).Round(time.Second), "why", why)
}

// moveConnect opens a move's new connection: one the relay accepted (its
// headers carry the Welcome; a refused stream ends without), tried every
// moveRetryEvery for up to moveRetryFor. moveRetryFor also bounds each
// attempt (its dial, the stream's accept): the relay gives up on the move
// 10 s after MOVE_RECONNECT, so a connection still stalled past it serves
// no move. A refusal of a fatal class (connend.FatalClass: a revoked
// key's Unauthenticated) is not tried again: it returns at once, wrapped,
// for the loop to stop with (the relay's Revocation.tla, NoRetryAfterRefusal; guard
// TestRevokedAgentStopsDuringAMove). release ends the new stream's context;
// call it once its connection is closed.
//
// After a relay let the connection go (letGo: its stream ended, as every
// agent's does when the relay stops) no relay waits for the new one, and
// moveRetryFor bounds the tries only, not an attempt under way: every
// agent of a restarted relay would give up the connection it waits on at
// the same instant, moveRetryFor after the stop, and dial again together
// (relayDials; guard TestFleetReturnsAfterARelayRestart).
func (a *agent) moveConnect(ctx context.Context, letGo bool) (conn *grpc.ClientConn, client pb.DispatcherClient, stream pb.Dispatcher_ConnectHTTPClient, streamCtx context.Context, release func(), err error) {
	until := time.Now().Add(a.moveRetryFor)
	for {
		actx, cancel := context.WithCancel(ctx)
		late := time.AfterFunc(time.Until(until), func() {
			if !letGo {
				cancel()
			}
		})
		conn, client, stream, streamCtx, err = a.connectOnce(actx, time.Now(), a.cfg.Retries)
		if err == nil {
			md, herr := stream.Header()
			if herr == nil && agentwire.HasWelcome(md) && (late.Stop() || letGo) {
				return conn, client, stream, streamCtx, cancel, nil
			}
			err = fmt.Errorf("the relay refused the new stream: %w", cmp.Or(herr, errNoWelcome))
			_ = conn.Close()
		}
		late.Stop()
		cancel()
		if ctx.Err() != nil || time.Now().After(until) || connend.FatalClass(err) != connend.NotFatal {
			return nil, nil, nil, nil, nil, err
		}
		select {
		case <-ctx.Done():
			return nil, nil, nil, nil, nil, err
		case <-time.After(moveRetryEvery):
		}
	}
}

// drainContexts are a connection cycle's contexts with a drain (Config.Drain
// > 0): the TCP tunnel's (ctx, streamCtx) and the cycle's own outlive a stop
// (ctx ending), so the open TCP sessions run while the ConnectHTTP stream,
// on streamCtx, ends at once; end cancels them once the cycle is over.
// Without a drain they are ctx and streamCtx.
func drainContexts(ctx, streamCtx context.Context, drain time.Duration) (tcpCtx, tcpStreamCtx, cycleCtx context.Context, end func()) {
	if drain <= 0 {
		return ctx, streamCtx, ctx, func() {}
	}
	tcpCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	tcpStreamCtx, cancelStream := context.WithCancel(context.WithoutCancel(streamCtx))
	return tcpCtx, tcpStreamCtx, tcpCtx, func() { cancel(); cancelStream() }
}
