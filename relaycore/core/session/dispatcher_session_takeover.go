// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// errSessionReplaced is the cancel cause of a tunnel session that a newer
// connection with the same agent ID and the same credential took over.
var errSessionReplaced = errors.New("session replaced by a newer connection of this agent")

// sessionTakeoverWait bounds how long a reconnecting session waits for the
// session it replaces to finish its teardown (registry, inventory and broker
// subscription) before it registers itself.
var sessionTakeoverWait = 10 * time.Second

// sessionTakeover is what a live ConnectHTTP session exposes so a reconnect
// of the same agent can replace it: the key it connected with, a function
// that ends it with errSessionReplaced, and a channel closed once its
// teardown is complete.
type sessionTakeover struct {
	credHash string
	replace  func()
	ended    chan struct{}
	proc     string // its process in spec/Takeover.tla traces; "" untraced
}

// takeOverSession ends this pod's live session of agentID, if any, and
// waits for its teardown, so a reconnect (after a network drop the relay has
// not noticed yet) replaces its own previous session instead of being
// refused. Only the same agent ID on the same credential (the same principal)
// may take over; anything else is refused. The replaced client receives
// errReplacedSessionStatus, which clients treat as final, so two processes that
// share a name cannot evict each other forever. Its TCP stream stays: the
// newest one takes every new session (TCPDispatcher.agentStream), and the
// replaced client closes its connection once the sessions it carries ended
// (relay client v0.19.4+, bounded at 30 s; a rolling update loses no open
// stream). When the new
// connection reached another replica, this one's renewal is superseded and
// the replaced stream leaves routing but stays for its open sessions
// (TCPDispatcher.yield, TestTCPTakeoverOnAnotherReplicaLetsOpenSessionsFinish).
// proc names the connecting session in spec/Takeover.tla traces.
func (d *Dispatcher) takeOverSession(ctx context.Context, agentID, credHash, proc string) error {
	var t *sessionTakeover
	live, moving := false, false
	traceTakeoverStep(d, agentID, proc, credHash, func() (string, string) { // Takeover.tla Connect
		var old *HTTPStream
		if old, live = d.Agents.Load(agentID); live {
			t, moving = old.takeover, old.moving.Load()
		} else {
			_, moving = d.movedAway.Load(agentID)
		}
		switch {
		case moving:
			return "", ""
		case !live:
			return "Connect", ""
		case t == nil:
			return "Refuse", ""
		case t.credHash != credHash:
			return "Refuse", t.proc
		}
		return "Connect", t.proc
	})
	if moving {
		// Its move began since refusesAgents: the session goes on for its
		// requests and holds the agent's subscription until it ends.
		return status.Errorf(codes.Unavailable, "agent %s is moving to another relay replica: connect again", agentID)
	}
	if !live {
		return nil
	}
	if t == nil || t.credHash != credHash {
		d.Logger.Info("agent already connected to this pod with another credential", "AgentID", agentID)
		return status.Errorf(codes.AlreadyExists, "agent %s is already connected with another credential; stop that session or pick another --name", agentID)
	}
	d.Logger.Info("reconnecting agent takes over its previous session", "AgentID", agentID)
	t.replace()
	timer := time.NewTimer(sessionTakeoverWait)
	defer timer.Stop()
	select {
	case <-t.ended:
		return nil
	case <-ctx.Done():
		return status.FromContextError(ctx.Err()).Err()
	case <-timer.C:
		return status.Errorf(codes.Unavailable, "the previous session of agent %s is still closing; retry", agentID)
	}
}

// connectingProcess is the process a ConnectHTTP stream's connection names
// (agentInstanceHeader; zero: none), and whether a relay took it before
// (agentwire.ReconnectKey).
func connectingProcess(ctx context.Context) (i dataplane.Instance, again bool) {
	i = dataplane.ParseInstance(metadata.ValueFromIncomingContext(ctx, agentInstanceHeader))
	return i, !i.IsZero() && len(metadata.ValueFromIncomingContext(ctx, agentwire.ReconnectKey)) > 0
}

// processIndex is the directory's index of agents' newest processes; nil
// without one, and for the relay's own agent, which every replica runs.
func (d *Dispatcher) processIndex(agentID string) directory.ProcessIndex {
	if d.IsInternalAgent(agentID) {
		return nil
	}
	idx, _ := d.IPInventory.(directory.ProcessIndex)
	return idx
}

// refuseReplaced refuses the reconnect of a process that another one
// replaced while it had no connection to hear it on: it hears it now, and
// the agent's name stays with the newer process, here or on another
// replica, connected at this moment or not (spec/Takeover.tla Reconnect,
// NameStaysWithNewest; mutant newest-dial-wins). A new process is never
// refused: the relay cannot tell a live holder from one that died unseen.
// A directory that does not answer refuses nobody for good.
func (d *Dispatcher) refuseReplaced(ctx context.Context, agentID, credHash string, i dataplane.Instance, again bool) error {
	idx := d.processIndex(agentID)
	if idx == nil || !again {
		return nil
	}
	replaced, err := idx.Replaced(ctx, agentID, sessionCredential(credHash), i)
	if err != nil {
		return status.Error(codes.Unavailable, "the relay's directory is unavailable: connect again")
	}
	if replaced {
		d.Logger.Info("a process of the agent that another one replaced connected again: refused", "agent_id", agentID)
		return errReplacedSessionStatus
	}
	return nil
}

// beginConnect waits until no other connection of agentID is being set up
// here, and holds later ones back until connected is called (idempotent):
// once the session is in Agents, where they find and replace it, or once
// it ended. Two at once would each find no session to take over; the one
// that claimed the agent's record last would fail on the other's
// subscription and take the record with it. The later one waits rather
// than being refused: a client does not retry a refused first connection.
func (d *Dispatcher) beginConnect(ctx context.Context, agentID string) (connected func(), err error) {
	timer := time.NewTimer(sessionTakeoverWait)
	defer timer.Stop()
	mine := make(chan struct{})
	for {
		other, busy := d.connecting.LoadOrStore(agentID, mine)
		if !busy {
			return sync.OnceFunc(func() {
				d.connecting.Delete(agentID)
				close(mine)
			}), nil
		}
		select {
		case <-other.(chan struct{}):
		case <-ctx.Done():
			return nil, status.FromContextError(ctx.Err()).Err()
		case <-timer.C:
			return nil, status.Errorf(codes.Unavailable, "another connection of agent %s is still being set up; retry", agentID)
		}
	}
}

// agentTunnelCancel ends one AgentTunnel session (Dispatcher.agentTunnelCancels
// holds the live one per agent ID). A newer connection of the same ID from
// the same process instance (agentInstanceHeader: a reconnect) ends the
// older with errSessionReconnected, a retryable Canceled nobody acts on;
// from another instance with errSessionReplaced,
// so that client learns it was replaced (connend.IsSessionReplaced, final).
// A pointer, so the ending session removes only its own entry.
type agentTunnelCancel struct {
	cancel   context.CancelCauseFunc
	instance string
}

// agentInstanceHeader is agentwire.InstanceHeader: the connecting process's
// instance id.
const agentInstanceHeader = "x-agent-instance"

// errSessionReconnected ends an AgentTunnel stream its own process replaced
// with a newer connection.
var errSessionReconnected = errors.New("stream superseded by this agent's own reconnect")

// errReplacedSessionStatus is what the replaced session's client receives.
// It names no agent ID: clients classify unknown codes by message text.
var errReplacedSessionStatus = status.Error(codes.FailedPrecondition, "this session was replaced by a newer one with the same agent ID and key")
