// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// TestConnectWhileTheMovedSessionStillEndsIsUnavailable: once a replica
// stops routing to an agent's moved session it still holds that session
// (its route leases, then MOVE_DONE) and its subscription; a connection of the
// same agent landing there in that window is refused as Unavailable, which
// clients try again, not with the broker's "subscription already exists"
// (TestRebalanceAfterScaleUp: a second move landed
// on the replica the agent had just left).
func TestConnectWhileTheMovedSessionStillEndsIsUnavailable(t *testing.T) {
	//serial: the pod IP and relay config it sets are process-wide (directory.GetPodIP reads the environment; viper)
	synctest.Test(t, func(t *testing.T) {
		f := newMoverFleet(t, 2)
		a, b := f.replicas[0], f.replicas[1]
		f.route(a)
		f.connect("agent-x")
		time.Sleep(time.Millisecond) // the bubble's clock stands still: a later session has a later Since (recordMoved)
		f.route(b)
		release, _ := a.RouteHere("agent-x") // a routed request holds the moved session (MOVE_DONE)
		defer release()
		if !a.moveAgent("agent-x") {
			t.Fatal("agent-x was not asked to move")
		}
		waitMove(t, "a stops routing to the moved session", func() bool {
			_, here := a.Agents.Load("agent-x")
			_, there := b.Agents.Load("agent-x")
			return !here && there
		})
		md := metadata.Pairs("x-apikey-agentID", "agent-x", "x-auth-method", "apikey", agentwire.MoveKey, "1")
		c := &moverConn{ctx: testPrincipal(metadata.NewIncomingContext(context.Background(), md)), accepted: make(chan struct{}),
			steps: make(chan pb.Move, 4), recv: make(chan *pb.HTTPProxyResponse, 4), hungUp: make(chan struct{}), ended: make(chan error, 1)}
		go func() { c.ended <- a.ConnectHTTP(c) }()
		select {
		case <-c.accepted:
			c.hangUp()
			t.Fatal("a admitted agent-x while its moved session there still ends")
		case err := <-c.ended:
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("connect while the moved session ends = %v, want Unavailable", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("connect neither accepted nor refused")
		}
	})
}

// TestStopRoutingNeverHidesTheMovedSession: while a replica stops routing
// to a moved session, a connection of its agent finds the session among the
// routed ones or the ones moved away at every instant. In neither, it is
// admitted beside the session, takes the agent's record from the new
// replica's, and fails on the subscription the old one still holds, with an
// error clients do not know as one to try again.
func TestStopRoutingNeverHidesTheMovedSession(t *testing.T) {
	t.Parallel()
	d := &Dispatcher{Agents: &AgentTable{}}
	for i := range 20000 {
		s := &HTTPStream{ID: "agent-x"}
		d.Agents.Store(s.ID, s)
		d.movedAway.Delete(s.ID)
		go d.stopRouting(&agentMove{stream: s})
		for routed := true; routed; {
			_, routed = d.Agents.Load(s.ID)
		}
		if _, ok := d.movedAway.Load(s.ID); !ok {
			t.Fatalf("move %d: the session is neither routed to nor moved away", i)
		}
	}
}

// lookupHook is a session inventory whose next GetIP runs hook instead.
type lookupHook struct {
	sessionInventory
	hook atomic.Pointer[func() (string, error)]
}

func (l *lookupHook) GetIP(ctx context.Context, agentID string) (string, error) {
	if h := l.hook.Swap(nil); h != nil {
		return (*h)()
	}
	return l.sessionInventory.GetIP(ctx, agentID)
}

// TestConnectAdmittedAsTheMoveBeginsIsUnavailable: the replica asks the
// agent to move, or already stops routing to the moved session, after a
// connection of the same agent passed refusesAgents (here during its
// directory lookup, which fails): the connection is still refused as
// Unavailable. It neither ends the moving session nor takes the record from
// the agent's new one.
func TestConnectAdmittedAsTheMoveBeginsIsUnavailable(t *testing.T) {
	//serial: the pod IP and relay config it sets are process-wide (directory.GetPodIP reads the environment; viper)
	for _, tc := range []struct {
		name   string
		routed bool // the moving session is still routed to
	}{{"asked to move", true}, {"stops routing", false}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newMoverFleet(t, 2)
				a, b := f.replicas[0], f.replicas[1]
				inv := &lookupHook{sessionInventory: a.IPInventory.(sessionInventory)}
				a.IPInventory = inv
				f.route(a)
				f.connect("agent-x")
				time.Sleep(time.Millisecond) // a later session has a later Since (recordMoved)
				f.route(b)
				release, _ := a.RouteHere("agent-x") // a routed request holds the moved session (MOVE_DONE)
				defer release()
				moved := func() bool { _, routed := a.Agents.Load("agent-x"); return !routed }
				moveMeanwhile := func() (string, error) {
					if !a.moveAgent("agent-x") {
						t.Error("agent-x was not asked to move")
					}
					if !tc.routed {
						waitMove(t, "a stops routing to the moved session", moved)
					}
					return "", errors.New("directory unavailable")
				}
				inv.hook.Store(&moveMeanwhile)
				a.overShare.Store(true) // refusesAgents looks the agent up
				c := &mockConnectHTTPServer{ctx: makeGRPCContext("agent-x")}
				if err := a.ConnectHTTP(c); status.Code(err) != codes.Unavailable {
					t.Errorf("connect as the move begins = %v, want Unavailable", err)
				}
				waitMove(t, "a stops routing to the moved session", moved)
				_, there, _ := inv.GetSession(t.Context(), "agent-x")
				if s, ok := b.Agents.Load("agent-x"); !ok || there.Seq != s.Session().Seq {
					t.Errorf("the refused connection took the agent's record from its new session: it names %+v", there)
				}
			})
		})
	}
}
