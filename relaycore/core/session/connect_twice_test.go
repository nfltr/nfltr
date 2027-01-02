// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// slowClaim is a session inventory whose first ClaimSession waits for
// answer to close.
type slowClaim struct {
	sessionInventory
	claims atomic.Int64
	answer chan struct{}
}

func (i *slowClaim) ClaimSession(ctx context.Context, agentID string, s directory.Session, labels map[string]string, capabilities []string, ttl time.Duration) (directory.Session, error) {
	if i.claims.Add(1) == 1 {
		<-i.answer
	}
	return i.sessionInventory.ClaimSession(ctx, agentID, s, labels, capabilities, ttl)
}

// TestTwoFirstConnectionsOfAnAgentLeaveOne: an agent's second connection
// arrives while its first is still being set up (here its claim of the
// agent's record is still unanswered): neither finds a session to take over. The later one
// waits for the first and takes it over, as it would a moment later; it
// serves, and the agent's record names it.
func TestTwoFirstConnectionsOfAnAgentLeaveOne(t *testing.T) {
	//serial: the pod IP and relay config it sets are process-wide (directory.GetPodIP reads the environment; viper)
	synctest.Test(t, func(t *testing.T) {
		f := newMoverFleet(t, 1)
		d := f.replicas[0]
		inv := &slowClaim{sessionInventory: d.IPInventory.(sessionInventory), answer: make(chan struct{})}
		d.IPInventory = inv
		connect := func() *moverConn {
			md := metadata.Pairs("x-apikey-agentID", "agent-x", "x-auth-method", "apikey")
			c := &moverConn{ctx: testPrincipal(metadata.NewIncomingContext(context.Background(), md)), accepted: make(chan struct{}),
				steps: make(chan pb.Move, 4), recv: make(chan *pb.HTTPProxyResponse, 4), hungUp: make(chan struct{}), ended: make(chan error, 1)}
			go func() { c.ended <- d.ConnectHTTP(c) }()
			synctest.Wait()
			return c
		}
		first := connect()
		second := connect()
		close(inv.answer)
		synctest.Wait()

		select {
		case err := <-first.ended:
			if status.Code(err) != status.Code(errReplacedSessionStatus) {
				t.Errorf("the first connection ended with %v, want %v", err, errReplacedSessionStatus)
			}
		default:
			t.Error("the first connection was not replaced")
		}
		select {
		case <-second.accepted:
		default:
			t.Error("the second connection was not accepted")
		}
		s, ok := d.Agents.Load("agent-x")
		if !ok {
			t.Error("the agent is not connected")
		} else if _, rec, err := inv.GetSession(t.Context(), "agent-x"); err != nil || rec.Seq != s.Session().Seq {
			t.Errorf("the agent's record names session %d (%v), want the live one, %d", rec.Seq, err, s.Session().Seq)
		}
		first.hangUp()
		second.hangUp()
		if err := <-second.ended; status.Code(err) == codes.Unknown {
			t.Errorf("the second connection ended with %v", err)
		}
	})
}
