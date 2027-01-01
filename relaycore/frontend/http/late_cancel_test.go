// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package httpingress

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/chunking"
	"github.com/nfltr/nfltr/relaycore/broker"
	"github.com/spf13/viper"
)

// lateProxy is a proxy and the consumer of its agent "agent-late".
func lateProxy(t *testing.T) (*proxy, broker.Consumer) {
	cfg := viper.New()
	cfg.Set("http.server.producers.cache_size", 10)
	cfg.Set("http.server.producers.cache_expiry", time.Minute)
	b := broker.NewInMemoryMessageBroker()
	t.Cleanup(b.Close)
	_ = b.SetTopicAutoCreation("ns", true)
	agent, err := b.Subscribe(broker.ConsumerOptions{Topic: "agent-late", SubscriptionName: "agent-late"})
	if err != nil {
		t.Fatal(err)
	}
	return newProxy(t.Context(), testLogger(), b, testRelayCookie, cfg), agent
}

// count is how many agents are owed cancels, and how many "agent-late" is.
func (l *lateCancels) count() (agents, late int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.owed), len(l.owed["agent-late"])
}

// lateChunk hands the proxy a chunk in the middle of txn's response.
func lateChunk(p *proxy, txn string) {
	h := map[string]*pb.HeaderValueList{}
	chunking.SetChunkHeaders(h, 3, false)
	_ = p.fanoutResponse(&testBrokerMessage{raw: &pb.HTTPProxyResponse{
		Response:   &pb.HTTPResponse{TransactionId: txn, Headers: h},
		Timestamps: &pb.Timestamps{}, Routing: &pb.RoutingInfo{AgentId: "agent-late"}}}, time.Now())
}

// TestLateCancelsReachAnAgentThatReads: lateCancelsPerAgent visitors that
// leave in one instant, again and again: the agent is told to stop every
// one of their responses.
func TestLateCancelsReachAnAgentThatReads(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, agent := lateProxy(t)
		told := map[string]bool{}
		const rounds = 20
		for i := range rounds {
			for j := range lateCancelsPerAgent {
				lateChunk(p, fmt.Sprintf("%d-%d", i, j))
			}
			synctest.Wait()
			for len(agent.Chan()) > 0 {
				req, err := broker.DecodeBrokerMessage(<-agent.Chan(), &pb.HTTPProxyRequest{})
				if err != nil || !chunking.IsCancel(req.GetRequest().GetHeaders()) {
					t.Fatalf("the agent got %v (%v), want a cancel", req, err)
				}
				told[req.GetRequest().GetTransactionId()] = true
				synctest.Wait()
			}
		}
		if agents, _ := p.late.count(); len(told) != rounds*lateCancelsPerAgent || agents != 0 {
			t.Fatalf("the agent was told of %d of %d, %d agents still owed", len(told), rounds*lateCancelsPerAgent, agents)
		}
	})
}

// TestLateCancelsBounded: an agent that reads nothing is owed at most
// lateCancelsPerAgent cancels, each id one the relay could have made, and
// none once it took nothing for a cancel's bound.
func TestLateCancelsBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, agent := lateProxy(t)
		lateChunk(p, strings.Repeat("x", maxTransactionID+1))
		synctest.Wait()
		if agents, _ := p.late.count(); len(agent.Chan()) != 0 || agents != 0 {
			t.Fatal("a cancel for an id the relay never made")
		}
		for i := range 5000 {
			lateChunk(p, fmt.Sprintf("t%d", i))
			synctest.Wait()
		}
		if _, n := p.late.count(); n != lateCancelsPerAgent {
			t.Fatalf("%d cancels owed, want %d", n, lateCancelsPerAgent)
		}
		time.Sleep(6 * time.Second) // past cancelAgentRequest's bound (the bubble's clock)
		synctest.Wait()
		if n, _ := p.late.count(); n != 0 {
			t.Fatalf("%d agents still owed cancels", n)
		}
	})
}
