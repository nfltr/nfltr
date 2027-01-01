// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"testing"
)

func TestIncrQueuedRequests(t *testing.T) {
	t.Parallel()
	IncrQueuedRequests()
}

func TestIncrDequeuedRequests(t *testing.T) {
	t.Parallel()
	IncrDequeuedRequests()
}

func TestRegisterRequestsReceived(t *testing.T) {
	t.Parallel()
	RegisterRequestsReceived()
}

func TestRegisterRequestsSentToAgents(t *testing.T) {
	t.Parallel()
	RegisterRequestsSentToAgents()
}

func TestRegisterResponsesReceivedFromAgents(t *testing.T) {
	t.Parallel()
	RegisterResponsesReceivedFromAgents()
}

func TestRegisterRequestsTotal(t *testing.T) {
	t.Parallel()
	RegisterRequestsTotal("GET", "200", "wapi")
}

func TestRegisterTimeoutRequests(t *testing.T) {
	t.Parallel()
	RegisterTimeoutRequests()
}

func TestRegisterLatencyIntroduced(t *testing.T) {
	t.Parallel()
	RegisterLatencyIntroduced("GET", "200", 42.0)
}

func TestRegisterRequestsFailedDueToAgentNotConnected(t *testing.T) {
	t.Parallel()
	RegisterRequestsFailedDueToAgentNotConnected()
}

func TestRegisterRPCRequestPayloadSize(t *testing.T) {
	t.Parallel()
	RegisterRPCRequestPayloadSize("GET", 1024.0)
}

func TestRegisterRPCResponsePayloadSize(t *testing.T) {
	t.Parallel()
	RegisterRPCResponsePayloadSize("GET", "200", 2048.0)
}

func TestRegisterA2ARequest(t *testing.T) {
	t.Parallel()
	RegisterA2ARequest("local", "ok")
	RegisterA2ARequest("remote", "ok")
	RegisterA2ARequest("local", "error")
	RegisterA2ARequest("remote", "deadline_exceeded")
	RegisterA2ARequest("local", "cancelled")
}

func TestRegisterA2ALatency(t *testing.T) {
	t.Parallel()
	RegisterA2ALatency("local", 42.0)
	RegisterA2ALatency("remote", 150.0)
}

func TestRegisterA2AError(t *testing.T) {
	t.Parallel()
	RegisterA2AError("deadline_exceeded")
	RegisterA2AError("cancelled")
	RegisterA2AError("not_found")
	RegisterA2AError("routing_error")
	RegisterA2AError("remote_routing_error")
}

func TestA2AActiveSessions(t *testing.T) {
	t.Parallel()
	IncrA2AActiveSessions()
	IncrA2AActiveSessions()
	DecrA2AActiveSessions()
}

func TestRegisterPodToPodConnectionFailure(t *testing.T) {
	t.Parallel()
	RegisterPodToPodConnectionFailure()
}

func TestRegisterBrokerMessageDecodeError(t *testing.T) {
	t.Parallel()
	RegisterBrokerMessageDecodeError()
}

func TestRegisterFanoutResponseDrop(t *testing.T) {
	t.Parallel()
	RegisterFanoutResponseDrop("context_cancelled")
}

func TestRegisterBrokerAckFailure(t *testing.T) {
	t.Parallel()
	RegisterBrokerAckFailure()
}

func TestRegisterDownstreamTransactionTimeout(t *testing.T) {
	t.Parallel()
	RegisterDownstreamTransactionTimeout()
}

func TestRegisterGRPCDownstreamRequest(t *testing.T) {
	t.Parallel()
	RegisterGRPCDownstreamRequest("ok", "local")
	RegisterGRPCDownstreamRequest("error", "remote")
}

func TestRegisterGRPCDownstreamDuration(t *testing.T) {
	t.Parallel()
	RegisterGRPCDownstreamDuration("local", 25.0)
	RegisterGRPCDownstreamDuration("remote", 150.0)
}

func TestIncrGRPCDownstreamMessagesSent(t *testing.T) {
	t.Parallel()
	IncrGRPCDownstreamMessagesSent()
}

func TestIncrGRPCDownstreamMessagesReceived(t *testing.T) {
	t.Parallel()
	IncrGRPCDownstreamMessagesReceived()
}

// --- Gap 1: AgentTunnel observability metrics tests ---

func TestRegisterUpstreamConnection(t *testing.T) {
	t.Parallel()
	RegisterUpstreamConnection("grpc")
	RegisterUpstreamConnection("http")
}

func TestRegisterUpstreamConnectionDuration(t *testing.T) {
	t.Parallel()
	RegisterUpstreamConnectionDuration("clean", 120.5)
	RegisterUpstreamConnectionDuration("heartbeat_timeout", 45.0)
	RegisterUpstreamConnectionDuration("server_restart", 300.0)
	RegisterUpstreamConnectionDuration("error", 10.0)
}

func TestRegisterUpstreamMessageProcessed(t *testing.T) {
	t.Parallel()
	RegisterUpstreamMessageProcessed("heartbeat")
	RegisterUpstreamMessageProcessed("data")
	RegisterUpstreamMessageProcessed("a2a")
}

func TestRegisterUpstreamHeartbeatFailure(t *testing.T) {
	t.Parallel()
	RegisterUpstreamHeartbeatFailure("send_failure")
	RegisterUpstreamHeartbeatFailure("recv_timeout")
}

// --- Gap 2: Connection pool metrics tests ---

// --- Gap 3: Broker publish latency tests ---

func TestRegisterBrokerPublishDuration(t *testing.T) {
	t.Parallel()
	RegisterBrokerPublishDuration(3.5)
	RegisterBrokerPublishDuration(150.0)
}

// --- Gap 4: Transaction registry size tests ---

func TestSetTxnRegistrySize(t *testing.T) {
	t.Parallel()
	SetTxnRegistrySize(42)
	SetTxnRegistrySize(0)
}

// --- Gap 5: Active remote relays tests ---

func TestActiveRemoteRelays(t *testing.T) {
	t.Parallel()
	IncrActiveRemoteRelays()
	IncrActiveRemoteRelays()
	DecrActiveRemoteRelays()
}
