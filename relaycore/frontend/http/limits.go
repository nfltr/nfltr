// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package httpingress

// What an agent's response frames may make the proxy hold or do.
const (
	// lateCancelsPerAgent is how many abandoned transactions of one agent
	// wait to be told to it (lateCancels); past it one is dropped, and its
	// next chunk asks again. An agent that reads its stream takes each at
	// once, so all are told even when this many visitors leave in one
	// instant (TestLateCancelsReachAnAgentThatReads).
	lateCancelsPerAgent = 64
	// maxTransactionID is the longest transaction id a late chunk's cancel
	// is sent for: the relay's own ids are UUIDs (36 bytes), and it sent
	// the agent no other.
	maxTransactionID = 64
	// The statuses net/http writes; an agent's response with another is
	// answered 502.
	minStatus, maxStatus = 100, 999
)
