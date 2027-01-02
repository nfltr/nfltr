// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

// What one agent's stream may make the relay hold.
const (
	// recvQueueBytes is the bytes of decoded frames one agent stream's
	// receive loop queues for its processor, beside rpc.recv_buffer_size
	// frames: past it the loop reads no more, so gRPC's flow control leaves
	// the rest with the agent. It is one frame of the default
	// grpc.max_message_size; a larger one still passes, alone. An agent
	// that answers visitors never waits on it: the processor hands a frame
	// on as it comes, and a response has at most chunking.ResponseWindow
	// chunks on the way (TestLargeResponseFramesPassTheQueueBound).
	recvQueueBytes = 8 << 20
	// endedCallsMax is how many agent-to-agent calls whose route ended
	// before their caller's last frame one stream remembers; past it the
	// oldest is forgotten, and a later frame of that one is answered as a
	// new call's. A caller ends each call (its EOM or a cancel), so it has
	// this many only with as many requests cut mid-upload at once
	// (TestEndedCallsKeepsAConcurrentCallersCalls).
	endedCallsMax = 1024
	// openCallsMax is how many agent-to-agent calls one stream has open at
	// once; one more is refused (ResourceExhausted) and the open ones go
	// on. A call holds its place until its answer's end, not its caller's
	// wait, so only as many answers awaited at once reach it
	// (TestOpenCallsTakeAConcurrentCaller).
	openCallsMax = 1024
	// callsBytes is the bytes of request frames one stream's calls hold
	// that the relay has not sent on to their targets: past it the receive
	// loop waits for one to be sent, handoff.Stall at most, as it does for
	// a route that takes nothing. A caller that keeps to its credit has
	// rpcclient.RequestWindow frames of a call on the way, and they stay
	// here only while a target reads slower than its caller writes
	// (TestCallsBytesPaceALargeUpload).
	callsBytes = 64 << 20
	// answersMax and answersBytes are the relay's own answers (refusals,
	// cancels) to one stream that wait for the one being written. Past half
	// of either the relay takes no further call until the agent read some,
	// handoff.Stall at most; past either, or past that wait, the agent
	// reads nothing and its stream ends. An agent that reads never loses
	// its stream to them, however fast it calls, nor when all its open
	// calls end at once (TestAnswersReachACallerThatReads).
	answersMax   = 2 * openCallsMax
	answersBytes = 4 << 20
)
