// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"fmt"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relaycore/core/nf1anon"
	"github.com/nfltr/nfltr/relaycore/internal/platform/receiveloop"
	"google.golang.org/protobuf/proto"
)

// receiveFrames is the one receive loop of an agent's streams, ConnectHTTP's
// and AgentTunnel's: every frame an agent sends passes it, inside the
// stream's bounds (rpc.recv_buffer_size, recvQueueBytes) and, for an agent
// with no account, its source's (nf1anon.SourceFrameBytes).
func receiveFrames[S, R proto.Message](ctx context.Context, d *Dispatcher, stream *Stream[S, R], process func(ctx context.Context, input R, receivedAt time.Time) error) error {
	b := receiveloop.Bounds[R]{Items: d.Config.RecvBufferSize, Bytes: recvQueueBytes, Size: func(m R) int { return proto.Size(m) }}
	if nf1anon.IsAgent(stream.ID) && d.nf1anon != nil {
		if src := d.nf1anon().Frames(stream.ID); src != nil {
			b.Hold, b.Release = src.Hold, src.Release
		}
	}
	recvThreshold := d.recvThreshold(ctx)
	return receiveloop.ReceiveAndProcess(ctx, b, stream.ID, d.Logger,
		stream.Recv,
		func() { stream.heartbeatsRecvThresholdTicker.Reset(recvThreshold) },
		process,
	)
}

// checkResponse refuses an agent's response frame the relay cannot serve:
// one that names a transaction and carries no timestamps, which the relay
// writes its own into. The refusal ends that agent's session.
func checkResponse(txnID string, ts *pb.Timestamps) error {
	if ts == nil {
		return fmt.Errorf("missing timestamps in message for transactionID: %.64s", txnID)
	}
	return nil
}
