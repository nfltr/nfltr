// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"net/netip"

	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relaycore/core/relaystatus"
	"google.golang.org/grpc/codes"
)

// SourceFrameBytes is the bytes of decoded agent frames the relay holds
// for all the anonymous sessions of one source (IPv4 address, IPv6 /64)
// that it has read and not served yet; the session whose frame goes past
// it ends. An address with no account answers no HTTP request and calls no
// agent: its streams carry heartbeats and label updates, a few KiB at once
// for a source's every registration (TestSourceFramesFitARealSource).
const SourceFrameBytes = 32 << 20

// Frames is the frame budget of agentID's source (SourceFrameBytes),
// resolved once for a session's life; nil when agentID is no anonymous
// agent.
func (r *Registry) Frames(agentID string) *Frames {
	if r == nil || !IsAgent(agentID) {
		return nil
	}
	src, ok := r.SourceOf(agentID)
	if !ok { // registered on another replica, or ending: its rid's own (as bucket)
		src = netip.AddrFrom16(ridOf(agentID))
	}
	return &Frames{r: r, src: src}
}

// Frames counts one session's frames against its source's budget.
type Frames struct {
	r   *Registry
	src netip.Addr
}

// Hold counts n bytes read, or refuses them (ResourceExhausted,
// ERROR_REASON_LIMIT_EXCEEDED) counting none.
func (f *Frames) Hold(n int) error {
	f.r.mu.Lock()
	defer f.r.mu.Unlock()
	if f.r.frames[f.src]+int64(n) > SourceFrameBytes {
		return relaystatus.New(codes.ResourceExhausted, relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED, "nf1: over the relay's limit on frames held for registrations with no account").Err()
	}
	f.r.frames[f.src] += int64(n)
	return nil
}

// Release gives back n bytes Hold counted.
func (f *Frames) Release(n int) {
	f.r.mu.Lock()
	defer f.r.mu.Unlock()
	if f.r.frames[f.src] -= int64(n); f.r.frames[f.src] <= 0 {
		delete(f.r.frames, f.src)
	}
}
