// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// registered is a registry holding an anonymous agent from each source.
func registered(srcs ...string) (*Registry, []string) {
	r := New(Settings{Enabled: true}, nil)
	var ids []string
	for i, s := range srcs {
		id := AgentID([agentservices.RIDSize]byte{byte(i + 1)})
		r.src[id] = reg{src: netip.MustParseAddr(s)}
		ids = append(ids, id)
	}
	return r, ids
}

// TestSourceFramesBudget: the frames held for a source's sessions are
// counted together, refused past SourceFrameBytes, given back as they are
// served and apart from another source's.
func TestSourceFramesBudget(t *testing.T) {
	t.Parallel()
	r, ids := registered("192.0.2.1", "192.0.2.1", "192.0.2.2")
	a, b, other := r.Frames(ids[0]), r.Frames(ids[1]), r.Frames(ids[2])
	if err := a.Hold(SourceFrameBytes - 10); err != nil {
		t.Fatal(err)
	}
	if err := b.Hold(11); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("a source's second session past the budget: %v", err)
	}
	if err := b.Hold(10); err != nil {
		t.Fatalf("the refused frame was counted: %v", err)
	}
	if err := other.Hold(SourceFrameBytes); err != nil {
		t.Fatalf("another source: %v", err)
	}
	a.Release(SourceFrameBytes - 10)
	b.Release(10)
	other.Release(SourceFrameBytes)
	if len(r.frames) != 0 {
		t.Fatalf("%d sources counted with nothing held", len(r.frames))
	}
	if r.Frames("acct/machine") != nil {
		t.Fatal("an account's agent has an anonymous source's budget")
	}
}

// TestSourceFramesFitARealSource: every frame an address with no account
// sends (a heartbeat, a label update as large as one may be), from each of
// a source's registrations at once and none served yet, is under a tenth
// of the budget.
func TestSourceFramesFitARealSource(t *testing.T) {
	t.Parallel()
	const registrations = 8 // nf1.anon.source_max's default
	labels := map[string]string{}
	for i := range 64 {
		labels[strings.Repeat("k", 60)+string(rune('A'+i%26))+string(rune('a'+i/26))] = strings.Repeat("v", 256)
	}
	update := proto.Size(&pb.HTTPProxyResponse{Labels: &pb.LabelUpdate{Labels: labels}})
	beat := proto.Size(&pb.HTTPProxyResponse{Timestamps: &pb.Timestamps{ResponseAtAgent: 1 << 40}})
	r, ids := registered("192.0.2.1")
	f := r.Frames(ids[0])
	n := 0
	for range registrations {
		for range 10 {
			n += update + beat
			if err := f.Hold(update + beat); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n > SourceFrameBytes/10 {
		t.Fatalf("a real source holds %d bytes of %d", n, SourceFrameBytes)
	}
}
