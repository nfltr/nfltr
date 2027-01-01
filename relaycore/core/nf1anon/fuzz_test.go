// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"encoding/hex"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func fuzzRegistry() *Registry {
	r := New(Settings{Enabled: true, Lifetime: time.Minute, Max: 8, SourceMax: 8, SourceRate: 1e9, SourceBurst: 1e9,
		BucketBytes: 1 << 20, BucketRate: 1 << 20, LegBytes: 1 << 20}, []string{"relay.test"})
	now := time.Unix(1e9, 0)
	r.now = func() time.Time { return now }
	return r
}

// FuzzRegister feeds the services declaration and registration proof
// headers an agent connecting with no credential sends (agentservices.Header,
// RegHeader) to Register: no panic; a refusal returns the zero principal
// and either ErrNotAnonymous or a gRPC InvalidArgument/ResourceExhausted
// status; an admission names the anonymous agent of the first declared rid
// (AgentID, IsAgent, Subject its hex), and its relayed legs are budgeted.
func FuzzRegister(f *testing.F) {
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		f.Fatal(err)
	}
	rid := l.Address().RID
	reg := agentservices.FormatReg(rid, l.RegistrationProof())
	for _, d := range []agentservices.Decl{
		{Name: "clip", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: rid},
		{Name: "clip", Kind: agentservices.TCP, NF1: rid},
		{Name: "web", Kind: agentservices.TCP},
	} {
		f.Add(agentservices.Format([]agentservices.Decl{d}), reg)
	}
	decl := agentservices.Format([]agentservices.Decl{{Name: "clip", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: rid}})
	f.Add(decl, agentservices.FormatReg(rid, l.RegistrationProof()[:20]))
	f.Add(decl, agentservices.FormatReg([agentservices.RIDSize]byte{1}, l.RegistrationProof()))
	f.Add(decl, "")
	f.Add("", reg)
	f.Add(decl, reg+","+reg)
	f.Fuzz(func(t *testing.T, decl, reg string) {
		r := fuzzRegistry()
		p, release, err := r.Register(decl, []string{reg}, net.IPv4(192, 0, 2, 1), true, false)
		if err != nil {
			if !reflect.DeepEqual(p, identity.Principal{}) || release != nil {
				t.Fatalf("refusal %v with principal %+v", err, p)
			}
			if c := status.Code(err); !errors.Is(err, ErrNotAnonymous) && c != codes.InvalidArgument && c != codes.ResourceExhausted {
				t.Fatalf("refusal %v (code %v)", err, c)
			}
			return
		}
		defer release()
		decls, perr := agentservices.Parse(decl)
		if perr != nil || len(decls) == 0 {
			t.Fatalf("admitted %q, which does not parse (%v)", decl, perr)
		}
		if p.AgentID != AgentID(decls[0].NF1) || !IsAgent(p.AgentID) || p.Subject != hex.EncodeToString(decls[0].NF1[:]) || p.Provider != Provider {
			t.Fatalf("admitted %q as %+v", decl, p)
		}
		if got, ok := r.SourceOf(p.AgentID); !ok || !got.IsValid() {
			t.Fatalf("admitted %s with no source", p.AgentID)
		}
		if leg := r.Leg(p.AgentID, nil); leg == nil {
			t.Fatalf("admitted %s with an unbudgeted leg", p.AgentID)
		} else {
			leg.End()
		}
	})
}

// FuzzLeg feeds an arbitrary agent id, as a session's target names it, to
// Leg for an agent not registered on this replica (whose bucket the id's
// own hex keys): no panic; a leg exactly for an anonymous agent's id.
func FuzzLeg(f *testing.F) {
	f.Add(AgentID([agentservices.RIDSize]byte{1, 2, 3}))
	f.Add("nf1:")
	f.Add("nf1:zz")
	f.Add("nf1:abc")
	f.Add("acct-agent")
	f.Fuzz(func(t *testing.T, agentID string) {
		r := fuzzRegistry()
		leg := r.Leg(agentID, nil)
		if (leg != nil) != IsAgent(agentID) {
			t.Fatalf("Leg(%q) = %v; IsAgent %v", agentID, leg, IsAgent(agentID))
		}
		if leg != nil {
			leg.End()
		}
	})
}
