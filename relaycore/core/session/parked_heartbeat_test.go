// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"net"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/nf1anon"
)

// TestParkedAgentMayBeSilent: the agent of an address with no account that
// stays is sent a heartbeat a minute, whatever it asks for, and is given up
// after three of them unanswered; any other agent is as configured.
func TestParkedAgentMayBeSilent(t *testing.T) {
	t.Parallel()
	r := nf1anon.New(nf1anon.Settings{Enabled: true, Lifetime: time.Hour, Max: 9, SourceMax: 9, SourceRate: 9, SourceBurst: 9,
		Parked: nf1anon.ParkedSettings{Enabled: true, Max: 9, SourceMax: 9, PrefixMax: 9, NewKeys: 9, NewKeyEvery: time.Hour, BucketBytes: 9, LegBytes: 9, Idle: time.Hour, Heartbeat: time.Minute}},
		[]string{"relay.test"})
	d := &Dispatcher{Config: DispatcherConfig{HeartbeatSendDuration: 5 * time.Second, HeartbeatRecvThreshold: 45 * time.Second}, nf1anon: func() *nf1anon.Registry { return r }}
	for _, parked := range []bool{false, true} {
		l, _, err := nf1.Mint("relay.test")
		if err != nil {
			t.Fatal(err)
		}
		rid := l.Address().RID
		p, _, err := r.Register(agentservices.Format([]agentservices.Decl{{Name: "inbox", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: rid}}),
			[]string{agentservices.FormatReg(rid, l.RegistrationProof())}, net.IPv4(192, 0, 2, 1), true, parked)
		if err != nil {
			t.Fatal(err)
		}
		ctx := identity.WithPrincipal(t.Context(), p)
		every, silence := 5*time.Second, 45*time.Second
		if parked {
			every, silence = time.Minute, 3*time.Minute
		}
		if a, b := d.agentHeartbeat(ctx), d.recvThreshold(ctx); a != every || b != silence {
			t.Errorf("parked %v: a heartbeat each %v, given up after %v; want %v and %v", parked, a, b, every, silence)
		}
	}
}
