// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"net"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/platform/metrics"
)

// TestReleaseAtNotAfterIsExpire: a registration whose connection ends at
// or after its NotAfter expired, whatever ended it (the agent closes its
// connection when its TCP stream's hold fires before its registering
// stream's: TestNF1AnonNotAfter red once); one that ends before it left.
func TestReleaseAtNotAfterIsExpire(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		after time.Duration // the clock at release, after the registration
		want  float64
	}{{"before NotAfter", 59 * time.Second, 0}, {"at NotAfter", time.Minute, 1}, {"after NotAfter", time.Hour, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1e9, 0)
			r := New(Settings{Enabled: true, Lifetime: time.Minute, Max: 8, SourceMax: 8, SourceRate: 100, SourceBurst: 100}, []string{"relay.test"})
			r.now = func() time.Time { return now }
			var expired float64 // its nf1_anon_registration_events_total{event=expired}
			r.countEvent = func(e string) {
				if e == metrics.NF1AnonExpired {
					expired++
				}
			}
			l, _, err := nf1.Mint("relay.test")
			if err != nil {
				t.Fatal(err)
			}
			decl := agentservices.Format([]agentservices.Decl{{Name: "clip", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: l.Address().RID}})
			p, release, err := r.Register(decl, []string{agentservices.FormatReg(l.Address().RID, l.RegistrationProof())}, net.IPv4(192, 0, 2, 1), true, false)
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(tc.after)
			release()
			if expired != tc.want {
				t.Errorf("released %v after registering (lifetime 1m): %v expired, want %v", tc.after, expired, tc.want)
			}
			if _, ok := r.SourceOf(p.AgentID); ok {
				t.Errorf("released: %s still registered", p.AgentID)
			}
		})
	}
}

// TestTakeoverAtNotAfterIsExpire: the agent registering again before its
// expired connection's release ran (the relay ends the connection, the
// agent registers anew, then the old handler returns: TestNF1AnonNotAfter
// red on busy runners) still counts the old registration's Expire, once;
// a takeover before NotAfter counts none.
func TestTakeoverAtNotAfterIsExpire(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		after time.Duration // the clock at the takeover, after the registration
		want  float64
	}{{"before NotAfter", 59 * time.Second, 0}, {"at NotAfter", time.Minute, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1e9, 0)
			r := New(Settings{Enabled: true, Lifetime: time.Minute, Max: 8, SourceMax: 8, SourceRate: 100, SourceBurst: 100}, []string{"relay.test"})
			r.now = func() time.Time { return now }
			var expired float64 // its nf1_anon_registration_events_total{event=expired}
			r.countEvent = func(e string) {
				if e == metrics.NF1AnonExpired {
					expired++
				}
			}
			l, _, err := nf1.Mint("relay.test")
			if err != nil {
				t.Fatal(err)
			}
			decl := agentservices.Format([]agentservices.Decl{{Name: "clip", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: l.Address().RID}})
			regs := []string{agentservices.FormatReg(l.Address().RID, l.RegistrationProof())}
			_, release, err := r.Register(decl, regs, net.IPv4(192, 0, 2, 1), true, false)
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(tc.after)
			_, release2, err := r.Register(decl, regs, net.IPv4(192, 0, 2, 1), true, false)
			if err != nil {
				t.Fatal(err)
			}
			release()
			if expired != tc.want {
				t.Errorf("taken over %v after registering (lifetime 1m), then released: %v expired, want %v", tc.after, expired, tc.want)
			}
			release2()
		})
	}
}
