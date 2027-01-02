// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest_test

import (
	"errors"
	"testing"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relaycore/core/knock"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
)

// TestKnockOnTheRelay: a relay serving capability addresses serves the
// knock store on its client port (spec/Knock.tla): the address's holder
// parks, a receiver knocks and waits, the holder answers and the receiver
// wakes; after revoke the address takes no knock.
func TestKnockOnTheRelay(t *testing.T) {
	//serial: sets the global viper config (enableNF1)
	enableNF1(t, 64)
	r := relaycoretest.New(t)
	nl, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	c := &knock.Client{Base: "http://" + r.Proxy}
	rid, proof := nl.Address().RID, nl.RegistrationProof()
	if err := c.Park(t.Context(), rid, proof, knock.Token{}, nil); err != nil {
		t.Fatal(err)
	}
	ct, _, err := c.Knock(t.Context(), rid)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Answer(t.Context(), rid, proof, ct); err != nil {
		t.Fatal(err)
	}
	if err := c.Wait(t.Context(), rid, ct); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if err := c.Revoke(t.Context(), rid, proof); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Knock(t.Context(), rid); !errors.Is(err, knock.ErrNoShare) {
		t.Fatalf("knock after revoke: %v, want ErrNoShare", err)
	}
}
