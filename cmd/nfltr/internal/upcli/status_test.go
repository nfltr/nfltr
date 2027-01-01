// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
)

// A publish-only file (agent: with services, no connect:) reports the relay
// ready once the relay accepted its services, unknown before.
func TestStatusDocRelayFromServices(t *testing.T) {
	f := &File{Agent: "access", Identity: &tunnelcli.Config{}}
	states := newServiceStates()
	started := states.track("access", func([]Status, error) {})
	if doc := statusDoc(f, states); doc.Relay != "unknown" || doc.Services[0].State != "starting" {
		t.Fatalf("before the relay accepted the services: %+v", doc)
	}
	started([]Status{{Service: "ssh", E2EE: new(true)}}, nil)
	doc := statusDoc(f, states)
	if doc.Relay != "ready" || doc.Services[0].State != "ready" || !doc.Services[0].E2EE["ssh"] {
		t.Fatalf("after: %+v", doc)
	}
}

// /status lists each share URL, active until the agent hears it expired
// (no visit within its lifetime), then expired.
func TestStatusDocShares(t *testing.T) {
	f := &File{Agent: "home", Identity: &tunnelcli.Config{}}
	states := newServiceStates()
	states.track("home", func([]Status, error) {})([]Status{{Service: "web", Share: "https://a.share.test/"}, {Service: "db"}}, nil)
	if got := statusDoc(f, states).Services[0].Shares; len(got) != 1 || got[0] != (shareStatus{Service: "web", URL: "https://a.share.test/", State: "active"}) {
		t.Fatalf("shares: %+v", got)
	}
	states.shareExpired("home", "https://a.share.test/")
	if got := statusDoc(f, states).Services[0].Shares; got[0].State != "expired" {
		t.Fatalf("after expiry: %+v", got)
	}
}
