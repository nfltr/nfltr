// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/orgid"
)

// nfltr ssh --org with no grant held for the target (before the approval,
// after a revoke or the grant's end) is refused naming nfltr access
// request; it never crashes.
func TestPinCrossCAWithoutAGrantIsRefused(t *testing.T) {
	t.Parallel()
	s := newOrgShell(t)
	id, err := orgid.Load(s.laptop)
	if err != nil {
		t.Fatal(err)
	}
	n, err := svcname.Parse("db-1/ssh")
	if err != nil {
		t.Fatal(err)
	}
	const customer = "o-aaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := pinCrossCA(id, transportcli.Dest{Name: n, Org: customer}); err == nil || !strings.Contains(err.Error(), "nfltr access request db-1/ssh --org "+customer) {
		t.Fatalf("no grant held: %v, want a refusal naming nfltr access request", err)
	}
}
