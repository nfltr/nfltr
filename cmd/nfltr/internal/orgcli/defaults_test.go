// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// heldPolicy is the access policy the issuer of h holds.
func heldPolicy(t *testing.T, h *harness) orgid.Policy {
	t.Helper()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	p, err := iss.Policy()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestInitDefaultRule: nfltr org init (and so nfltr login's organisation
// of one) has the root sign the default rule, group all reaching every
// service of group all, as policy number 1; org status shows it. An
// organisation of other groups gets none.
func TestInitDefaultRule(t *testing.T) {
	h, _ := fileHarness(t)
	h.setNow(time.Now())
	h.env.daemon = func(io.Writer) error { return nil }
	t.Chdir(h.tmp)
	h.ok("init")
	p := heldPolicy(t, h)
	if p.Number != 1 || !slices.Equal(p.Rules, []orgid.Rule{DefaultRule}) || len(p.Approvers) != 0 {
		t.Fatalf("policy after init: %+v, want number 1 with %+v alone", p, DefaultRule)
	}
	_, out, _ := h.run("", "status")
	if !strings.Contains(out, "group:all may use group:all/*") || !strings.Contains(out, "nfltr access request --org") {
		t.Fatalf("org status shows no default rule or what the id is for:\n%s", out)
	}

	h2, _ := fileHarness(t)
	h2.setNow(time.Now())
	h2.env.daemon = func(io.Writer) error { return nil }
	h2.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h2.tmp, "r"))
	if p := heldPolicy(t, h2); p.Number != 0 || len(p.Rules) != 0 {
		t.Fatalf("init --groups web: policy %+v, want none", p)
	}
}
