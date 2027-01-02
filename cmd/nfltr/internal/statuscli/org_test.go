// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package statuscli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// An expired organisation certificate is a problem nfltr status names
// with its fix (spec/identity RefusalNamesTheFix): within the issuer's
// renewal grace the running process renews it, past it a new enrolment
// (certificates once expired during a mailbox outage, and nothing but the
// machines' log said so).
func TestOrgProblemNamesTheFix(t *testing.T) {
	end := time.Date(2026, 11, 20, 3, 27, 56, 0, time.UTC)
	if p := orgProblem("web-1", end, end.Add(-time.Second), false); p != nil {
		t.Fatalf("a valid certificate: %+v", p)
	}
	for _, c := range []struct {
		at   time.Time
		want []string
	}{
		{end, []string{"web-1", "2026-11-20T03:27:56Z", "renews it by itself", "2027-02-18T03:27:56Z", "nfltr update", "nfltr daemon install"}},
		// The issuer's grace is 90 days (orgpki.RenewGrace):
		// a week past, status said "renews it no more".
		{end.Add(8 * 24 * time.Hour), []string{"renews it by itself"}},
		{end.Add(orgpki.RenewGrace), []string{"web-1", "renews it no more", "nfltr org token --rebind web-1"}},
	} {
		p := orgProblem("web-1", end, c.at, false)
		if p == nil {
			t.Fatalf("at %s: no problem", c.at)
		}
		for _, w := range c.want {
			if !strings.Contains(p.Problem+" "+p.Fix, w) {
				t.Errorf("at %s: %q / %q lacks %q", c.at, p.Problem, p.Fix, w)
			}
		}
	}
}

// A member's CRL older than crlWarnAge is a problem naming the fix, a
// day before sessions fail closed (an issuer outage
// refused every organisation session after an hour, and members said
// nothing until then); a lapsed one says so.
func TestCRLProblemWarnsBeforeTheLapse(t *testing.T) {
	this := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
	next := this.Add(24 * time.Hour)
	if p := crlProblem(this, next, this.Add(crlWarnAge-time.Second)); p != nil {
		t.Fatalf("a CRL younger than crlWarnAge: %+v", p)
	}
	for _, c := range []struct {
		at   time.Time
		want []string
	}{
		{this.Add(crlWarnAge), []string{"signed 2h0m0s ago", "2026-11-26T10:00:00Z", "nfltr daemon install", "nfltr org status"}},
		{next, []string{"lapsed at 2026-11-26T10:00:00Z", "every organisation session", "nfltr daemon install"}},
	} {
		p := crlProblem(this, next, c.at)
		if p == nil {
			t.Fatalf("at %s: no problem", c.at)
		}
		for _, w := range c.want {
			if !strings.Contains(p.Problem+" "+p.Fix, w) {
				t.Errorf("at %s: %q / %q lacks %q", c.at, p.Problem, p.Fix, w)
			}
		}
	}
}

// With nfltr daemon installed the fix names it, never a server to run
// (the fix asked a client-only machine to run a server).
func TestOrgProblemWithTheServiceNamesIt(t *testing.T) {
	end := time.Date(2026, 11, 20, 3, 27, 56, 0, time.UTC)
	p := orgProblem("web-1", end, end, true)
	if p == nil || !strings.Contains(p.Fix, "nfltr daemon runs here") || strings.Contains(p.Fix, "install") || strings.Contains(p.Fix, "serve") {
		t.Fatalf("fix = %+v", p)
	}
}

// nfltr status says when an enrolled machine has no nfltr daemon: then
// only a running command renews its certificates.
func TestStatusNamesTheMissingService(t *testing.T) {
	var b strings.Builder
	writeService(&b, nil)
	if b.Len() != 0 {
		t.Fatalf("no identity: %q", b.String())
	}
	writeService(&b, &machinecli.Identity{})
	if !strings.Contains(b.String(), "nfltr is not installed as a service on this machine: nfltr daemon install") {
		t.Fatalf("enrolled, no service: %q", b.String())
	}
}

// A member's nfltr status (hosted re-date): the hosted issuer's
// version it took says nothing while it lasts; past its end (its
// re-date's) it names the command for the root's machine: the re-date
// before the horizon, a new root version past it.
func TestHostedProblem(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	body, _ := json.Marshal(orghosted.Delegation{End: t0.Add(7 * 24 * time.Hour), Horizon: t0.Add(30 * 24 * time.Hour)})
	redated, _ := json.Marshal(orghosted.SignedDelegation{Body: body, Redate: &orghosted.Redating{End: t0.Add(10 * 24 * time.Hour)}})
	for _, c := range []struct {
		name string
		at   time.Time
		fix  string
	}{
		{"inside the re-date", t0.Add(9 * 24 * time.Hour), ""},
		{"past the re-date", t0.Add(11 * 24 * time.Hour), "on the organisation's root machine: nfltr org delegate --redate"},
		{"past the horizon", t0.Add(31 * 24 * time.Hour), "on the organisation's root machine: nfltr org delegate"},
	} {
		p := hostedProblem(redated, c.at)
		if c.fix == "" {
			if p != nil {
				t.Errorf("%s: %+v", c.name, *p)
			}
			continue
		}
		if p == nil || !strings.HasPrefix(p.Fix, c.fix) || (c.name == "past the horizon") != strings.Contains(p.Problem, "past the horizon") {
			t.Errorf("%s: %+v", c.name, p)
		}
	}
	if p := hostedProblem(redated, t0.Add(31*24*time.Hour)); p == nil || strings.Contains(p.Fix, "--redate") {
		t.Errorf("past the horizon names the re-date: %+v", p)
	}
}

// A computer whose organisation is signed out says so, and how to go on.
func TestStatusNamesASignedOutOrganisation(t *testing.T) {
	//serial: t.Setenv
	cfg := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(cfg, "nfltr.json"))
	orgclitest.WriteOrg(t, orgissuer.Dir(cfg), "ops")
	if err := signedout.Keep(t.Context(), cfg, signedout.Note{}); err != nil {
		t.Fatal(err)
	}
	p := orgProblems(time.Now())
	if len(p) != 1 || !strings.Contains(p[0].Problem, "signed out") || p[0].Fix != "nfltr login" {
		t.Fatalf("problems %+v", p)
	}
}
