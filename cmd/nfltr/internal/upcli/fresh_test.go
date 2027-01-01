// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// fresh: bounds an organisation-mode service's sessions by the age of the
// organisation's CRL (relay orgmachine.Fresh, spec/enrol/CrlCarriers.tla
// FreshBound): 2h to 24h, on that service only; anything else is refused
// at load, naming the key. The cut itself: connect conformance
// TestOrgFreshCutsOnAWithheldCRL.
func TestLoadFresh(t *testing.T) {
	machinetest.EnrolledGuard(t)
	now := time.Now()
	dir := orgmachine.Dir(filepath.Dir(cliconfig.ConfigPath()))
	orgmachinetest.New(t, now).Enrol(t, dir, "home", now, "web")
	saved := transportcli.OrgMachine // read once per process (TestLoadIdentityServesJWKS)
	transportcli.OrgMachine = func() (*orgmachine.Machine, error) { return orgmachine.Open(dir) }
	t.Cleanup(func() { transportcli.OrgMachine = saved })
	for name, c := range map[string]struct{ body, in string }{
		"not a duration": {"  db: { tcp: 5432, e2ee: true, fresh: soon }\n", "want a duration"},
		"a list":         {"  db: { tcp: 5432, e2ee: true, fresh: [2h] }\n", "want a duration"},
		"under 2h":       {"  db: { tcp: 5432, e2ee: true, fresh: 10m }\n", "want 2h0m0s to 24h0m0s"},
		"over the life":  {"  db: { tcp: 5432, e2ee: true, fresh: 25h }\n", "want 2h0m0s to 24h0m0s"},
		"without org":    {"  db: { tcp: 5432, e2ee: false, fresh: 2h }\n", "needs e2ee: true"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n"+c.body), Common{})
			var ce *ConfigError
			if !errors.As(err, &ce) || ce.Service != "db" || ce.Key != "fresh" || !strings.Contains(err.Error(), c.in) {
				t.Fatalf("got %v, want service db key fresh containing %q", err, c.in)
			}
		})
	}
	f, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n  db: { tcp: 5432, e2ee: true, fresh: 6h }\n  wiki: { tcp: 8080, e2ee: true }\n"), Common{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range f.Identity.Services {
		_, bounded := s.Org.(*orgmachine.Fresh)
		if bounded != (s.Name == "db") {
			t.Errorf("%s: bounded %v, want only db's", s.Name, bounded)
		}
	}
}
