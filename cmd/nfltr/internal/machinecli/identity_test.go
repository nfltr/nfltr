// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// nfltr status's identity (spec/identity RefusalNamesTheFix): each problem
// names the command that fixes it, for the relay this config uses (status said "online" for a machine with no
// certificate, and nothing about a certificate for another relay).
func TestIdentityProblemsNameTheFix(t *testing.T) {
	t.Run("none", func(t *testing.T) {
		t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
		machinecli.Forget()
		id, ps := machinecli.Check("nfltr.xyz:443")
		if id != nil || len(ps) != 1 || !strings.Contains(ps[0].Fix, "nfltr login") {
			t.Fatalf("got %+v %+v, want one problem fixed by nfltr login", id, ps)
		}
	})
	t.Run("own relay, none", func(t *testing.T) {
		t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
		machinecli.Forget()
		if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{Server: "relay.lan:8443", ProxyURL: "https://relay.lan:8444"}); err != nil {
			t.Fatal(err)
		}
		_, ps := machinecli.Check("relay.lan:8443")
		if len(ps) != 1 || !strings.Contains(ps[0].Fix, "nfltr login --relay relay.lan:8443 --proxy-url https://relay.lan:8444") {
			t.Fatalf("got %+v, want the set-relay enrolment", ps)
		}
	})
	t.Run("another relay", func(t *testing.T) {
		machinetest.Enrolled(t, "relay-a.example")
		id, ps := machinecli.Check("relay-b.example:443")
		if id == nil || id.Name != "box1" || len(ps) != 1 || !strings.Contains(ps[0].Problem, "relay-a.example") {
			t.Fatalf("got %+v %+v, want the other relay named", id, ps)
		}
	})
	t.Run("good", func(t *testing.T) {
		machinetest.Enrolled(t, "relay-a.example")
		if id, ps := machinecli.Check("relay-a.example:443"); id == nil || len(ps) != 0 {
			t.Fatalf("got %+v %+v, want no problem", id, ps)
		}
	})
}

// A machine with no certificate is told both ways in: nfltr login for a
// person's first machine, and for a further one the code nfltr machines add
// prints on a machine already enrolled, pasted into nfltr join here (a login
// there would only say the account has an organisation to join).
func TestNoCredentialNamesLoginAndJoin(t *testing.T) {
	//serial: sets NFLTR_CONFIG, the process's config
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	machinecli.Forget()
	fix := machinecli.FirstFix()
	if !strings.HasPrefix(fix, machinecli.EnrolFix()) || !strings.Contains(fix, "nfltr machines add <name>") || !strings.Contains(fix, "nfltr join here") {
		t.Fatalf("FirstFix %q, want nfltr login, then nfltr machines add <name> and nfltr join", fix)
	}
	if _, ps := machinecli.Check("nfltr.xyz:443"); len(ps) != 1 || ps[0].Fix != fix {
		t.Fatalf("nfltr status with no certificate: %+v, want the fix %q", ps, fix)
	}
}

// No group, no "in group ;".
func TestInGroupOmitsAnEmptyGroup(t *testing.T) {
	if machinecli.InGroup("") != "" || machinecli.InGroup("web") != " in group web" {
		t.Fatalf("InGroup: %q %q", machinecli.InGroup(""), machinecli.InGroup("web"))
	}
}

// A machine that was off renews by itself: its expired
// certificate is a problem only past RenewGrace; the problem's fix line
// names the command for the relay in use (this line said
// nfltr login on a private relay too).
func TestExpiryStateNamesTheCommandOnlyPastTheGrace(t *testing.T) {
	na := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		at     time.Time
		lapsed bool
		want   string
	}{
		{na.Add(-time.Hour), false, "valid"},
		{na.Add(30 * 24 * time.Hour), false, "renews by itself the next time nfltr connects (until 2027-01-30)"},
		{na.Add(machinecli.RenewGrace), true, "expired more than 90 days ago: sign in again"},
	} {
		if got := machinecli.ExpiryState(na, tc.at); !strings.Contains(got, tc.want) || machinecli.Lapsed(na, tc.at) != tc.lapsed {
			t.Errorf("at %v: %q (lapsed %v), want %q (lapsed %v)", tc.at, got, machinecli.Lapsed(na, tc.at), tc.want, tc.lapsed)
		}
	}
}

// The refusal past the grace names the relay in use's sign-in command
// once (demo smoke row 9): nfltr login at
// nfltr.xyz, nfltr login --relay on a relay of your own.
func TestRefusalNamesTheRelaysSignInOnce(t *testing.T) {
	for _, tc := range []struct {
		name, relay, cmd string
	}{
		{"nfltr.xyz", "", "nfltr login"},
		{"own relay", "relay-a.example:443", "nfltr login --relay"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			machinetest.Enrolled(t, "relay-a.example")
			if tc.relay != "" {
				for _, k := range []string{"NFLTR_SERVER", "NFLTR_PROXY_URL"} {
					t.Setenv(k, "") // the guard's trap would override the saved relay
				}
				if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{Server: tc.relay, ProxyURL: "https://relay-a.example"}); err != nil {
					t.Fatal(err)
				}
			}
			fix := machinecli.EnrolFix()
			if strings.Count(fix, "nfltr login") != 1 || !strings.HasPrefix(fix, tc.cmd) {
				t.Fatalf("EnrolFix %q: want %s, named once", fix, tc.cmd)
			}
			c := machinecli.For("relay-a.example:443", true, false)
			if c == nil {
				t.Fatal("no credential")
			}
			err := c.Refusal(status.Error(codes.Unauthenticated, "machine_offline_too_long"))
			if want := machinecli.ErrRefused.Error() + ": sign in again: " + fix; err.Error() != want {
				t.Fatalf("refusal %q, want %q", err, want)
			}
		})
	}
}

// An environment variable that overrides the saved relay is the fix, not
// nfltr login --relay: the env still wins after a login (found by a misuse audit).
func TestRelayFixNamesTheEnvThatOverridesTheSavedRelay(t *testing.T) {
	for _, k := range []string{"NFLTR_PROXY_URL", "NFLTR_SERVER"} {
		t.Run(k, func(t *testing.T) {
			machinetest.Enrolled(t, "relay-a.example")
			if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{Server: "relay-a.example:443", ProxyURL: "https://relay-a.example"}); err != nil {
				t.Fatal(err)
			}
			for _, o := range []string{"NFLTR_PROXY_URL", "NFLTR_SERVER"} {
				t.Setenv(o, "")
			}
			t.Setenv(k, "https://nfltr.xyz")
			_, ps := machinecli.Check("nfltr.xyz:443")
			want := "unset " + k + " (it overrides relay-a.example:443, the relay saved in " + cliconfig.ConfigPath() + ")"
			if len(ps) != 1 || ps[0].Fix != want {
				t.Fatalf("got %+v, want the fix %q", ps, want)
			}
		})
	}
	t.Run("exported saved relay", func(t *testing.T) {
		machinetest.Enrolled(t, "relay-a.example")
		if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{Server: "relay-a.example:443", ProxyURL: "https://relay-a.example"}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("NFLTR_SERVER", "relay-a.example:443")
		t.Setenv("NFLTR_PROXY_URL", "https://relay-a.example")
		if fix := machinecli.EnrolFix(); !strings.HasPrefix(fix, "nfltr login --relay relay-a.example:443") {
			t.Fatalf("EnrolFix %q, want the login line", fix)
		}
	})
	// A variable naming another relay while the command uses the saved one
	// (a flag won over NFLTR_SERVER) is not what to fix: the sign-in is.
	t.Run("env not in use", func(t *testing.T) {
		machinetest.Enrolled(t, "relay-a.example")
		if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{Server: "relay-a.example:443"}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("NFLTR_PROXY_URL", "")
		t.Setenv("NFLTR_SERVER", "other.example:7443")
		if _, ps := machinecli.Check("relay-a.example:443"); len(ps) != 0 {
			t.Fatalf("problems %+v, want none", ps)
		}
		if fix := machinecli.EnrolFix(); !strings.HasPrefix(fix, "nfltr login --relay relay-a.example:443") {
			t.Fatalf("EnrolFix %q, want the login line", fix)
		}
	})
}

// A machine in an organisation that the relay refuses (revoked) is told
// its way back under a new name, not a login that re-enrols the relay
// account and leaves it out of the organisation; a machine in none, the
// login.
func TestRevokedFixNamesAMembersWayBack(t *testing.T) {
	machinetest.Enrolled(t, "relay-a.example")
	if fix := machinecli.RevokedFix(); fix != machinecli.EnrolFix() {
		t.Fatalf("RevokedFix in no organisation %q, want EnrolFix %q", fix, machinecli.EnrolFix())
	}
	org := filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "org", "machine")
	if err := os.MkdirAll(org, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(org, orgmachine.CertFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fix := machinecli.RevokedFix()
	if !strings.HasPrefix(fix, "nfltr machines add <new-name> ") || !strings.Contains(fix, "nfltr join --code-file -") || strings.Contains(fix, "nfltr login") {
		t.Fatalf("RevokedFix on an organisation's machine %q, want machines add <new-name> then join", fix)
	}
	c := machinecli.For("relay-a.example:443", true, false)
	if c == nil {
		t.Fatal("no credential")
	}
	if err := c.Refusal(status.Error(codes.Unauthenticated, "revoked")); !strings.HasSuffix(err.Error(), fix) {
		t.Fatalf("refusal %q, want it to end with %q", err, fix)
	}
}
