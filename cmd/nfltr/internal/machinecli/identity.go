// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// Identity is this machine's certificate as nfltr status shows it.
type Identity struct {
	MachineID string    `json:"machine_id"`
	Name      string    `json:"name"`
	Group     string    `json:"group,omitempty"`
	Relay     string    `json:"relay"`
	NotAfter  time.Time `json:"not_after"`
}

// Problem is one thing wrong with this machine's identity and the command
// that fixes it (spec/identity RefusalNamesTheFix).
type Problem struct {
	Problem string `json:"problem"`
	Fix     string `json:"fix"`
}

// verdictFacts is what a trace line records of a verdict (trace_on.go).
type verdictFacts struct {
	has, same, expired, copied bool
	problems                   int
	fixed                      bool
}

// LogoutStep is what a trace line records of a logout
// (spec/identity Logout; TraceLogout): the config was a copy, the relay
// listed this machine as an operator, with another operator beside it, the
// logout revoked its id, and it forgot the pair.
type LogoutStep struct {
	Copied   bool `json:"copied"`
	Operator bool `json:"op"`
	Other    bool `json:"other"`
	Revoked  bool `json:"revoked"`
	Forgot   bool `json:"forgot"`
	Kept     bool `json:"kept"` // the organisation it runs is signed out here first (SignOut.tla)
}

// Check is this machine's identity for the relay server names (nil: it
// holds no certificate) and what keeps it from working there.
func Check(server string) (*Identity, []Problem) {
	id, ps := check(server)
	v := verdictFacts{has: id != nil, problems: len(ps), fixed: true}
	if id != nil {
		v.same, v.expired = ForRelay(server) != nil, Lapsed(id.NotAfter, time.Now())
		v.copied = Copied()
	}
	for _, p := range ps {
		v.fixed = v.fixed && p.Fix != ""
	}
	trace("verdict", false, v)
	return id, ps
}

func check(server string) (*Identity, []Problem) {
	fix := EnrolFix()
	s, err := load()
	if errors.Is(err, os.ErrNotExist) {
		return nil, []Problem{{"this machine holds no certificate: commands that act as it are refused", FirstFix()}}
	}
	if err != nil {
		return nil, []Problem{{"the machine certificate cannot be read: " + err.Error(), fix}}
	}
	id := &Identity{MachineID: s.MachineID, Name: s.Name, Group: s.Group, Relay: s.RelayHost, NotAfter: s.NotAfter}
	var ps []Problem
	if ForRelay(server) == nil {
		f := fix
		if env := relayEnvFix(server, s.RelayHost); env != "" {
			f = env
		}
		ps = append(ps, Problem{fmt.Sprintf("the certificate is for relay %s, not %s (the relay this config uses)", s.RelayHost, machinecert.RelayHost(server)), f})
	}
	if Lapsed(s.NotAfter, time.Now()) {
		ps = append(ps, Problem{"this machine was off for more than 90 days (its sign-in expired at " + s.NotAfter.UTC().Format(time.RFC3339) + ")", fix})
	}
	if Copied() {
		ps = append(ps, copyProblem())
	}
	return id, ps
}

// relayEnvFix is the fix when the relay in use (server) is not the one this
// machine is enrolled at, which is the saved relay, because an environment
// variable names server: unsetting it (a login would not help: the
// environment still wins). "" otherwise.
func relayEnvFix(server, held string) string {
	cfg := cliconfig.LoadConfig()
	if held != machinecert.RelayHost(cfg.Server) {
		return ""
	}
	var keys []string
	for _, k := range []string{"NFLTR_PROXY_URL", "NFLTR_SERVER"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" && machinecert.RelayHost(v) == machinecert.RelayHost(server) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	return fmt.Sprintf("unset %s (it overrides %s, the relay saved in %s)", strings.Join(keys, " "), strings.TrimSpace(cfg.Server), cliconfig.ConfigPath())
}

// EnrolFix is the command that enrols this machine at the relay its config
// names: set-relay with a code on a relay of your own, else login.
func EnrolFix() string {
	cfg := cliconfig.LoadConfig()
	if srv := strings.TrimSpace(cfg.Server); srv != "" && srv != cliconfig.DefaultServer {
		pin := ""
		if cfg.RelayCertSHA256 != "" {
			pin = " --cert-sha256 " + cfg.RelayCertSHA256
		}
		return fmt.Sprintf("nfltr login --relay %s --proxy-url %s%s --code-file - < CODE (CODE from nfltr relay machines code --data-dir <its data dir> --name <machine> on the relay)", srv, cfg.ProxyURL, pin)
	}
	return "nfltr login (no browser: add --code-file - < CODE, from the dashboard's Add machine)"
}

// FirstFix is the fix on a machine that holds no certificate at all:
// EnrolFix for a person's first machine, and the way in for a further one,
// which joins the organisation the first made with a code from there (a
// login on it would only say that the account has an organisation to join).
func FirstFix() string {
	return EnrolFix() + "; a further machine of your organisation joins instead: nfltr machines add <name> on one already in it, then nfltr join here"
}

// RevokedFix is the fix when the relay no longer accepts this machine's
// certificate (revoked or replaced): on a machine in an organisation its
// way back there (OrgWayBack), since a login alone re-enrols the relay
// account, not the organisation; else EnrolFix.
func RevokedFix() string {
	dir := filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "org", "machine")
	if _, err := os.Stat(filepath.Join(dir, orgmachine.CertFile)); err != nil {
		return EnrolFix()
	}
	return OrgWayBack(dir) + " (a login alone leaves this machine out of the organisation)"
}

// OrgWayBack is how the machine whose organisation enrolment is in dir
// comes back once that was revoked or its certificate expired; its name is
// never certified again. A person's comes back by a new invite to their
// address, which they alone can use: a code of nfltr machines add would make
// it a machine of whoever ran that. One of the owner, or of no person, by
// such a code.
func OrgWayBack(dir string) string {
	if m, err := orgmachine.Open(dir); err == nil {
		if c, _ := m.Current(); c != nil && len(c.EmailAddresses) == 1 && c.EmailAddresses[0] != orgpki.OwnerPerson(m.OrgID()) {
			return "nfltr people invite " + c.EmailAddresses[0] + " on the organisation's machine (whoever invited you runs it), then nfltr login --join - here with that invite"
		}
	}
	return "nfltr machines add <new-name> on an admin's machine of the organisation, then nfltr join --code-file - here with its code"
}

// WriteIdentity writes Check's result as nfltr status's identity lines.
func WriteIdentity(w interface{ Write([]byte) (int, error) }, id *Identity, ps []Problem) {
	if id == nil {
		fmt.Fprintf(w, "machine    none\n")
	} else {
		state := ExpiryState(id.NotAfter, time.Now())
		fmt.Fprintf(w, "machine    %s\nname       %s\n", id.MachineID, id.Name)
		if id.Group != "" {
			fmt.Fprintf(w, "group      %s\n", id.Group)
		}
		fmt.Fprintf(w, "relay      %s\nnot_after  %s (%s)\n", id.Relay, id.NotAfter.UTC().Format(time.RFC3339), state)
	}
	for _, p := range ps {
		fmt.Fprintf(w, "problem    %s\nfix        %s\n", p.Problem, p.Fix)
	}
}

// RenewGrace: an expired machine certificate renews by itself, with the
// machine's own key, until this long after it expired (nfltr-relay's
// security.MachineRenewGrace).
const RenewGrace = 90 * 24 * time.Hour

// Lapsed reports whether a certificate valid until notAfter no longer
// renews by itself at now: only then has the user something to do
// (EnrolFix). spec/identity's "admitted" is not lapsed.
func Lapsed(notAfter, now time.Time) bool { return !now.Before(notAfter.Add(RenewGrace)) }

// ExpiryState is nfltr status's word for a certificate valid until
// notAfter at now.
func ExpiryState(notAfter, now time.Time) string {
	switch {
	case now.Before(notAfter):
		return "valid, renews by itself"
	case Lapsed(notAfter, now):
		return "expired more than 90 days ago: sign in again (fix, below)"
	}
	return "expired, renews by itself the next time nfltr connects (until " + notAfter.Add(RenewGrace).UTC().Format(time.DateOnly) + ")"
}

// RefuseOverGood says why this machine is not enrolled again while it holds
// a certificate that has not lapsed (it renews by itself), at any relay: the new enrolment
// would be a second machine and leave the first's running processes,
// and organisation key behind (spec/identity Enrol, mutant
// login-replaces-working). nil with replace, or when there is none.
func RefuseOverGood(replace bool) error {
	s, err := load()
	if err != nil || Lapsed(s.NotAfter, time.Now()) {
		return nil
	}
	if replace {
		trace("replace", true, verdictFacts{})
		return nil
	}
	trace("refuse", true, verdictFacts{})
	return fmt.Errorf("this machine is enrolled as %s (%s) at %s until %s: a new enrolment makes it a second machine and leaves %s behind (its running processes and organisation key). Keep it: nothing to do (nfltr status). Replace it on purpose: the same command with --replace, then nfltr machines revoke %s",
		s.Name, s.MachineID, s.RelayHost, s.NotAfter.UTC().Format(time.RFC3339), s.MachineID, s.MachineID)
}
