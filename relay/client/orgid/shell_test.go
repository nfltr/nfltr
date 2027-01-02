// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/x509"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A login with no SSH key (nfltr serve --ssh) needs a rule that names the
// serving machine and the service themselves (the relay server's
// GroupMirror spec ShellAdmits, ShellExplicit; mutant shell-wildcard): a
// rule for every service, for every machine, or whose subject is the group
// every member is in admits the session to the service and never the
// shell.
func TestShellNeedsARuleNamingTheMachineAndService(t *testing.T) {
	t.Parallel()
	now := time.Now()
	const ssh = "ssh"
	named := Rule{Who: "machine:laptop", Where: "machine:build-box", Service: ssh}
	every := Rule{Who: "group:all", Where: "group:all", Service: AnyService}
	for name, tc := range map[string]struct {
		rules []Rule
		shell bool
	}{
		"the first rule, all all/*":               {[]Rule{every}, false},
		"every service of the machine":            {[]Rule{{Who: "group:all", Where: "machine:build-box", Service: AnyService}}, false},
		"the caller, every service":               {[]Rule{{Who: "machine:laptop", Where: "machine:build-box", Service: AnyService}}, false},
		"the service on every machine":            {[]Rule{{Who: "machine:laptop", Where: "group:all", Service: ssh}}, false},
		"the service on the machine's own group":  {[]Rule{{Who: "machine:laptop", Where: "group:web", Service: ssh}}, false},
		"everyone, the machine and the service":   {[]Rule{{Who: "group:all", Where: "machine:build-box", Service: ssh}}, false},
		"another caller":                          {[]Rule{every, {Who: "machine:phone", Where: "machine:build-box", Service: ssh}}, false},
		"another service":                         {[]Rule{every, {Who: "machine:laptop", Where: "machine:build-box", Service: "pg"}}, false},
		"another machine":                         {[]Rule{every, {Who: "machine:laptop", Where: "machine:web", Service: ssh}}, false},
		"the caller, the machine and the service": {[]Rule{named}, true},
		"that rule beside the first":              {[]Rule{every, named}, true},
		"the caller's person":                     {[]Rule{{Who: "group:db", Where: "group:web", Service: AnyService}, {Who: "person:ann@example.com", Where: "machine:build-box", Service: ssh}}, true},
		"a group of the caller's that is not all": {[]Rule{every, {Who: "group:db", Where: "machine:build-box", Service: ssh}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := newTestOrg(t, now)
			d := t.TempDir()
			o.enrolDir(t, filepath.Join(d, "box"), "build-box", now, "web")
			cli := o.enrolDir(t, filepath.Join(d, "cli"), "laptop", now, "db")
			box := load(t, filepath.Join(d, "box"))
			caller := Checked{Name: "laptop", Person: "ann@example.com", Groups: []string{"all", "db"}}
			sp := o.policy(t, Policy{Rules: tc.rules})
			at := now.Add(-time.Minute)
			if took, err := box.TakeStatus(o.status(t, at, now.Add(crlLife), &sp), now); !took || err != nil {
				t.Fatalf("the status: %v %v", took, err)
			}
			until, err := box.CheckShell(caller, ssh, now)
			if !tc.shell {
				if err == nil {
					t.Fatalf("a shell by rules %v: want refused", tc.rules)
				}
				if want := "nfltr access allow laptop build-box/ssh"; !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal names no %q: %v", want, err)
				}
				return
			}
			if err != nil || !until.Equal(at.Add(RulesLife)) {
				t.Fatalf("until %v, %v: want a shell until the status's signing + RulesLife", until, err)
			}
			// Whoever gets the shell is admitted to the service (ShellWithinRule).
			if _, err := box.CheckClient([]*x509.Certificate{cli, o.iss}, []string{ssh}, now); err != nil {
				t.Errorf("a shell for a caller the service refuses: %v", err)
			}
		})
	}
}

// The shell's rule ends as every rule does (ShellExplicit; witness
// W_ShellRuleRemoved): with no status, past the status's life, and at a
// newer status without it, which is a change (a live shell is checked
// again then) while the first rule still admits to the service.
func TestShellRuleEndsWithItsRemovalAndItsStatus(t *testing.T) {
	t.Parallel()
	now := time.Now()
	o := newTestOrg(t, now)
	d := t.TempDir()
	o.enrolDir(t, filepath.Join(d, "box"), "build-box", now, "web")
	cli := o.enrolDir(t, filepath.Join(d, "cli"), "laptop", now, "db")
	box := load(t, filepath.Join(d, "box"))
	caller := Checked{Name: "laptop", Groups: []string{"all", "db"}}
	if _, err := box.CheckShell(caller, "ssh", now); err == nil || !strings.Contains(err.Error(), "no access rules") {
		t.Fatalf("no status yet: %v, want fail closed", err)
	}
	// The test organisation's issuer signs the groups db and web: its
	// rule for every service stands for the first rule.
	every := Rule{Who: "group:db", Where: "group:web", Service: AnyService}
	with := o.policy(t, Policy{Number: 1, Rules: []Rule{every, {Who: "machine:laptop", Where: "machine:build-box", Service: "ssh"}}})
	without := o.policy(t, Policy{Number: 2, Rules: []Rule{every}})
	at, next := now.Add(-time.Minute), now.Add(crlLife)
	if took, err := box.TakeStatus(o.status(t, at, next, &with), now); !took || err != nil {
		t.Fatalf("the status: %v %v", took, err)
	}
	if _, err := box.CheckShell(caller, "ssh", now); err != nil {
		t.Fatalf("the rule: %v", err)
	}
	if _, err := box.CheckShell(Checked{}, "ssh", now); err == nil {
		t.Fatal("a caller with no name got a shell")
	}
	if _, err := box.CheckShell(caller, "ssh", at.Add(RulesLife)); err == nil || !strings.Contains(err.Error(), RulesStale) {
		t.Fatalf("RulesLife after the signing: %v, want the stale-rules refusal", err)
	}
	changed := box.Changed()
	if took, err := box.TakeStatus(o.status(t, at, next, &without), now); !took || err != nil {
		t.Fatalf("the newer rules: %v %v", took, err)
	}
	select {
	case <-changed:
	default:
		t.Fatal("the rule's removal signalled no change")
	}
	if _, err := box.CheckShell(caller, "ssh", now); err == nil {
		t.Error("the removed rule still gives a shell")
	}
	if _, err := box.CheckClient([]*x509.Certificate{cli, o.iss}, []string{"ssh"}, now); err != nil {
		t.Errorf("the first rule no longer admits to the service: %v", err)
	}
}
