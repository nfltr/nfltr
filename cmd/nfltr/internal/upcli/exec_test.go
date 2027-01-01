// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// exec: [argv] is a program served per session (execsvc), under agent:
// only, admitted by the organisation (e2ee: true) or an address the
// operator chose (address: true), never by the relay's account check
// alone); at start its target
// is a session queue.
func TestLoadExecService(t *testing.T) {
	machinetest.Enrolled(t, "relay.test")
	for _, c := range []struct{ body, want string }{
		{"services:\n  pane: { exec: [cat], e2ee: true }\n", "under agent:"},
		{"agent: lab\nservices:\n  pane: { exec: [cat] }\n", "needs e2ee: true"},
		{"agent: lab\nservices:\n  pane: { exec: [cat], e2ee: false }\n", "needs e2ee: true"},
		{"agent: lab\nservices:\n  pane: { exec: cat, e2ee: true }\n", "as a list"},
		{"agent: lab\nservices:\n  pane: { exec: [], e2ee: true }\n", "as a list"},
		{"agent: lab\nservices:\n  pane: { exec: [cat], tcp: 22, e2ee: true }\n", "one of http, tcp, udp or exec"},
		{"agent: lab\nservices:\n  pane: { exec: [cat], e2ee: true, forward: \"127.0.0.1:9\" }\n", "give no forward"},
		{"agent: lab\nservices:\n  pane: { exec: [cat], e2ee: true, identity: http }\n", "reads no caller header"},
		{"agent: lab\nservices:\n  pane: { exec: [no-such-program-execsvc], e2ee: true }\n", "no-such-program-execsvc"},
		{"agent: lab\nservices:\n  pane: { exec: [cat], e2ee: true, max_sessions: 0 }\n", "1 or more"},
		{"agent: lab\nservices:\n  pane: { exec: [cat], e2ee: true, session_timeout: soon }\n", "a duration"},
		{"agent: lab\nservices:\n  db: { tcp: 5432, max_sessions: 2 }\n", "bounds an exec: service"},
	} {
		if _, err := Load(writeConfig(t, 0o600, c.body), Common{Server: "relay.test:443"}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: error %v, want %q", c.body, err, c.want)
		}
	}
}

// An exec service run as its own user (sudo ... exec-guard) is the
// recipe's exact form, one session at a time: its sweep is named from it.
func TestLoadExecServiceDedicatedUser(t *testing.T) {
	machinetest.Enrolled(t, "relay.test")
	sudo := filepath.Join(t.TempDir(), "sudo")
	if err := os.WriteFile(sudo, []byte("#!/bin/sh\n"), 0o700); err != nil { // #nosec G306 -- a test's stand-in
		t.Fatal(err)
	}
	for _, c := range []struct{ argv, more, want string }{
		{"-n, -u, agent, --, /usr/local/bin/nfltr, exec-guard, claude", ", max_sessions: 2", "max_sessions 1"},
		{"-u, agent, /usr/local/bin/nfltr, exec-guard, claude", "", "written exactly sudo -n -u USER"},
	} {
		body := "agent: lab\nservices:\n  pane: { exec: [" + sudo + ", " + c.argv + "], address: true" + c.more + " }\n"
		if _, err := Load(writeConfig(t, 0o600, body), Common{Server: "relay.test:443"}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: error %v, want %q", body, err, c.want)
		}
	}
	body := "agent: lab\nservices:\n  pane: { exec: [" + sudo + ", -n, -u, agent, --, /usr/local/bin/nfltr, exec-guard, claude], address: true }\n"
	if _, err := Load(writeConfig(t, 0o600, body), Common{Server: "relay.test:443"}); err != nil {
		t.Fatalf("the recipe: %v", err)
	}
}

// An exec service's bounds and its start on a session queue, on a machine
// of the organisation.
func TestStartExecService(t *testing.T) {
	machinetest.EnrolledGuard(t)
	now := time.Now()
	dir := orgmachine.Dir(filepath.Dir(cliconfig.ConfigPath()))
	orgmachinetest.New(t, now).Enrol(t, dir, "lab", now, "db")
	saved := transportcli.OrgMachine // read once per process (TestLoadIdentityServesJWKS)
	transportcli.OrgMachine = func() (*orgmachine.Machine, error) { return orgmachine.Open(dir) }
	t.Cleanup(func() { transportcli.OrgMachine = saved })
	f, err := Load(writeConfig(t, 0o600, "agent: lab\nservices:\n  pane: { exec: [cat, -u], e2ee: true, max_sessions: 3, session_timeout: 8h }\n  one: { exec: [cat], address: true }\n  db: { tcp: 5432 }\n"), Common{})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Service{}
	for _, s := range f.Services {
		byName[s.Name] = s
	}
	if p := byName["pane"]; !slices.Equal(p.Exec, []string{"cat", "-u"}) || p.MaxSessions != 3 || p.SessionTimeout != 8*time.Hour {
		t.Fatalf("pane %+v", p)
	}
	if o := byName["one"]; o.MaxSessions != 1 || o.SessionTimeout != 0 || byName["db"].Exec != nil {
		t.Fatalf("defaults: one %+v, db exec %v", o, byName["db"].Exec)
	}
	specs := f.Identity.Services
	startExecServices(t.Context(), f.Services, specs)
	for _, s := range specs {
		if exec := byName[s.Name].Exec != nil; exec != (s.Queue != nil && s.Target == "") {
			t.Errorf("spec %s: target %q queue %v, want a queue for an exec service only", s.Name, s.Target, s.Queue != nil)
		}
	}
}
