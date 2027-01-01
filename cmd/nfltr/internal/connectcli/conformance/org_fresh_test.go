// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// TestOrgFreshCutsOnAWithheldCRL: a service with fresh: 2h
// (relay spec/enrol/CrlCarriers.tla FreshBound) cuts its held
// session when the CRL its machine holds turns 2 h old while every newer
// one is withheld (the organisation's CRL signed once, 2 h less a minute
// ago; no issuer runs), and then refuses a new one; a service of the same
// agent without the key keeps its session.
func TestOrgFreshCutsOnAWithheldCRL(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startRelay(t)
	signed := time.Now().Add(-orgid.FreshMin + time.Minute)
	end := signed.Truncate(time.Second).Add(orgid.FreshMin) // ThisUpdate is whole seconds
	o := orgmachinetest.New(t, signed)
	o.Allow(t, signed, orgid.Rule{Who: "group:db", Where: "machine:web", Service: orgid.AnyService})
	base := t.TempDir()
	envs := map[string][]string{}
	for m, g := range map[string]string{"web": "web", "cli": "db"} {
		o.Enrol(t, orgmachine.Dir(filepath.Join(base, m)), m, signed, g)
		envs[m] = r.enrol(t, filepath.Join(base, m, "config.yaml"), m, "admin")
	}
	// The access rules are a status's of now (they end 60 minutes after
	// its signing, relay orgid.RulesLife); the CRL stays the old one.
	st, err := o.Issuer.SignedStatus(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	msg, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"web", "cli"} {
		if err := os.WriteFile(filepath.Join(orgmachine.Dir(filepath.Join(base, m)), orgmachine.StatusFile), msg, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	svc := serve(t, echo)
	cfg := writeFile(t, t.TempDir(), "agent.yaml",
		fmt.Sprintf("agent: web\nservices:\n  pg: { tcp: %d, e2ee: true, fresh: 2h }\n  wiki: { tcp: %d, e2ee: true }\n", svc.port(), svc.port()))
	up := r.nfltr("up", "-c", cfg, "--server", "127.0.0.1:"+strconv.Itoa(r.port), "--http-addr", "https://"+r.httpAddr())
	up.Env = append(up.Env, envs["web"]...)
	agent := startProc(t, "agent web", up)
	agent.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, "web/") })

	// hold dials web/<service> from cli and keeps the session open (an
	// *os.File stdin, as TestOrgMode's).
	hold := func(service string) (*proc, *os.File) {
		in, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = w.Close() })
		cmd := r.dial("web/" + service)
		cmd.Env, cmd.Stdin = append(cmd.Env, envs["cli"]...), in
		p := startProc(t, "dial cli "+service, cmd)
		_ = in.Close()
		if _, err := w.Write([]byte("zq7-" + service)); err != nil {
			t.Fatal(err)
		}
		p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "zq7-"+service) })
		return p, w
	}
	pg, _ := hold("pg")
	wiki, wikiIn := hold("wiki")
	if !time.Now().Before(end) {
		t.Fatalf("the sessions opened after the bound (%s): the rig took over a minute", end.Format(time.RFC3339))
	}
	if code := pg.exitCode(t, time.Until(end)+30*time.Second); code == 0 {
		t.Errorf("the fresh-bounded session ended cleanly, want a cut\n%s", pg.output())
	}
	if now := time.Now(); now.Before(end) {
		t.Errorf("cut %s before the bound", end.Sub(now))
	}
	if _, err := wikiIn.Write([]byte("zq8")); err != nil {
		t.Fatal(err)
	}
	wiki.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "zq8") })
	again := r.dial("web/pg")
	again.Env, again.Stdin = append(again.Env, envs["cli"]...), strings.NewReader("hello")
	if p := startProc(t, "dial cli pg again", again); p.exitCode(t, 30*time.Second) != 10 {
		t.Errorf("a new session past the bound: want exit 10 (refused)\n%s", p.output())
	}
}
