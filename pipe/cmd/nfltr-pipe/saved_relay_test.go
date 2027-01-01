// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// saveRelay writes an nfltr config as `nfltr login --relay` leaves it,
// with a credential beside the relay fields that must never be read, and
// returns an environment naming it.
func saveRelay(t *testing.T, server, pin string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	b := `{"server":"` + server + `","relay_cert_sha256":"` + pin + `","api_key":"never-read"}`
	if err := os.WriteFile(filepath.Join(dir, "nfltr.json"), []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"NFLTR_CONFIG": filepath.Join(dir, "nfltr.json")}
}

// testProc is a process whose whole environment is env, its stdin empty,
// its stdout and stderr o.
func testProc(env map[string]string) (proc, *out) {
	o := newOut()
	return proc{func(k string) string { return env[k] }, stdio{strings.NewReader(""), o, o}}, o
}

func relayConfig(t *testing.T, env map[string]string, args ...string) (agentRelay, relay string, pinned bool) {
	t.Helper()
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	p, _ := testProc(env)
	c := addCommon(fs, true, p)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := c.config()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.AgentRelay, cfg.Relay, cfg.RelayTLS != nil
}

// The relay is --relay, else $NFLTR_PIPE_RELAY, else the one `nfltr login
// --relay` saved (its certificate pin with it), else
// nfltr.xyz (the saved relay was ignored); in a
// test, noTestRelay.
func TestRelayPrecedence(t *testing.T) {
	t.Parallel()
	pin := strings.Repeat("ab", 32)
	env := saveRelay(t, "relay.lan:8444", pin)
	if a, r, p := relayConfig(t, env); a != "relay.lan:8444" || r != "relay.lan:8444" || !p {
		t.Errorf("saved relay: %s %s pinned %v, want relay.lan:8444 relay.lan:8444 pinned", a, r, p)
	}
	if a, r, _ := relayConfig(t, env, "--relay", "other.example:443"); a != "other.example:443" || r != "other.example" {
		t.Errorf("--relay: %s %s, want other.example:443 other.example", a, r)
	}
	env["NFLTR_PIPE_RELAY"] = "env.example:443"
	if a, r, _ := relayConfig(t, env); a != "env.example:443" || r != "env.example" {
		t.Errorf("$NFLTR_PIPE_RELAY: %s %s, want env.example:443 env.example", a, r)
	}
	env = map[string]string{"NFLTR_CONFIG": filepath.Join(t.TempDir(), "nfltr.json")} // none saved
	// The release's is hostedRelay; a test's never is (defaultRelay).
	if a, r, p := relayConfig(t, env); a != noTestRelay || r != strings.TrimSuffix(noTestRelay, ":443") || p {
		t.Errorf("no saved relay: %s %s pinned %v, want %s unpinned", a, r, p, noTestRelay)
	}
}

// A relay that is not reached is named in the error, with --relay.
func TestUnreachableRelayNamesItAndTheFlag(t *testing.T) {
	t.Parallel()
	p, o := testProc(saveRelay(t, "127.0.0.1:1", "")) // never a real relay
	ctx, cancel := stalltest.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	code := listenCmd(ctx, p, nil)
	msg := string(o.bytes())
	if code != 5 || !strings.Contains(msg, "127.0.0.1:1") || !strings.Contains(msg, "--relay") {
		t.Fatalf("exit %d (%s), want 5 naming relay 127.0.0.1:1 and --relay", code, msg)
	}
}
