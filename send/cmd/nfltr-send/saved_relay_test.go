// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// saveRelay writes an nfltr config as `nfltr login --relay` leaves it,
// with a credential beside the relay fields that must never be read.
func saveRelay(t *testing.T, server, pin string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(dir, "nfltr.json"))
	t.Setenv("NFLTR_SEND_RELAY", "")
	t.Setenv(relaytrust.PinEnv, "")
	b := `{"server":"` + server + `","relay_cert_sha256":"` + pin + `","api_key":"never-read"}`
	if err := os.WriteFile(filepath.Join(dir, "nfltr.json"), []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
}

func relayConfig(t *testing.T, args ...string) (agentRelay, relay string, pinned bool) {
	t.Helper()
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	c := addCommon(fs, true)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := c.config()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.AgentRelay, cfg.Relay, cfg.RelayTLS != nil
}

// The relay is --relay, else $NFLTR_SEND_RELAY, else the one `nfltr login
// --relay` saved (its certificate pin with it), else
// nfltr.xyz (the saved relay was ignored); in a
// test, noTestRelay.
func TestRelayPrecedence(t *testing.T) {
	//serial: t.Setenv: $NFLTR_CONFIG, $NFLTR_SEND_RELAY and the relay pin variable the command reads
	pin := strings.Repeat("ab", 32)
	saveRelay(t, "relay.lan:8444", pin)
	if a, r, p := relayConfig(t); a != "relay.lan:8444" || r != "relay.lan:8444" || !p {
		t.Errorf("saved relay: %s %s pinned %v, want relay.lan:8444 relay.lan:8444 pinned", a, r, p)
	}
	if a, r, _ := relayConfig(t, "--relay", "other.example:443"); a != "other.example:443" || r != "other.example" {
		t.Errorf("--relay: %s %s, want other.example:443 other.example", a, r)
	}
	t.Setenv("NFLTR_SEND_RELAY", "env.example:443")
	if a, r, _ := relayConfig(t); a != "env.example:443" || r != "env.example" {
		t.Errorf("$NFLTR_SEND_RELAY: %s %s, want env.example:443 env.example", a, r)
	}
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json")) // none saved
	t.Setenv("NFLTR_SEND_RELAY", "")
	// The release's is hostedRelay; a test's never is (defaultRelay).
	if a, r, p := relayConfig(t); a != noTestRelay || r != strings.TrimSuffix(noTestRelay, ":443") || p {
		t.Errorf("no saved relay: %s %s pinned %v, want %s unpinned", a, r, p, noTestRelay)
	}
}

// A relay that is not reached is named in the error, with --relay.
func TestUnreachableRelayNamesItAndTheFlag(t *testing.T) {
	//serial: t.Setenv ($NFLTR_CONFIG: the saved relay) and swaps os.Stderr (stderrOf)
	saveRelay(t, "127.0.0.1:1", "") // never a real relay
	ctx, cancel := stalltest.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var code int
	msg := stderrOf(t, func() { code = sendCmd(ctx, []string{offer(t)}) })
	if code != 5 || !strings.Contains(msg, "127.0.0.1:1") || !strings.Contains(msg, "--relay") {
		t.Fatalf("exit %d (%s), want 5 naming relay 127.0.0.1:1 and --relay", code, msg)
	}
}

func stderrOf(t *testing.T, f func()) string {
	t.Helper()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = pw
	f()
	os.Stderr = stderr
	_ = pw.Close()
	b, _ := io.ReadAll(pr)
	return string(b)
}
