// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// A second nfltr up of an agent on this machine is refused at start, exit
// 14, naming the running one and the fix (relay-core spec/Takeover.tla
// DuplicateRefused; agenthold mutant no-lock); another agent, or the same agent
// of another relay, is not.
func TestUpRefusesASecondHolder(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	t.Setenv("RPC_TLS", "false")
	t.Setenv(cliutil.TokenFileEnv, "") // Cmd sets it from --token-file
	release, err := agenthold.Hold("127.0.0.1:1", "db", false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := os.WriteFile(agenthold.Path("127.0.0.1:1", "db")+".holder", []byte("process 4242 (nfltr serve db --forward localhost:5432 --agent db)"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := agenthold.Hold("127.0.0.1:1", "db", false); !errors.As(err, new(*agenthold.ErrAgentHeld)) {
		t.Fatalf("a second holder: %v, want refused", err)
	}
	dir := t.TempDir()
	token, cfg := filepath.Join(dir, "token"), filepath.Join(dir, "nfltr.yaml")
	if err := os.WriteFile(token, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	// web takes its lock first; db's refusal gives it back.
	if err := os.WriteFile(cfg, []byte("services:\n  web: { http: 8080 }\n  db: { http: 5432 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stderr := runUp(t, "-c", cfg, "--server", "127.0.0.1:1", "--token-file", token)
	want, err := os.ReadFile("testdata/up-agent-held.golden")
	if err != nil {
		t.Fatal(err)
	}
	if code != agenthold.ExitAgentHeld || stderr != string(want) {
		t.Fatalf("exit %d, stderr:\n%s\nwant exit %d, stderr:\n%s", code, stderr, agenthold.ExitAgentHeld, want)
	}
	for _, other := range [][2]string{{"127.0.0.1:1", "web"}, {"127.0.0.1:2", "db"}} {
		r, err := agenthold.Hold(other[0], other[1], false)
		if err != nil {
			t.Fatalf("%v: %v", other, err)
		}
		r()
	}
}

// The agents an up file registers: one under agent:, else one per
// published service at its relay; connect: mappings none.
func TestHoldAgentsPerFile(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	t.Setenv("RPC_TLS", "false")
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(cliutil.TokenFileEnv, token)
	for _, tc := range []struct {
		yaml string
		want []string
	}{
		{"services:\n  web: { http: 3000 }\n  db: { http: 5432 }\n", []string{"db", "web"}},
		{"agent: home\nservices:\n  web: { http: 3000 }\n  db: { tcp: 5432 }\n", []string{"home"}},
	} {
		f, err := Parse([]byte(tc.yaml), "t", Common{Server: "127.0.0.1:1"})
		if err != nil {
			t.Fatal(err)
		}
		held, err := holdAgents(f, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range tc.want {
			if _, err := agenthold.Hold("127.0.0.1:1", a, false); !errors.As(err, new(*agenthold.ErrAgentHeld)) {
				t.Errorf("%q: agent %s not held: %v", tc.yaml, a, err)
			}
		}
		if len(held) != len(tc.want) {
			t.Errorf("%q: %d locks, want %d", tc.yaml, len(held), len(tc.want))
		}
		for _, r := range held {
			r()
		}
	}
}

// runUp runs Cmd with its stderr captured.
func runUp(t *testing.T, args ...string) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	code := Cmd(args)
	os.Stderr = orig
	_ = w.Close()
	b, _ := io.ReadAll(r)
	return code, string(b)
}
