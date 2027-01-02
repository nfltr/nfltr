// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/internal/platform/filelock"
)

// nfltr http holds its agent's lock on this machine as nfltr up and cat
// serve do: a second process of the agent is refused at start, exit 14,
// naming the running one (a serve
// started after nfltr http ended the share without a word to the user;
// relay-core spec/Takeover.tla DuplicateRefused).
func TestHTTPRefusesASecondHolder(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	t.Setenv("RPC_TLS", "false")
	t.Setenv(cliutil.TokenFileEnv, "")
	path := agenthold.Path("127.0.0.1:1", "home")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	unlock, err := filelock.TryLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := os.WriteFile(path+".holder", []byte("process 4242 (nfltr serve web --forward localhost:80)"), 0o600); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	code := HttpCmd([]string{"8080", "--agent", "home", "--server", "127.0.0.1:1", "--tls=false", "--token-file", token, "--no-share", "--retries", "0"})
	os.Stderr = orig
	_ = w.Close()
	b, _ := io.ReadAll(r)
	if code != agenthold.ExitAgentHeld || !strings.Contains(string(b), `agent "home" is already served on this machine by process 4242`) {
		t.Fatalf("exit %d, stderr:\n%s", code, b)
	}
}

// nfltr http's default agent is its own, <machine>-http, so a share of a
// port runs beside up and serve (the machine's name) with no flag.
func TestHTTPDefaultAgentIsItsOwn(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	t.Setenv("AGENT_ID", "")
	t.Setenv("AgentID", "")
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(cliutil.TokenFileEnv, token)
	cfg := cliconfig.LoadConfig()
	cfg.Name = "box"
	if err := cliconfig.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	c, err := ParseHTTPArgs([]string{"8080"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.AgentID != "box-http" || cliutil.DefaultAgentID() != "box" {
		t.Fatalf("http's agent %q, the machine's %q; want box-http beside box", c.AgentID, cliutil.DefaultAgentID())
	}
}
