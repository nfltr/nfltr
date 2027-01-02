// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/internal/platform/filelock"
)

// A second serve of an agent on this machine is refused at start,
// exit 14, naming the running one and the fix: nfltr up's lock
// (agenthold, relay-core spec/Takeover.tla DuplicateRefused).
func TestServeRefusesASecondHolder(t *testing.T) {
	//serial: sets the environment ServeCmd reads (t.Setenv) and captures os.Stderr
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	t.Setenv("RPC_TLS", "false")
	t.Setenv(cliutil.TokenFileEnv, "") // ServeCmd sets it from --token-file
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
	code, stderr := runServe(t, "db", "--forward", "localhost:5432", "--agent", "home", "--server", "127.0.0.1:1", "--tls=false", "--token-file", token)
	want, err := os.ReadFile("testdata/serve-agent-held.golden")
	if err != nil {
		t.Fatal(err)
	}
	if code != agenthold.ExitAgentHeld || stderr != string(want) {
		t.Fatalf("exit %d, stderr:\n%s\nwant exit %d, stderr:\n%s", code, stderr, agenthold.ExitAgentHeld, want)
	}
}

// The advice of a refused serve is one that its mode can take: an agent of
// its own, named as the service, but for --ssh (its agent is the machine's
// name) and for a service named as the agent already held.
func TestServeBesideAnotherNamesWhatWorks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		v    *serveFlags
		want string
	}{
		{&serveFlags{agent: "home", recv: "."}, "add --agent clip to run this one beside it"},
		{&serveFlags{agent: "home", recv: ".", e2ee: true}, "add --agent clip to run this one beside it (the service is still <machine>/clip)"},
		{&serveFlags{agent: "home", ssh: true, e2ee: true}, "stop that one first"},
		{&serveFlags{agent: "clip", recv: "."}, "stop that one first"},
	} {
		if got := tc.v.besideFix("clip"); got != tc.want {
			t.Errorf("agent %s, --recv %q, --ssh %t: %q, want %q", tc.v.agent, tc.v.recv, tc.v.ssh, got, tc.want)
		}
	}
}

// runServe runs ServeCmd with its stderr captured.
func runServe(t *testing.T, args ...string) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	code := ServeCmd(args)
	os.Stderr = orig
	_ = w.Close()
	b, _ := io.ReadAll(r)
	return code, string(b)
}
