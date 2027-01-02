// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/subprocreap"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relaycore/core/identity"
)

const httpTunnelLiveAgentName = "iter88c-http"

// TestHTTPTunnelLiveRoundTrip exercises a live HTTP tunnel roundtrip against
// the production relay at nfltr.xyz.
//
// Gate: set NFLTR_HTTP_LIVE=1 on a machine enrolled with `nfltr config
// login` to enable; otherwise the test skips so CI without credentials stays
// green.
//
//	NFLTR_HTTP_LIVE=1 go test ./cmd/nfltr -run TestHTTPTunnelLiveRoundTrip -v -timeout 120s
func TestHTTPTunnelLiveRoundTrip(t *testing.T) {
	if os.Getenv("NFLTR_HTTP_LIVE") != "1" {
		t.Skip("set NFLTR_HTTP_LIVE=1 to run live HTTP tunnel roundtrip integration test")
	}
	if runtime.GOOS == "windows" {
		t.Skip("live HTTP tunnel subprocess cleanup tests require Unix")
	}

	repoRoot := filepath.Join("..", "..", "..", "..") // the module root, from this package
	tmpDir := t.TempDir()
	nfltrBin := filepath.Join(tmpDir, "nfltr")

	buildCmd := exec.Command("go", "build", "-o", nfltrBin, "./cmd/nfltr")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build nfltr: %v\n%s", err, out)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local backend: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	const marker = "ok-iter88c"
	backend := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, marker)
		}),
	}
	go func() { _ = backend.Serve(ln) }()
	t.Cleanup(func() {
		_ = backend.Close()
		_ = ln.Close()
	})

	server := cliutil.EnvOrDefault("NFLTR_SERVER", "nfltr.xyz:443")
	useTLS := cliutil.EnvOrBool("RPC_TLS", true)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	tunnelCmd := exec.CommandContext(ctx, nfltrBin,
		"http", fmt.Sprintf("%d", port),
		"--agent", httpTunnelLiveAgentName,
		"--no-share",
	)
	tunnelCmd.Env = os.Environ()
	tunnelCmd.Stderr = os.Stderr

	if err := tunnelCmd.Start(); err != nil {
		t.Fatalf("start http tunnel: %v", err)
	}
	pid := tunnelCmd.Process.Pid
	t.Cleanup(func() {
		subprocreap.Reap(pid)
		if tunnelCmd.Process != nil {
			_ = tunnelCmd.Process.Kill()
		}
		_ = tunnelCmd.Wait()
		if subprocreap.Alive(pid) {
			t.Errorf("http tunnel subprocess pid %d still in process table after shutdown (zombie/leak)", pid)
		}
	})

	time.Sleep(3 * time.Second)

	peers, err := transportcli.FetchConnectedPeers(server, useTLS)
	if err != nil {
		t.Fatalf("fetch agents from relay: %v", err)
	}
	agentID := findHTTPTunnelLiveAgentID(peers, httpTunnelLiveAgentName)
	if agentID == "" {
		t.Fatalf("agent %q not found in relay /api/v1/my/agents (%d peers)", httpTunnelLiveAgentName, len(peers))
	}

	tunnelURL := buildTunnelURL(&Config{
		Server:  server,
		TLS:     useTLS,
		AgentID: agentID,
	})

	mc := machinecli.For(server, useTLS, false)
	if mc == nil {
		t.Skip("enrol this machine (nfltr login) to run the live HTTP tunnel roundtrip")
	}
	client := mc.HTTPClient()
	client.Timeout = 30 * time.Second
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tunnelURL, nil)
	if err != nil {
		t.Fatalf("create tunnel GET: %v", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", tunnelURL, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read tunnel response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tunnel GET status %d, want 200; body=%q", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), marker) {
		t.Fatalf("tunnel body missing marker %q:\n%s", marker, body)
	}
}

func findHTTPTunnelLiveAgentID(peers []map[string]any, name string) string {
	for _, peer := range peers {
		agentID, _ := peer["agent_id"].(string)
		if agentID == "" {
			continue
		}
		if workerIDsEquivalent(agentID, name) {
			return agentID
		}
	}
	return ""
}

// workerIDsEquivalent is the orchestrator.WorkerIDsEquivalent of nfltr-orch, which this
// test used before orch left nfltr's module: two refs are one agent when
// equal, or when one is the bare service name of the other.
func workerIDsEquivalent(left, right string) bool {
	left, right = strings.TrimSpace(left), strings.TrimSpace(right)
	if left == "" || right == "" {
		return false
	}
	if left == right {
		return true
	}
	l, r := serviceOf(left), serviceOf(right)
	return l == r && (l == left || r == right)
}

func serviceOf(id string) string {
	if r, err := identity.ParseAgentRef(id); err == nil {
		return r.Service
	}
	return id
}
