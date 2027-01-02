// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/subprocreap"
	"github.com/nfltr/nfltr/internal/platform/leakcheck"
	"github.com/nfltr/nfltr/internal/platform/metrics"
	"github.com/nfltr/nfltr/internal/platform/sockdir"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// TestUpAgentThroughLocalRelay runs services under one agent identity
// (agent: home) against the embedded relay: one share URL per http service
// reaching that service only (whatever path or header the visitor sends),
// the protected one only with its credentials; the owner's forward
// home/db reaching the tcp service; and every other address (a port, an
// http service, an unknown service, a whole-agent share) refused.
func TestUpAgentThroughLocalRelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the local relay subprocess cleanup needs Unix")
	}
	relay, bin := startTestRelay(t)
	t.Setenv("API_PASS", "pw-"+strconv.Itoa(os.Getpid()))
	common := Common{Server: orchlocal.ServerAddr(relay.Config), HTTPAddr: orchlocal.ProxyURL(relay.Config)}

	backend := func(tag string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, tag+":"+r.URL.Path+":"+r.Header.Get("X-Nfltr-Service"))
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	echoPort := echoServer(t)
	sock := unixEchoServer(t) // forward: unix: (a status socket, say)
	f, err := Load(writeConfig(t, 0o600, fmt.Sprintf(`agent: home
mode: inspectable
services:
  web: { http: %q }
  api: { http: %q, share_auth: "alice:${API_PASS}" }
  db:  { tcp: %d }
  sock: { tcp: 1, forward: "unix:%s" }
`, backend("A"), backend("B"), echoPort, sock)), common)
	if err != nil {
		t.Fatal(err)
	}
	rows, stop := startRun(t, 4, func(ctx context.Context, out io.Writer) error { return Run(ctx, f, out, RunOptions{}) })
	agentID := strings.TrimSuffix(rows["web"].AgentID, "/web")
	if rows["api"].AgentID != agentID+"/api" || rows["db"].Type != "tcp" || !strings.Contains(rows["db"].Access, "forward up/db") || rows["api"].Note == "" {
		t.Fatalf("summary rows: %+v", rows)
	}
	if rows["web"].Access == rows["api"].Access {
		t.Fatalf("web and api share one URL: %s", rows["web"].Access)
	}

	client := shareClient(relay.ProxyPort)
	for _, tc := range []struct {
		name, url, password, header, want string
	}{
		{"web share", rows["web"].Access + "hello", "", "", "200 A:/hello:"},
		{"web share, another service's path", rows["web"].Access + "api/x", "", "", "200 A:/api/x:"},
		{"web share, a forged service header", rows["web"].Access + "x", "", "api", "200 A:/x:"},
		{"api share without credentials", rows["api"].Access + "x", "", "", "401"},
		{"api share with credentials", rows["api"].Access + "x", os.Getenv("API_PASS"), "", "200 B:/x:"},
		{"api share, web's path", rows["api"].Access + "web/x", os.Getenv("API_PASS"), "", "200 B:/web/x:"},
	} {
		req, _ := http.NewRequest(http.MethodGet, tc.url, nil)
		if tc.password != "" {
			req.SetBasicAuth("alice", tc.password)
		}
		if tc.header != "" {
			req.Header.Set("X-Nfltr-Service", tc.header)
		}
		got := doGet(client, req)
		if !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}

	// The owner: this machine's certificate (the relay's pin).
	owner := &http.Client{Transport: &http.Transport{
		TLSClientConfig: machinecli.ForRelay(orchlocal.ServerAddr(relay.Config)).TLSConfig(relaytrust.WithPin(nil, relay.Pin)),
	}}
	defer owner.CloseIdleConnections()
	// Shares are per service: none for the whole agent, a tcp service or
	// an undeclared one.
	for _, svc := range []string{"", "db", "nope", "../db"} {
		body, _ := json.Marshal(map[string]string{"service": svc})
		req, _ := http.NewRequest(http.MethodPost, orchlocal.ProxyURL(relay.Config)+"/api/v1/share", bytes.NewReader(body))
		req.Header.Set("X-Agent-Id", "home")
		if got := doGet(owner, req); !strings.HasPrefix(got, "400") {
			t.Errorf("share for service %q: %s, want 400", svc, got)
		}
	}

	for _, svc := range []string{"db", "sock"} {
		cmd := exec.Command(bin, "forward", "up/"+svc, // machine up (startTestRelay) serves agent home's services
			"--listen", "127.0.0.1:0", "--log-format", "json", "--server", "127.0.0.1:"+strconv.Itoa(relay.ProxyPort))
		cmdOut := &lockedBuffer{}
		cmd.Stdout, cmd.Stderr = cmdOut, cmdOut
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); subprocreap.Reap(cmd.Process.Pid) })
		listen := boundPort(t, cmdOut)
		if got, err := echoThrough(listen, "ping"); err != nil || got != "ping" {
			t.Fatalf("forward up/%s echo: %q, %v\n%s", svc, got, err, cmdOut.String())
		}
	}

	// The agent's transports are on the status endpoint's /metrics
	// (nfltr_agent_*, read from its Stats at scrape time).
	if up := agentLinkUp(t); up["grpc"] != 1 {
		t.Errorf("nfltr_agent_link_up = %v, want grpc 1 (the agent's relay connection)", up)
	}

	client.CloseIdleConnections()
	http.DefaultClient.CloseIdleConnections()
	stop()
	if up := agentLinkUp(t); up["grpc"] != 0 {
		t.Errorf("nfltr_agent_link_up after the agent stopped = %v, want none up", up)
	}
	leakcheck.Check(t)
}

// agentLinkUp is nfltr_agent_link_up by transport, as /metrics writes it.
func agentLinkUp(t *testing.T) map[string]float64 {
	t.Helper()
	var b strings.Builder
	if err := metrics.WriteText(&b); err != nil {
		t.Fatal(err)
	}
	up := map[string]float64{}
	for _, ln := range strings.Split(b.String(), "\n") {
		var transport string
		var v float64
		if _, err := fmt.Sscanf(strings.Replace(ln, `"} `, " ", 1), `nfltr_agent_link_up{transport="%s %g`, &transport, &v); err == nil {
			up[transport] = v
		}
	}
	return up
}

func doGet(client *http.Client, req *http.Request) string {
	resp, err := client.Do(req)
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close() //nolint:errcheck
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Sprintf("%d %s", resp.StatusCode, strings.TrimSpace(string(body)))
}

// unixEchoServer serves an echo on a unix socket and returns its path.
func unixEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(sockdir.Make(t), "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }() //nolint:errcheck
		}
	}()
	return ln.Addr().String()
}
