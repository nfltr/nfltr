// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package selfhostedtest holds the tests of nfltr's client commands against
// a self-hosted relay (`nfltr-relay serve --data-dir`, the pinned release): the
// relay's own tests live with it (nfltr-relay's selfhost); these need both sides.
package selfhostedtest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	configcmd "github.com/nfltr/nfltr/cmd/nfltr/internal/config"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// TestMain keeps these tests off every real relay and agent CLI the host
// points at.
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }

// serveRelay starts `nfltr-relay serve` with args (the released relay,
// nfltrtestbin.Relay: nfltr-relay is closed); stop ends it with SIGTERM
// and waits until it has exited.
func serveRelay(t *testing.T, args []string, log *bytes.Buffer) func() {
	t.Helper()
	if log == nil {
		log = new(bytes.Buffer)
	}
	cmd := exec.Command(nfltrtestbin.Relay(t), append([]string{"serve"}, args...)...) // #nosec G204 -- the pinned relay and the test's flags
	cmd.Env = append(os.Environ(), "LOGGING_LEVEL=error")
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				_ = cmd.Process.Kill()
				<-done
				t.Error("relay serve did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// relayAgents is the relay's connected-agent count, or -1 while it is not
// serving (no ports file, or the internal port not answering yet).
func relayAgents(dataDir string) int {
	agents, ok := relayMyAgents(dataDir)
	if !ok {
		return -1
	}
	return len(agents)
}

// myAgent is one row of the internal port's /api/v1/my/agents.
type myAgent struct {
	AgentID     string    `json:"agent_id"`
	ConnectedAt time.Time `json:"connected_at"`
}

// relayMyAgents lists the agents of the test's machine (enrolAdmin: every
// agent these tests connect is it) from the relay's port, by the
// machine's certificate; ok is false while the relay is not serving.
func relayMyAgents(dataDir string) (agents []myAgent, ok bool) {
	var ports map[string]string
	b, err := os.ReadFile(filepath.Join(dataDir, "ports.json"))
	if err != nil || json.Unmarshal(b, &ports) != nil {
		return nil, false
	}
	mc := machinecli.ForRelay("127.0.0.1")
	if mc == nil {
		return nil, false
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: mc.TLSConfig(relaytrust.WithPin(nil, os.Getenv(relaytrust.PinEnv)))}}
	defer client.CloseIdleConnections()
	resp, err := client.Get("https://127.0.0.1:" + ports["proxy-port"] + "/api/v1/my/agents")
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&agents) != nil {
		return nil, false
	}
	return agents, true
}

// enrolAdmin makes this test process (and the children it starts) the
// relay's machine admin: it redeems the data dir's admin-enrol-code with
// `nfltr login --relay --code-file` into a config dir of the test's
// (NFLTR_CONFIG, and the relay's pin in relaytrust.PinEnv). It returns the
// relay's address (its one port) and HTTPS URL.
func enrolAdmin(t *testing.T, dataDir string, port int) (addr, httpURL string) {
	t.Helper()
	pin := nfltrtestbin.CertPin(t, dataDir)
	addr, httpURL = "127.0.0.1:"+strconv.Itoa(port), "https://127.0.0.1:"+strconv.Itoa(port)
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	t.Setenv(relaytrust.PinEnv, pin)
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	if rc := quiet(t, func() int {
		return configcmd.LoginCmd([]string{"--relay", addr, "--proxy-url", httpURL, "--cert-sha256", pin,
			"--code-file", filepath.Join(dataDir, nfltrtestbin.AdminCodeFile)})
	}); rc != 0 {
		t.Fatalf("login --relay --code-file rc=%d", rc)
	}
	machinecli.Forget()
	return addr, httpURL
}
