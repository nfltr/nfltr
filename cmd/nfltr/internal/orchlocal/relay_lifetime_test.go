// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orchlocal_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/ppidwatch"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// The detached local relay (`nfltr-relay serve --from-env`) bounds its own life:
// it exits when its owner process is gone (a test binary killed before its
// cleanups ran left relays orphaned for hours) and once no client has been
// connected for the idle exit.
func TestEmbeddedRelayExitsWithoutOwnerOrClients(t *testing.T) {
	if testing.Short() {
		t.Skip("builds nfltr-relay and runs the local relay")
	}
	if runtime.GOOS == "windows" {
		t.Skip("owner liveness is probed with a signal")
	}
	bin := nfltrtestbin.Relay(t)
	start := func(t *testing.T, extra ...string) (*exec.Cmd, orchlocal.Config) {
		t.Helper()
		dir := t.TempDir()
		cfg := orchlocal.Config{DataDir: filepath.Join(dir, "relay")}
		if err := orchlocal.Prepare(cfg); err != nil {
			t.Fatal(err)
		}
		env := orchlocal.BuildEnv(os.Environ(), cfg)
		portsPath := filepath.Join(dir, "ports.json")
		env = orchlocal.UpsertEnv(env, nfltrtestbin.PortsFileEnv, portsPath)
		env = orchlocal.UpsertEnv(env, "NFLTR_RELAY_LOG_PATH", filepath.Join(dir, "relay.log"))
		env = append(env, extra...)
		relay := exec.Command(bin, orchlocal.RelayServeArgs...)
		relay.Env = env
		if err := relay.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = relay.Process.Kill()
			_ = relay.Wait()
			if t.Failed() {
				log, _ := os.ReadFile(filepath.Join(dir, "relay.log"))
				t.Logf("relay log:\n%s", tailLines(string(log), 30))
			}
		})
		cfg, err := orchlocal.WaitForBoundPorts(portsPath, cfg, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := orchlocal.WaitForReady(nil, orchlocal.ReadyURL(cfg), 30*time.Second); err != nil {
			t.Fatal(err)
		}
		return relay, cfg
	}
	exits := func(t *testing.T, relay *exec.Cmd, cfg orchlocal.Config, within time.Duration) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- relay.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("relay exited with %v, want a clean shutdown", err)
			}
		case <-stalltest.After(within):
			t.Logf("TCP sockets on the relay's port (each connection counts as a client):\n%s", sockets(cfg.ProxyPort))
			t.Fatalf("relay still running %s later", within)
		}
	}

	t.Run("owner gone", func(t *testing.T) {
		owner := exec.Command("sleep", "120")
		if err := owner.Start(); err != nil {
			t.Skipf("sleep: %v", err)
		}
		relay, cfg := start(t, ppidwatch.OwnerPidEnv+"="+strconv.Itoa(owner.Process.Pid), orchlocal.RelayIdleExitEnv+"=0")
		time.Sleep(2 * time.Second) // the owner lives: the relay stays
		if relay.ProcessState != nil || !orchlocal.PidAlive(relay.Process.Pid) {
			t.Fatal("relay exited while its owner runs")
		}
		_ = owner.Process.Kill()
		_ = owner.Wait()
		exits(t, relay, cfg, 30*time.Second)
	})
	t.Run("idle", func(t *testing.T) {
		relay, cfg := start(t, orchlocal.RelayIdleExitEnv+"=2s")
		exits(t, relay, cfg, 30*time.Second)
	})
}

// sockets lists the TCP sockets (ss -tan, Linux) on the given local ports:
// an established peer is a connection holding the relay up, TIME-WAIT
// rows from one peer are repeated connects (r97 prepare #9: an idle relay
// outlived its 2 s idle exit by 30 s, its log empty, the holder unnamed).
func sockets(ports ...int) string {
	out, err := exec.Command("ss", "-tan").Output()
	if err != nil {
		return fmt.Sprintf("ss: %v", err)
	}
	var rows []string
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		for _, p := range ports {
			if len(f) >= 5 && f[0] != "LISTEN" && (strings.HasSuffix(f[3], ":"+strconv.Itoa(p)) || strings.HasSuffix(f[4], ":"+strconv.Itoa(p))) {
				rows = append(rows, l)
				break
			}
		}
	}
	return strings.Join(rows, "\n")
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}
