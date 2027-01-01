// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package orchlocaltest runs the local relay (`nfltr-relay serve --from-env`
// with orchlocal's environment) in a test, and enrols the test's client
// machines into it: each gets an NFLTR_CONFIG of its own, the relay's
// address, pin and the machine's certificate.
package orchlocaltest

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/subprocreap"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/ppidwatch"
)

// Relay is a local relay a test runs.
type Relay struct {
	orchlocal.Config
	// Pin is its TLS certificate's pin (relaytrust.PinEnv).
	Pin string
	// Log is its log file.
	Log string
	// PortsFile is the ports file it wrote (nfltrtestbin.PortsFileEnv): every
	// port it bound, also those beyond Config's.
	PortsFile string
	// Stop ends it (also at the test's end); Start with Config runs it
	// again on the same ports and data dir, its machines still enrolled.
	Stop func()

	account string // the first machine's name: the account of the others
}

// Start runs the local relay with cfg (its zero ports kernel-chosen; an
// empty DataDir a new one in t's) and extra environment (KEY=VALUE) until the
// test ends; it exits with the test binary.
func Start(t testing.TB, cfg orchlocal.Config, extra ...string) *Relay {
	t.Helper()
	dir := t.TempDir()
	if cfg.DataDir == "" {
		cfg.DataDir = filepath.Join(t.TempDir(), "relay")
	}
	if err := orchlocal.Prepare(cfg); err != nil {
		t.Fatal(err)
	}
	portsPath := filepath.Join(dir, "ports.json")
	r := &Relay{Log: filepath.Join(dir, "relay.log"), PortsFile: portsPath}
	env := orchlocal.BuildEnv(os.Environ(), cfg)
	for _, kv := range append([]string{
		nfltrtestbin.PortsFileEnv + "=" + portsPath,
		"NFLTR_RELAY_LOG_PATH=" + r.Log,
		ppidwatch.OwnerPidEnv + "=" + strconv.Itoa(os.Getpid()),
	}, extra...) {
		k, v, _ := strings.Cut(kv, "=")
		env = orchlocal.UpsertEnv(env, k, v)
	}
	cmd := exec.Command(nfltrtestbin.Relay(t), orchlocal.RelayServeArgs...)
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid, stopped := cmd.Process.Pid, false
	r.Stop = func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		subprocreap.Reap(pid)
		if t.Failed() {
			if log, err := os.ReadFile(r.Log); err == nil {
				lines := strings.Split(string(log), "\n")
				t.Logf("relay %d log tail:\n%s", pid, strings.Join(lines[max(0, len(lines)-40):], "\n"))
			}
		}
	}
	t.Cleanup(r.Stop)
	cfg, err := orchlocal.WaitForBoundPorts(portsPath, cfg, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := orchlocal.WaitForReady(nil, orchlocal.ReadyURL(cfg), 30*time.Second); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	r.Config = cfg
	if r.Pin, err = orchlocal.CertSHA256(cfg); err != nil {
		t.Fatal(err)
	}
	return r
}

// Machine enrols a machine named name into a directory of the test's and
// returns its NFLTR_CONFIG. The machines of one Relay are one account (the
// first one's), so they reach each other as <machine>.<service>; a name
// enrolled again replaces its machine.
func (r *Relay) Machine(t testing.TB, name string) string {
	t.Helper()
	path, err := orchlocal.Enrol(r.Config, filepath.Join(t.TempDir(), name), name, r.account)
	if err != nil {
		t.Fatal(err)
	}
	if r.account == "" {
		r.account = name
	}
	return path
}
