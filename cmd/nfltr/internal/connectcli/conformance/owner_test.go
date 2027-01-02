// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/ppidwatch"
	"github.com/nfltr/nfltr/internal/platform/sockdir"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// ownedEnv names the spec file of the owner helper (TestOwnedChildren).
const ownedEnv = "NFLTR_CONFORMANCE_OWNED_SPEC"

// ownedSpec is what the owner helper starts: each of Cmds as Bin with Env,
// its output in Dir/<i>.log, the pids written to Dir/pids.
type ownedSpec struct {
	Bin  string
	Env  []string
	Cmds [][]string
	Dir  string
}

// The nfltr processes a test binary starts (`nfltr up`, `nfltr pipe`) exit
// once that binary is killed, before any cleanup of it runs: agentcliguard
// names it their owner and nfltr ends when its owner is gone. Five such
// children of a killed test binary ran on for hours (2026-10-16).
func TestOwnedChildrenExitWithTheirTestBinary(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	hold := serve(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c); <-done }) // never closes first
	r.startAgent(t, "home", map[string]int{"hold": hold.port()})
	dir := sockdir.Make(t)
	cfg := writeFile(t, dir, "owned.yaml", "agent: owned\nservices:\n  hold: { tcp: "+strconv.Itoa(hold.port())+" }\n")
	spec := ownedSpec{Bin: r.bin, Env: r.env(), Dir: dir, Cmds: [][]string{
		{"up", "-c", cfg, "--server", "127.0.0.1:" + strconv.Itoa(r.port), "--http-addr", "https://" + r.httpAddr()},
		{"pipe", "--server", r.httpAddr(), "home/hold"},
	}}
	specPath := filepath.Join(dir, "spec.json")
	b, _ := json.Marshal(spec)
	if err := os.WriteFile(specPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	helper := exec.Command(os.Args[0], "-test.run=^TestOwnedChildrenHelper$", "-test.v")
	helper.Env = append(os.Environ(), ownedEnv+"="+specPath)
	hp := startProc(t, "owner helper", helper)

	logs := func(i int) string { b, _ := os.ReadFile(filepath.Join(dir, strconv.Itoa(i)+".log")); return string(b) }
	ready := func() bool {
		return strings.Contains(logs(0), "owned/") && strings.Contains(logs(1), `"event":"open"`)
	}
	for deadline := stalltest.NewDeadline(30 * time.Second); !ready(); time.Sleep(100 * time.Millisecond) {
		if deadline.Passed() {
			t.Fatalf("owned children not up\nhelper:\n%s\nup:\n%s\ndial:\n%s", hp.output(), logs(0), logs(1))
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "pids"))
	if err != nil {
		t.Fatal(err)
	}
	var pids []int
	for f := range strings.FieldsSeq(string(raw)) {
		pid, _ := strconv.Atoi(f)
		pids = append(pids, pid)
		t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	}
	if len(pids) != 2 {
		t.Fatalf("pids %q, want 2", raw)
	}
	_ = helper.Process.Signal(syscall.SIGKILL) // as a test timeout or an operator's kill -9 does
	for _, pid := range pids {
		deadline := stalltest.NewDeadline(15 * time.Second)
		for syscall.Kill(pid, 0) == nil {
			if deadline.Passed() {
				t.Fatalf("pid %d still running 15s after its test binary was killed\nup:\n%s\ndial:\n%s", pid, logs(0), logs(1))
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// TestOwnedChildrenHelper is the killed test binary of
// TestOwnedChildrenExitWithTheirTestBinary: it starts the spec's commands
// as children (owned by this binary, as agentcliguard set) and blocks.
func TestOwnedChildrenHelper(t *testing.T) {
	path := os.Getenv(ownedEnv)
	if path == "" {
		t.Skip("run by TestOwnedChildrenExitWithTheirTestBinary")
	}
	b, err := os.ReadFile(path) // #nosec G304 -- the parent test's spec file
	if err != nil {
		t.Fatal(err)
	}
	var spec ownedSpec
	if err := json.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	var pids []string
	for i, args := range spec.Cmds {
		cmd := exec.Command(spec.Bin, args...)
		// The parent's env names the parent; this binary owns these.
		cmd.Env = append(spec.Env, ppidwatch.OwnerPidEnv+"="+os.Getenv(ppidwatch.OwnerPidEnv))
		out, err := os.Create(filepath.Join(spec.Dir, strconv.Itoa(i)+".log"))
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdout, cmd.Stderr = out, out
		if _, err := cmd.StdinPipe(); err != nil { // open until this binary dies
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pids = append(pids, strconv.Itoa(cmd.Process.Pid))
	}
	if err := os.WriteFile(filepath.Join(spec.Dir, "pids"), []byte(strings.Join(pids, " ")), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Minute) // until killed
}
