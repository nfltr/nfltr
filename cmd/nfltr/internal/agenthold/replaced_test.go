// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agenthold

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// The one that loses its agent says who has it: a process of this machine
// (--replace) by its name, whether it still waits for the lock or took it
// already; else another machine, with what to do about a copied config.
func TestTheReplacedOneSaysWhoHasTheAgent(t *testing.T) {
	//serial: sets NFLTR_CONFIG for the process
	dir := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(dir, "config.yaml"))
	says := func() string {
		var b strings.Builder
		if code := HeldExit(&b, status.Error(codes.FailedPrecondition, "this session was replaced by a newer one with the same agent ID and key")); code != ExitReplaced {
			t.Fatalf("exit %d, want %d", code, ExitReplaced)
		}
		return b.String()
	}
	release, err := Hold("relay:443", "home", false)
	if err != nil {
		t.Fatal(err)
	}
	host, _ := os.Hostname()
	for _, still := range []bool{true, false} { // whether it still holds its own lock
		if !still {
			release()
		}
		got := says()
		for _, want := range []string{"another machine", host, dir, "nfltr login", "not nfltr logout"} {
			if !strings.Contains(got, want) {
				t.Errorf("no process here took it (still held %v): %q does not say %q", still, got, want)
			}
		}
	}
	for _, lock := range []string{nextOf(Path("relay:443", "home")), Path("relay:443", "home")} {
		unlock, err := filelock.TryLock(lock)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(lock+".holder", []byte("process 1 (nfltr up --replace)"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := says(); !strings.Contains(got, "process 1 (nfltr up --replace) on this machine") || strings.Contains(got, "nfltr login") {
			t.Errorf("a process here holds %s: %q", filepath.Base(lock), got)
		}
		unlock()
	}
}

// A process that waits with --replace is known to the one it replaces.
func TestAWaitingReplacerLeavesItsName(t *testing.T) {
	//serial: sets NFLTR_CONFIG for the process
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	release, err := Hold("relay:443", "home", false)
	if err != nil {
		t.Fatal(err)
	}
	releaseNext, err := Hold("relay:443", "home", true)
	if err != nil {
		t.Fatal(err)
	}
	if h := readHolder(nextOf(Path("relay:443", "home"))); !strings.HasPrefix(h, "process ") {
		t.Errorf("the waiting process's name: %q", h)
	}
	release()
	path := Path("relay:443", "home")
	for deadline := stalltest.NewDeadline(20 * time.Second); readHolder(nextOf(path)) != "another process"; time.Sleep(time.Millisecond) { //realclock: the kernel's file lock
		if deadline.Passed() {
			t.Fatal("the waiting process never took the lock and gave its waiting name up")
		}
	}
	if h := readHolder(path); !strings.HasPrefix(h, "process ") {
		t.Errorf("the holder after the wait: %q", h)
	}
	releaseNext()
}
