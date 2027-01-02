// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package subprocreap

import (
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func TestReapKillsAndWaitsForSubprocess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sleep-based subprocess probing requires Unix")
	}

	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start subprocess: %v", err)
	}
	pid := cmd.Process.Pid

	if !Alive(pid) {
		t.Fatalf("pid %d should be alive immediately after start", pid)
	}

	Reap(pid)

	if Alive(pid) {
		t.Errorf("pid %d still alive after Reap", pid)
	}
}

func TestAliveReturnsFalseForNonPositivePID(t *testing.T) {
	for _, pid := range []int{0, -1, -100} {
		if Alive(pid) {
			t.Errorf("Alive(%d) = true, want false", pid)
		}
	}
}

func TestReapIsNoOpForNonPositivePID(t *testing.T) {
	// Must not panic or block for non-positive pids.
	done := make(chan struct{})
	go func() {
		Reap(0)
		Reap(-1)
		close(done)
	}()
	select {
	case <-done:
	case <-stalltest.After(5 * time.Second):
		t.Fatal("Reap did not return promptly for non-positive pid")
	}
}
