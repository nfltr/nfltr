// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package ppidwatch

import (
	"context"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// A detached daemon stops once its owner is gone, e.g. a test binary killed
// by a timeout before its cleanups ran.
func TestWatchOwnerCancelsWhenOwnerExits(t *testing.T) {
	owner := exec.Command("sleep", "60")
	if err := owner.Start(); err != nil {
		t.Skipf("sleep: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchOwner(ctx, owner.Process.Pid, 20*time.Millisecond, cancel)
	select {
	case <-ctx.Done():
		t.Fatal("cancelled while the owner runs")
	case <-time.After(200 * time.Millisecond):
	}
	_ = owner.Process.Kill()
	_ = owner.Wait()
	select {
	case <-ctx.Done():
	case <-stalltest.After(5 * time.Second):
		t.Fatal("not cancelled after the owner exited")
	}
}

func TestCancelWhenOwnerExitsReadsTheEnv(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t.Setenv(OwnerPidEnv, "")
	if err := CancelWhenOwnerExits(ctx, cancel); err != nil {
		t.Fatalf("unset: %v", err)
	}
	for _, bad := range []string{"x", "0", "-3"} {
		t.Setenv(OwnerPidEnv, bad)
		if err := CancelWhenOwnerExits(ctx, cancel); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	t.Setenv(OwnerPidEnv, strconv.Itoa(1<<22+7)) // no such process
	if err := CancelWhenOwnerExits(ctx, cancel); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-stalltest.After(5 * time.Second):
		t.Fatal("a missing owner did not cancel")
	}
}
