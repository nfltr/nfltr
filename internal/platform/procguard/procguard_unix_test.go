// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package procguard

import (
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func TestAliveReportsCurrentProcess(t *testing.T) {
	cmd := exec.Command("sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	if !Alive(cmd.Process.Pid) {
		t.Fatalf("Alive(%d) = false, want true for a just-started process", cmd.Process.Pid)
	}
}

func TestAliveFalseForInvalidPID(t *testing.T) {
	if Alive(0) {
		t.Fatal("Alive(0) = true, want false")
	}
	if Alive(-1) {
		t.Fatal("Alive(-1) = true, want false")
	}
}

func TestAliveFalseAfterProcessExits(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start true: %v", err)
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if Alive(pid) {
		t.Fatalf("Alive(%d) = true after process exited and was reaped, want false", pid)
	}
}

func TestStartTimeReportsCurrentProcessOnSupportedUnixPS(t *testing.T) {
	startedAt, ok := StartTime(os.Getpid())
	if !ok {
		t.Fatal("StartTime(current pid) unavailable")
	}
	if startedAt.IsZero() || startedAt.After(time.Now().Add(time.Second)) {
		t.Fatalf("StartTime(current pid) = %v, want a non-future time", startedAt)
	}
}

func TestParseProcessElapsedTime(t *testing.T) {
	tests := map[string]time.Duration{
		"00:07":      7 * time.Second,
		"02:03":      2*time.Minute + 3*time.Second,
		"04:05:06":   4*time.Hour + 5*time.Minute + 6*time.Second,
		"2-04:05:06": 52*time.Hour + 5*time.Minute + 6*time.Second,
	}
	for input, want := range tests {
		t.Run(input, func(t *testing.T) {
			got, err := parseProcessElapsedTime(input)
			if err != nil {
				t.Fatalf("parseProcessElapsedTime(%q): %v", input, err)
			}
			if got != want {
				t.Fatalf("parseProcessElapsedTime(%q) = %s, want %s", input, got, want)
			}
		})
	}
	for _, input := range []string{"", "1-2-03:04", "01:60", "25:00:00", "not-time"} {
		t.Run("invalid_"+input, func(t *testing.T) {
			if _, err := parseProcessElapsedTime(input); err == nil {
				t.Fatalf("parseProcessElapsedTime(%q) succeeded, want error", input)
			}
		})
	}
}

func TestTerminateKillsProcessGroup(t *testing.T) {
	prevGrace := terminationGrace
	terminationGrace = 100 * time.Millisecond
	t.Cleanup(func() { terminationGrace = prevGrace })

	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	pid := cmd.Process.Pid
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	if err := Terminate(pid, pid); err != nil {
		t.Fatalf("Terminate() error = %v", err)
	}

	select {
	case <-done:
	case <-stalltest.After(2 * time.Second):
		t.Fatal("process did not exit within 2s of Terminate()")
	}
	if Alive(pid) {
		t.Fatalf("Alive(%d) = true after Terminate(), want false", pid)
	}
}

func TestTerminateNoopForNonPositivePID(t *testing.T) {
	if err := Terminate(0, 0); err != nil {
		t.Fatalf("Terminate(0,0) error = %v, want nil", err)
	}
}

// A group member that outlives the leader (here one ignoring SIGTERM) must
// not survive Terminate: it returns only once the whole group is gone, so a
// caller that starts new work after it (an agent launch stopping the idle
// hook, a node reaping an agent) never runs beside the old group.
func TestTerminateWaitsForTheWholeGroup(t *testing.T) {
	prevGrace := terminationGrace
	terminationGrace = 200 * time.Millisecond
	t.Cleanup(func() { terminationGrace = prevGrace })

	cmd := exec.Command("/bin/sh", "-c", `(trap "" TERM; echo ready; exec sleep 30) & wait`)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close() //nolint:errcheck
	cmd.Stdout = w
	err = cmd.Start()
	_ = w.Close()
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = cmd.Wait() }()
	if _, err := io.ReadFull(out, make([]byte, len("ready"))); err != nil { // the member ignores SIGTERM from here on
		t.Fatalf("the group member did not start: %v", err)
	}
	pgid := cmd.Process.Pid
	if err := Terminate(pgid, pgid); err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	if err := syscall.Kill(-pgid, 0); err == nil {
		t.Fatalf("process group %d still has members after Terminate", pgid)
	}
}
