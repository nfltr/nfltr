// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package procguard

import (
	"os/exec"
	"time"

	"golang.org/x/sys/windows"
)

// stillActive is the Win32 STILL_ACTIVE exit-code sentinel
// (returned by GetExitCodeProcess while the process has not exited).
// Not present in the vendored golang.org/x/sys/windows constants.
const stillActive = 259

// Alive reports whether a process with the given pid is currently running.
// Windows has no process-group concept equivalent to unix pgid, so callers
// on this platform only get single-process liveness/termination.
func Alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(handle)
	var exitCode uint32
	if err := windows.GetExitCodeProcess(handle, &exitCode); err != nil {
		return false
	}
	return exitCode == stillActive
}

// Terminate kills the single process at pid. pgid is accepted for interface
// parity with the unix implementation but ignored — Windows has no
// setpgid-style process group to target.
func Terminate(pid, _ int) error {
	if pid <= 0 {
		return nil
	}
	handle, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		if !Alive(pid) {
			return nil
		}
		return err
	}
	defer windows.CloseHandle(handle)
	if err := windows.TerminateProcess(handle, 1); err != nil && Alive(pid) {
		return err
	}
	return nil
}

// ConfigureNewProcessGroup is a no-op on Windows; Terminate here already
// targets the single tracked pid and ignores pgid.
func ConfigureNewProcessGroup(*exec.Cmd) {}

// StartTime reports the wall-clock time pid was created, read from
// GetProcessTimes' creation-time FILETIME. Resolution is effectively the
// system clock (100ns ticks), far finer than the unix `ps -o etimes=`
// fallback, but callers should still apply the same cross-platform
// tolerance since the persisted comparison value came from a different
// process incarnation's clock read. Returns ok=false when pid<=0 or the
// process cannot be opened/queried.
func StartTime(pid int) (time.Time, bool) {
	if pid <= 0 {
		return time.Time{}, false
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return time.Time{}, false
	}
	defer windows.CloseHandle(handle)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
		return time.Time{}, false
	}
	return time.Unix(0, creation.Nanoseconds()), true
}
