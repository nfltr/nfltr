// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A process that started before its binary was written runs the older
// code and is listed with how to restart it; one started after, or of
// another binary, is not.
func TestPrintStaleListsProcessesOlderThanTheirBinary(t *testing.T) {
	dir := t.TempDir()
	relay := filepath.Join(dir, "nfltr-relay")
	if err := os.WriteFile(relay, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	written := time.Now().Add(-time.Minute).Truncate(time.Second)
	if err := os.Chtimes(relay, written, written); err != nil {
		t.Fatal(err)
	}
	prev := updateRunningProcesses
	t.Cleanup(func() { updateRunningProcesses = prev })
	updateRunningProcesses = func() ([]runningProc, error) {
		return []runningProc{
			{PID: 11, Exe: relay, Start: written.Add(-time.Hour)},                    // the old issuer
			{PID: 12, Exe: relay, Start: written.Add(time.Second)},                   // started on the new binary
			{PID: 13, Exe: "/elsewhere/nfltr-relay", Start: written.Add(-time.Hour)}, // another install
		}, nil
	}
	var out bytes.Buffer
	printStale(&out, []component{{Name: componentRelay, Path: relay}})
	s := out.String()
	if !strings.Contains(s, "pid 11  "+relay) || strings.Contains(s, "pid 12") || strings.Contains(s, "pid 13") || !strings.Contains(s, "launchctl bootout gui/$(id -u)/<label>, then bootstrap it again") {
		t.Fatalf("listed:\n%s", s)
	}
	out.Reset()
	printStale(&out, []component{{Name: componentNfltr, Path: filepath.Join(dir, "nfltr")}})
	if out.Len() != 0 {
		t.Fatalf("listed for a binary none runs:\n%s", out.String())
	}
}

// runningProcesses finds this test binary's own executable on this
// machine's process list (Linux /proc, macOS kern.procargs2), when it is
// named like an nfltr binary; otherwise it lists without error.
func TestRunningProcessesReadsExecutables(t *testing.T) {
	procs, err := runningProcesses()
	if err != nil {
		t.Skipf("no ps here: %v", err)
	}
	t.Logf("%d nfltr processes of this user", len(procs))
	for _, p := range procs {
		t.Logf("pid %d %s started %s", p.PID, p.Exe, p.Start.Format(time.RFC3339))
		if !filepath.IsAbs(p.Exe) || p.Start.IsZero() {
			t.Fatalf("a process without its executable's path or start: %+v", p)
		}
	}
}
