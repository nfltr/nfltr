// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/nfltr/internal/platform/procguard"
)

// A long-running nfltr process keeps running the code it started with
// after nfltr update replaces its binary: an organisation issuer on the
// old code beside members on the new one took the fleet's CRL down.
// nfltr update
// lists them; it never stops or restarts a process.

// runningProc is one of this user's processes: its executable's path and
// when it started.
type runningProc struct {
	PID   int
	Exe   string
	Start time.Time
}

// updateRunningProcesses lists this user's nfltr processes; tests replace it.
var updateRunningProcesses = runningProcesses

// staleProcesses is procs running one of comps' binaries that started
// before that binary's file was last written: they run older code.
func staleProcesses(procs []runningProc, comps []component) []runningProc {
	written := map[string]time.Time{}
	for _, c := range comps {
		if fi, err := os.Stat(c.Path); err == nil {
			written[c.Path] = fi.ModTime()
		}
	}
	var out []runningProc
	for _, p := range procs {
		if w, ok := written[p.Exe]; ok && p.Start.Before(w) {
			out = append(out, p)
		}
	}
	return out
}

// printStale tells which processes still run code older than comps'
// installed binaries and how to restart them.
func printStale(w io.Writer, comps []component) {
	procs, err := updateRunningProcesses()
	if err != nil {
		return // no process list (ps missing): nothing to say
	}
	stale := staleProcesses(procs, comps)
	if len(stale) == 0 {
		return
	}
	fmt.Fprintln(w, "nfltr update: these processes started before their binary was replaced and still run the older code:")
	for _, p := range stale {
		fmt.Fprintf(w, "  pid %d  %s  (started %s)\n", p.PID, p.Exe, p.Start.UTC().Format(time.RFC3339))
	}
	fmt.Fprintln(w, "Restart each to run the new code: a launchd job with launchctl bootout gui/$(id -u)/<label>, then bootstrap it again from its plist (kickstart -k leaves a replaced binary failing with exit 78), a systemd unit with systemctl restart <unit>, otherwise stop it and start it again. An organisation's issuer (nfltr up on its machine) goes first.")
}

// runningProcesses is this user's processes named after an nfltr binary,
// with their executable's path (procExe) and start time; one ps call.
func runningProcesses() ([]runningProc, error) {
	out, err := exec.Command("ps", "-U", strconv.Itoa(os.Getuid()), "-o", "pid=,comm=").Output() // #nosec G204 -- fixed ps arguments; the only variable is this process's uid
	if err != nil {
		return nil, err
	}
	var procs []runningProc
	for line := range bytes.Lines(out) {
		f := strings.Fields(string(line))
		if len(f) < 2 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil || !strings.HasPrefix(filepath.Base(strings.Join(f[1:], " ")), componentNfltr) {
			continue
		}
		exe := procExe(pid)
		start, ok := procguard.StartTime(pid)
		if !filepath.IsAbs(exe) || !ok {
			continue
		}
		procs = append(procs, runningProc{PID: pid, Exe: exe, Start: start})
	}
	return procs, nil
}
