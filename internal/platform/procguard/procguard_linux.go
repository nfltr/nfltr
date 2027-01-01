// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package procguard

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// procClockTicksPerSecond is USER_HZ, the unit of /proc/<pid>/stat times. It is
// fixed at 100 by the Linux userspace ABI regardless of the kernel's CONFIG_HZ.
const procClockTicksPerSecond = 100

// StartTime reports the wall-clock time pid was started, from the start time
// in /proc/<pid>/stat and the boot-relative clock in /proc/uptime. It spawns
// no subprocess: procps `ps -o etime=` computes elapsed time from a uptime it
// samples before it reads the process's start, so a process created in that
// window gets a wrapped unsigned elapsed time (e.g. "441077234-00:18:40"),
// i.e. a start 60 years in the future. Under CPU load that made callers treat
// a live child as another process. The stat is read before the uptime, so the
// elapsed time can never be negative. Returns ok=false when pid<=0, the
// process is gone, or /proc cannot be read or parsed (never a false start
// time). Falls back to ps only when /proc is not mounted at all.
func StartTime(pid int) (time.Time, bool) {
	if pid <= 0 {
		return time.Time{}, false
	}
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		return startTimeFromPS(pid)
	}
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return time.Time{}, false
	}
	startTicks, ok := parseProcStatStartTicks(string(stat))
	if !ok {
		return time.Time{}, false
	}
	uptimeRaw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return time.Time{}, false
	}
	now := time.Now()
	uptime, ok := parseProcUptime(string(uptimeRaw))
	if !ok {
		return time.Time{}, false
	}
	elapsed := uptime - time.Duration(startTicks)*time.Second/procClockTicksPerSecond
	if elapsed < 0 {
		return time.Time{}, false
	}
	return now.Add(-elapsed), true
}

// procStatFields splits a /proc/<pid>/stat line from field 3 (state) on:
// the comm field (2) may contain spaces and parentheses, so it starts after
// the last ')'. fields[2] is pgrp (5), fields[19] starttime (22).
func procStatFields(stat string) ([]string, bool) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return nil, false
	}
	fields := strings.Fields(stat[end+1:])
	return fields, len(fields) >= 20
}

// parseProcStatStartTicks extracts starttime (field 22, clock ticks since boot)
// from a /proc/<pid>/stat line.
func parseProcStatStartTicks(stat string) (int64, bool) {
	fields, ok := procStatFields(stat)
	if !ok {
		return 0, false
	}
	ticks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil || ticks < 0 {
		return 0, false
	}
	return ticks, true
}

// parseProcUptime parses the first field of /proc/uptime (seconds since boot,
// two decimals) exactly: a float made 1024.07 s 1 ns short of the 102407
// clock ticks a child started in that same tick reports, so StartTime saw
// it start in the future and answered "unavailable" for a live child
// (TestStartTimeMatchesFreshChildUnderChurn, and a node's reap of a
// predecessor's child, TestSupervisorReapsChildrenLeftByACrashedPredecessor).
func parseProcUptime(raw string) (time.Duration, bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return 0, false
	}
	whole, frac, _ := strings.Cut(fields[0], ".")
	secs, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || secs < 0 || len(frac) > 9 {
		return 0, false
	}
	ns := int64(0)
	if frac != "" {
		if ns, err = strconv.ParseInt(frac+strings.Repeat("0", 9-len(frac)), 10, 64); err != nil || ns < 0 {
			return 0, false
		}
	}
	return time.Duration(secs)*time.Second + time.Duration(ns), true
}
