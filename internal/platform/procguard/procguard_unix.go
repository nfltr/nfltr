// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package procguard

import (
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ConfigureNewProcessGroup marks cmd as the leader of a new process group
// (Setpgid) before it is started, so its pid doubles as its pgid and
// Terminate can later signal the whole subtree instead of only the direct
// child. Must be called before cmd.Start().
func ConfigureNewProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// Alive reports whether a process with the given pid is currently running.
// pid<=0 always reports false.
func Alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	if err == nil {
		return true
	}
	// EPERM means the process exists but is owned by another user; that
	// still counts as alive for orphan-detection purposes.
	return errors.Is(err, syscall.EPERM)
}

// Terminate signals the process group rooted at pgid (falling back to pid
// when pgid<=0) with SIGTERM, waits up to terminationGrace for every member
// to go, then SIGKILLs the group and waits up to terminationGrace again. A
// member that outlives the leader is waited for too, so on a nil return the
// group has no members left (unless one outlasted SIGKILL's grace). Returns
// nil when the target is already gone.
func Terminate(pid, pgid int) error {
	if pid <= 0 {
		return nil
	}
	alive := func() bool { return Alive(pid) }
	if pgid > 0 {
		alive = func() bool { return groupAlive(pgid) }
	}
	target := pgid
	if target <= 0 {
		target = pid
	}
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if err := signalGroup(target, sig); err != nil {
			return err
		}
		for deadline := time.Now().Add(terminationGrace); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if !alive() {
				return nil
			}
		}
	}
	return nil
}

// groupAlive reports whether process group pgid has any member left.
func groupAlive(pgid int) bool {
	err := syscall.Kill(-pgid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func parseProcessElapsedTime(raw string) (time.Duration, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return 0, errors.New("empty elapsed process time")
	}
	var days int64
	if before, after, ok := strings.Cut(value, "-"); ok {
		if strings.Contains(after, "-") {
			return 0, fmt.Errorf("invalid elapsed process time %q", value)
		}
		var err error
		days, err = strconv.ParseInt(before, 10, 64)
		if err != nil || days < 0 {
			return 0, fmt.Errorf("invalid elapsed process days %q", before)
		}
		value = after
	}
	parts := strings.Split(value, ":")
	if len(parts) != 2 && len(parts) != 3 {
		return 0, fmt.Errorf("invalid elapsed process time %q", raw)
	}
	values := make([]int64, len(parts))
	for i, part := range parts {
		n, err := strconv.ParseInt(part, 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid elapsed process time component %q", part)
		}
		values[i] = n
	}
	var hours, minutes, seconds int64
	if len(values) == 2 {
		minutes, seconds = values[0], values[1]
	} else {
		hours, minutes, seconds = values[0], values[1], values[2]
	}
	if minutes >= 60 || seconds >= 60 || hours >= 24 {
		return 0, fmt.Errorf("elapsed process time component out of range %q", raw)
	}
	return time.Duration(days)*24*time.Hour +
		time.Duration(hours)*time.Hour +
		time.Duration(minutes)*time.Minute +
		time.Duration(seconds)*time.Second, nil
}

func signalGroup(pgid int, signal syscall.Signal) error {
	err := syscall.Kill(-pgid, signal)
	if err == nil || errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}
