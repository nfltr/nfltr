// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package execsvc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/internal/platform/ppidwatch"
	"github.com/nfltr/nfltr/internal/platform/procguard"
)

// guardName is argv[0] of the guard: this binary re-executed (moby's
// pkg/reexec pattern) as the leader of the program's process group. It
// polls its parent (the serving nfltr) every guardPoll and kills the whole
// group once that parent is gone, SIGKILL included, which nothing in the
// dead parent could do. macOS has no parent-death signal, so one watchdog
// serves every unix.
const guardName = "nfltr-exec-guard"

const guardPoll = 200 * time.Millisecond

// A guard runs before main (or TestMain): any binary linking this package
// can be the guard, nfltr and its test binaries alike.
func init() {
	switch {
	case len(os.Args) == 3 && os.Args[1] == GuardCommand && os.Args[2] == SweepFlag:
		os.Exit(sweepCommand())
	case len(os.Args) > 2 && os.Args[0] == guardName:
		parent, _ := strconv.Atoi(os.Args[1])
		os.Exit(guard(os.Args[2:], false, parent))
	case len(os.Args) > 2 && os.Args[1] == GuardCommand && !strings.HasPrefix(os.Args[2], "-"):
		os.Exit(guard(os.Args[2:], true, -1))
	}
}

// command is argv run under a guard, in a new process group the guard
// leads. A program that cannot be found does not start (no guard runs).
func command(argv []string) (*exec.Cmd, error) {
	if _, err := exec.LookPath(argv[0]); err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// nosemgrep: dangerous-exec-command -- this binary; argv is the operator's, the dialler adds no argument
	cmd := exec.Command(self, append([]string{strconv.Itoa(os.Getpid())}, argv...)...) // #nosec G204 -- as above
	cmd.Args[0] = guardName
	procguard.ConfigureNewProcessGroup(cmd)
	return cmd, nil
}

// guard runs argv with its own stdio and environment and ends with its
// status; parent is the pid that started it (-1: not known), so a guard
// of an nfltr that is pid 1 (a container's) is not taken for an orphan; a signal that ended argv ends the guard too. Near (nfltr's own
// re-exec) it leads the group nfltr signals; far (GuardCommand) it starts
// argv in a group of its own, forwards the signals it gets to it and
// ends it once argv exits.
func guard(argv []string, far bool, parent int) int {
	// A dedicated user's guard: one session at a time, and every process of the
	// user ends with it, setsid(2) or not.
	dedicated := far && dedicatedUser(os.Getenv("SUDO_UID"), os.Getuid())
	if dedicated {
		lock := filepath.Join(os.TempDir(), "nfltr-exec-guard-"+strconv.Itoa(os.Getuid())+".lock")
		unlock, err := filelock.TryLock(lock)
		if err != nil {
			fmt.Fprintf(os.Stderr, "nfltr exec-guard: refused: another session of this user is running (%v); an exec service run as its own user serves one session at a time\n", err)
			return 125
		}
		defer unlock() // held until the sweep below is done
	}
	// The group's SIGTERM (a cut, a timeout) is the program's to act on;
	// the guard stays to report how it ended.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	// nosemgrep: dangerous-exec-command -- the operator's argv
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 G702 -- as above: the argv execsvc gave the guard (its parent, this binary), never the dialler's
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if far {
		procguard.ConfigureNewProcessGroup(cmd)
	}
	if err := cmd.Start(); err != nil {
		return 127 // not started
	}
	group := 0 // this guard's own group
	if far {
		group = -cmd.Process.Pid
		go func() {
			for s := range sigs {
				_ = syscall.Kill(group, s.(syscall.Signal))
			}
		}()
	}
	killGroup := func() { _ = syscall.Kill(group, syscall.SIGKILL) }
	if dedicated {
		killGroup = func() { _ = sweep() }
	}
	if !ppidwatch.Watch(context.Background(), guardPoll, killGroup) && os.Getppid() != parent {
		killGroup() // the parent died before the watch began
	}
	err := cmd.Wait()
	if far {
		_ = procguard.Terminate(cmd.Process.Pid, cmd.Process.Pid) // what the program left in its group, as execsvc does
	}
	if dedicated {
		_ = sweep() // what the program left anywhere
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return 0
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		signal.Reset()
		_ = syscall.Kill(os.Getpid(), ws.Signal())
		time.Sleep(time.Second)
		return 128 + int(ws.Signal())
	}
	return ee.ExitCode()
}

// dedicatedUser reports whether this guard runs as a dedicated user, the
// only case it may kill every process of its uid: started by sudo
// (SUDO_UID set) for a uid other than sudo's caller, and not root. A
// developer's own login (no sudo, or sudo to themselves) is never swept.
func dedicatedUser(sudoUID string, uid int) bool {
	caller, err := strconv.Atoi(sudoUID)
	return err == nil && caller != uid && uid != 0
}

func sweepCommand() int {
	if !dedicatedUser(os.Getenv("SUDO_UID"), os.Getuid()) {
		fmt.Fprintln(os.Stderr, "nfltr exec-guard --sweep: refused: not run by sudo as a dedicated user (SUDO_UID unset, this uid, or root); nothing swept")
		return 2
	}
	if err := sweep(); err != nil {
		fmt.Fprintf(os.Stderr, "nfltr exec-guard --sweep: %v\n", err)
		return 1
	}
	return 0
}

const (
	sweepGap    = 10 * time.Millisecond
	sweepPasses = 10  // Linux: see sweep
	sweepLimit  = 300 // elsewhere: 3 s of passes, then a failure
)

// sweep SIGKILLs every process this uid may signal but this one
// (kill(-1, SIGKILL)), pass after pass until the kernel finds none
// (ESRCH), so a process forked during a pass is taken by the next. Linux
// never answers ESRCH while another user's process is visible (its
// kill(-1) counts the processes it may not signal), and it signals every
// process of the uid in one pass under its task-list lock (a fork caught
// mid-pass fails), so there sweepPasses passes are the end.
func sweep() error {
	for i := 1; ; i++ {
		err := syscall.Kill(-1, syscall.SIGKILL)
		switch {
		case errors.Is(err, syscall.ESRCH):
			return nil
		case err != nil:
			return fmt.Errorf("kill(-1): %w", err)
		case runtime.GOOS == "linux" && i >= sweepPasses:
			return nil
		case i >= sweepLimit:
			return fmt.Errorf("processes of uid %d remain after %d kill(-1) passes", os.Getuid(), i)
		}
		time.Sleep(sweepGap)
	}
}
