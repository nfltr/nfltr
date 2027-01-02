// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// openTTY is a terminal (the side a command writes) and its other end.
func openTTY(t *testing.T) (tty, screen *os.File) {
	t.Helper()
	screen, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals here: %v", err)
	}
	t.Cleanup(func() { _ = screen.Close() })
	if err := unix.IoctlSetPointerInt(int(screen.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(screen.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	tty, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tty.Close() })
	return tty, screen
}

// TestErrorsAtATerminalAreText: at a terminal cp, perf and pipe say an
// error in one line of text; a program that reads their stderr still gets
// one JSON event (TestCpTargetFirstSaysTheOrder's pipe).
func TestErrorsAtATerminalAreText(t *testing.T) {
	//serial: swaps the process's os.Stderr
	for name, cmd := range map[string]func([]string) int{"cp": CpCmd, "perf": PerfCmd, "pipe": PipeCmd} {
		tty, screen := openTTY(t)
		stderr := os.Stderr
		os.Stderr = tty
		code := cmd(nil)
		os.Stderr = stderr
		_ = tty.Close()
		b, _ := io.ReadAll(screen) // its end is an error (EIO), after what was written
		if got := string(b); code != 1 || !strings.HasPrefix(got, "nfltr: usage: ") || strings.Count(got, "\n") != 1 {
			t.Errorf("%s: exit %d, a person reads:\n%s\nwant one line of text, nfltr: usage: ...", name, code, got)
		}
	}
}
