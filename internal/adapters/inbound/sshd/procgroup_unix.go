// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package sshd

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

// ownSession starts cmd, a command with no terminal, in a session and
// process group of its own, as OpenSSH does: killGroup then ends what it
// started too, and neither reads this server's own terminal.
func ownSession(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

// killGroup kills p, which leads its process group (ownSession,
// setProcAttr), and every process still in that group.
func killGroup(p *os.Process) {
	if !killAll(p.Pid) {
		_ = p.Kill()
	}
}

// killAll kills the process group g; false: the first kill found none.
//
// macOS misses a process that one of the group is starting at that moment,
// and can say the group is empty until it runs (Linux does neither), so
// there the group is killed again for a second, whatever each kill returns:
// no process id comes round again in that time.
func killAll(g int) bool {
	found := syscall.Kill(-g, syscall.SIGKILL) == nil
	if runtime.GOOS == "darwin" {
		go func() {
			for range 100 {
				time.Sleep(10 * time.Millisecond)
				_ = syscall.Kill(-g, syscall.SIGKILL)
			}
		}()
	}
	return found
}

// signals are RFC 4254 6.10's.
var signals = map[ssh.Signal]syscall.Signal{
	ssh.SIGABRT: syscall.SIGABRT, ssh.SIGALRM: syscall.SIGALRM, ssh.SIGFPE: syscall.SIGFPE,
	ssh.SIGHUP: syscall.SIGHUP, ssh.SIGILL: syscall.SIGILL, ssh.SIGINT: syscall.SIGINT,
	ssh.SIGKILL: syscall.SIGKILL, ssh.SIGPIPE: syscall.SIGPIPE, ssh.SIGQUIT: syscall.SIGQUIT,
	ssh.SIGSEGV: syscall.SIGSEGV, ssh.SIGTERM: syscall.SIGTERM, ssh.SIGUSR1: syscall.SIGUSR1,
	ssh.SIGUSR2: syscall.SIGUSR2,
}

// signalGroup sends p's process group sig, one of signals.
func signalGroup(p *os.Process, sig ssh.Signal) {
	if s, ok := signals[sig]; ok {
		_ = syscall.Kill(-p.Pid, s)
	}
}

// killForeground kills the process group in the foreground of the terminal
// tty masters: a shell with job control gives each job its own group.
func killForeground(tty *os.File) {
	c, err := tty.SyscallConn()
	if err != nil {
		return
	}
	_ = c.Control(func(fd uintptr) {
		if g, err := unix.IoctlGetInt(int(fd), unix.TIOCGPGRP); err == nil && g > 1 { // #nosec G115 -- a file descriptor
			killAll(g)
		}
	})
}
