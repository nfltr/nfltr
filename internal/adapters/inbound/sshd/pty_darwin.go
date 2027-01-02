// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package sshd

import (
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

// setWinSize sets the PTY window size via ioctl.
func setWinSize(tty *os.File, w, h uint32) {
	ws := struct {
		Row, Col, Xpixel, Ypixel uint16
	}{uint16(h), uint16(w), 0, 0}
	c, err := tty.SyscallConn()
	if err != nil {
		return
	}
	_ = c.Control(func(fd uintptr) { // not Fd: the terminal may close meanwhile
		//nolint:gosec,errcheck // PTY resize ioctl — safe, fd comes from os.File
		syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCSWINSZ),
			uintptr(unsafe.Pointer(&ws)))
	})
}

// setProcAttr sets the SysProcAttr for the shell command to create a new session.
func setProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
	}
}
