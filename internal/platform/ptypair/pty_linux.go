// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ptypair

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Open allocates a new pseudo-terminal pair on Linux.
func Open() (master, slave *os.File, err error) {
	// Non-blocking, so that Close hangs up the terminal while a Read waits.
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}

	// ptsname
	var n uint32
	//nolint:gosec // PTY ioctl — safe, fd comes from os.OpenFile("/dev/ptmx")
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n)))
	if errno != 0 {
		master.Close()
		return nil, nil, errno
	}
	sname := fmt.Sprintf("/dev/pts/%d", n)

	// unlockpt
	var u int32
	//nolint:gosec // PTY unlock ioctl — safe, fd from /dev/ptmx
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&u)))
	if errno != 0 {
		master.Close()
		return nil, nil, errno
	}

	slave, err = os.OpenFile(sname, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, nil, err
	}

	return master, slave, nil
}
