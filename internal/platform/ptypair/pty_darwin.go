// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package ptypair

import (
	"os"
	"syscall"
	"unsafe"
)

// Open allocates a new pseudo-terminal pair on macOS.
func Open() (master, slave *os.File, err error) {
	// Non-blocking, so that Close hangs up the terminal while a Read waits.
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}

	// ptsname via TIOCPTYGNAME ioctl.
	buf := make([]byte, 128)
	//nolint:gosec // PTY ioctl — safe, fd from /dev/ptmx
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(0x40807453), // TIOCPTYGNAME
		uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		master.Close() //nolint:errcheck
		return nil, nil, errno
	}
	n := 0
	for n < len(buf) && buf[n] != 0 {
		n++
	}
	sname := string(buf[:n])

	// grantpt — grant access to the slave PTY device.
	//nolint:gosec // PTY ioctl — safe, fd from /dev/ptmx
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(0x20007454), 0) // TIOCPTYGRANT
	if errno != 0 {
		master.Close() //nolint:errcheck
		return nil, nil, errno
	}

	// unlockpt — unlock the slave PTY device.
	//nolint:gosec // PTY ioctl — safe, fd from /dev/ptmx
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(0x20007452), 0) // TIOCPTYUNLK
	if errno != 0 {
		master.Close() //nolint:errcheck
		return nil, nil, errno
	}

	slave, err = os.OpenFile(sname, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close() //nolint:errcheck
		return nil, nil, err
	}

	return master, slave, nil
}
