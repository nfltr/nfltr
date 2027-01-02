// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package readahead

import (
	"io"
	"os"
	"syscall"
)

// readNow reads what fd holds into b without waiting (the runtime's
// sockets are non-blocking): 0, nil when nothing is queued; io.EOF at the
// end; the read's error.
func readNow(fd uintptr, b []byte) (int, error) {
	for {
		n, err := syscall.Read(int(fd), b)
		switch {
		case err == syscall.EINTR:
			continue
		case err == syscall.EAGAIN:
			return 0, nil
		case err != nil:
			return 0, os.NewSyscallError("read", err)
		case n == 0:
			return 0, io.EOF
		}
		return n, nil
	}
}

const unix = true
