// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"bytes"

	"golang.org/x/sys/unix"
)

// procExe is the path pid was executed from: the first string after argc
// in kern.procargs2 (the path given to execve, which a shell resolves on
// PATH; ps's comm is argv[0]).
func procExe(pid int) string {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 5 {
		return ""
	}
	b = b[4:]
	if i := bytes.IndexByte(b, 0); i > 0 {
		return string(b[:i])
	}
	return ""
}
