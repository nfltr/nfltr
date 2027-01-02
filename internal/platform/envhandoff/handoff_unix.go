// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package envhandoff

import (
	"os"
	"syscall"
)

// Pipe prepares the handoff of env: the child's descriptor (to pass as
// ExtraFiles[0]) and its minimal environment. Send writes env and closes
// the node's end; call it after the child started, and Abort if it did not.
func Pipe(env []string) (child *os.File, childEnv []string, send func(), abort func(), err error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	mine, theirs := os.NewFile(uintptr(fds[0]), "env-handoff-node"), os.NewFile(uintptr(fds[1]), "env-handoff-child")
	data := encode(env)
	send = func() {
		_ = theirs.Close()
		go func() { _, _ = mine.Write(data); _ = mine.Close() }()
	}
	abort = func() { _ = theirs.Close(); _ = mine.Close() }
	return theirs, []string{FDEnv + "=3"}, send, abort, nil
}
