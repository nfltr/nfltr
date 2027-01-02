// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package envhandoff passes a child its complete environment over an
// inherited socket instead of exec's environ. A launch wrapper that stays
// the child's parent (unshare for --agent-pid-namespace) is a stock, dumpable
// binary whose /proc/<pid>/environ any process of the same uid reads; the
// child, non-dumpable, restores its environment from the descriptor at start
// and the wrapper never holds a secret. A socket, not a pipe: a pipe end
// could be reopened through the wrapper's /proc/<pid>/fd, a socket cannot.
package envhandoff

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// FDEnv names the variable that tells a process its environment waits on
// that descriptor; the child's only exec environment entry. Not a secret.
const FDEnv = "NFLTR_ENV_FD"

// ChildFD is the descriptor number the child inherits (first ExtraFiles).
const ChildFD = 3

func encode(env []string) []byte {
	return []byte(strings.Join(env, "\x00"))
}

// Restore replaces this process's environment with the one handed over on
// $NFLTR_ENV_FD. It does nothing when the variable is unset; a set variable
// whose descriptor cannot be read is an error and the caller must exit.
func Restore() error {
	v, ok := os.LookupEnv(FDEnv)
	if !ok {
		return nil
	}
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return fmt.Errorf("%s=%q is not a descriptor number", FDEnv, v)
	}
	f := os.NewFile(uintptr(fd), "env-handoff")
	if f == nil {
		return errors.New("env handoff: bad descriptor")
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("env handoff: %w", err)
	}
	if len(data) == 0 {
		return errors.New("env handoff: empty")
	}
	os.Clearenv()
	for _, kv := range bytes.Split(data, []byte{0}) {
		k, val, found := strings.Cut(string(kv), "=")
		if !found || k == "" {
			continue
		}
		if err := os.Setenv(k, val); err != nil {
			return err
		}
	}
	return nil
}
