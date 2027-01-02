// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package sockdir picks where a unix socket may be bound: sun_path holds
// 104 bytes on macOS and 108 on Linux, and a CI target's or a node agent's
// TMPDIR can be longer than that by itself. Every test that binds a socket
// takes its directory from Make; product code that binds below the temp
// directory starts from Base.
package sockdir

import "os"

// MaxBase is the longest temp directory Base keeps: sockets below it (a
// directory of MkdirTemp and a socket name) still fit sun_path.
const MaxBase = 64

// Base is TMPDIR when it is at most MaxBase bytes (or on Windows), else /tmp.
func Base() string {
	if base := os.TempDir(); len(base) <= MaxBase || os.PathSeparator == '\\' {
		return base
	}
	return "/tmp"
}

// TB is the part of testing.TB Make uses (this package links no testing).
type TB interface {
	Helper()
	Fatal(args ...any)
	Cleanup(func())
}

// Make is a new private (0700) directory under Base for a test's sockets,
// removed when the test ends.
func Make(t TB) string {
	t.Helper()
	d, err := os.MkdirTemp(Base(), "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	if err := os.Chmod(d, 0o700); err != nil { // #nosec G302 -- a directory: owner only, rwx // nosemgrep: incorrect-default-permission -- same reason
		t.Fatal(err)
	}
	return d
}
