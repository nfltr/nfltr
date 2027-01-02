// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package sockdir_test

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/sockdir"
)

// A TMPDIR longer than sun_path (a CI target's, a node agent's) still gets
// a directory a socket binds in, private to its owner (the
// stress-race target's TMPDIR failed TestUpAgentThroughLocalRelay).
func TestMakeBindsUnderALongTMPDIR(t *testing.T) {
	long := filepath.Join(t.TempDir(), strings.Repeat("x", 120))
	if err := os.MkdirAll(long, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", long)
	d := sockdir.Make(t)
	if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%s: %v %v, want a 0700 directory", d, fi, err)
	}
	ln, err := net.Listen("unix", filepath.Join(d, "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	t.Setenv("TMPDIR", "/tmp")
	if got := sockdir.Base(); got != "/tmp" {
		t.Fatalf("Base with a short TMPDIR = %q, want it", got)
	}
}
