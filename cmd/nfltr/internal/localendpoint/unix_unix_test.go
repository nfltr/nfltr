// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package localendpoint

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/sockdir"
)

// dirOfLen makes a private directory whose path is exactly n bytes.
func dirOfLen(t *testing.T, n int) string {
	base := sockdir.Make(t)
	d := filepath.Join(base, strings.Repeat("d", n-len(base)-1))
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

// A unix: path at the limit binds; one byte over is refused up front with
// ErrUnixPathTooLong, naming the limit and the length, not a bare "bind: invalid
// argument" from the temporary subdirectory's longer path.
func TestUnixSocketPathLimit(t *testing.T) {
	limit := 104 - 1 // sun_path, NUL terminated
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		limit = 108 - 1
	}
	if maxUnixPath != limit {
		t.Fatalf("maxUnixPath %d, want %d", maxUnixPath, limit)
	}

	dir := dirOfLen(t, limit-unixBindOverhead)
	ln, err := Listen("unix:" + filepath.Join(dir, "s"))
	if err != nil {
		t.Fatalf("directory at the limit: %v", err)
	}
	_ = ln.Close()

	long := filepath.Join(sockdir.Make(t), strings.Repeat("p", limit))
	for _, c := range []struct {
		path  string
		bytes int
	}{
		{filepath.Join(dirOfLen(t, limit-unixBindOverhead+1), "s"), limit + 1},
		{long, len(long)},
	} {
		_, err := Listen("unix:" + c.path)
		if !errors.Is(err, ErrUnixPathTooLong) {
			t.Fatalf("%s: %v, want ErrUnixPathTooLong", c.path, err)
		}
		for _, want := range []string{c.path, fmt.Sprintf("takes %d bytes", c.bytes), fmt.Sprintf("limit is %d", limit)} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not name %q", err, want)
			}
		}
	}
}
