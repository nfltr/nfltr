// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestNativeBuildHasDirectAndCLI: the native build links the direct path and
// the CLI, which a browser build leaves out (anoncli.go and qr.go are !js).
func TestNativeBuildHasDirectAndCLI(t *testing.T) {
	t.Parallel()
	native := deps(t, nil, "./cmd/nfltr/internal/anoncli")
	for _, want := range []string{"github.com/nfltr/quic-go", "github.com/nfltr/nfltr/relay/client/agent", "github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"} {
		if !slices.Contains(native, want) {
			t.Errorf("the native build lost %s (the direct path or the CLI)", want)
		}
	}
}

// deps is go list -deps of pkg (from the module root) under env; it stats
// every listed Go file so an import added anywhere reruns a cached test.
func deps(t *testing.T, env []string, pkg string) []string {
	t.Helper()
	root := filepath.Join("..", "..", "..", "..")
	cmd := exec.Command("go", "list", "-mod=vendor", "-deps", "-f", `{{.ImportPath}} {{.Dir}} {{join .GoFiles " "}}`, pkg)
	cmd.Dir, cmd.Env = root, append(os.Environ(), env...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
	}
	var ds []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		ds = append(ds, f[0])
		for _, name := range f[min(2, len(f)):] {
			_, _ = os.Stat(filepath.Join(f[1], name))
		}
	}
	return ds
}
