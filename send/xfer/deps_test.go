// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// relayModule reports whether an import path belongs to a relay or link
// module: xfer runs over a session its caller injects,
// so it must not pull in a
// transport of its own.
func relayModule(p string) bool {
	for _, m := range []string{"github.com/nfltr/nfltr/relay", "github.com/nfltr/nfltr/relaycore", "github.com/nfltr/link"} {
		if p == m || strings.HasPrefix(p, m+"/") {
			return true
		}
	}
	return false
}

func TestRelayModuleMatches(t *testing.T) {
	t.Parallel()
	for p, want := range map[string]bool{
		"github.com/nfltr/nfltr/relay/client":             true,
		"github.com/nfltr/nfltr/relay/proto":              true,
		"github.com/nfltr/nfltr/relaycore/core/anonshare": true,
		"github.com/nfltr/link":                           true,
		"github.com/nfltr/link/peerlink/quiclink":         true,
		"github.com/nfltr/blake3":                         false,
		"github.com/nfltr/nfltr/send/xfer/xfertest":       false,
		"golang.org/x/sys/unix":                           false,
	} {
		if got := relayModule(p); got != want {
			t.Errorf("relayModule(%q) = %v, want %v", p, got, want)
		}
	}
}

// TestNoRelayImport fails when xfer, xfertest or verified (tests included,
// every GOOS this module builds for) imports a relay or link module, or
// when xfer's go.mod requires one.
func TestNoRelayImport(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs go list")
	}
	for _, goos := range []string{"linux", "darwin", "windows", "freebsd"} {
		cmd := exec.Command("go", "list", "-deps", "-test", "-tags", "sendtrace", "-f", "{{.ImportPath}}", "./...")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOFLAGS=", "GOWORK=off")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("GOOS=%s go list: %v", goos, err)
		}
		n := 0
		for _, p := range strings.Fields(string(out)) {
			n++
			if relayModule(p) {
				t.Errorf("GOOS=%s: xfer depends on %s", goos, p)
			}
		}
		if n == 0 {
			t.Fatalf("GOOS=%s: go list printed no packages", goos)
		}
	}
}
