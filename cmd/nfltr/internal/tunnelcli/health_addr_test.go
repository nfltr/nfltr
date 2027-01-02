// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// http's (and share's) health server listens on loopback, on a port of its
// own: on :29501 a second agent logged "health server error: ... address
// already in use", and every interface was open (a firewall prompt on a
// Mac).
func TestHealthServerIsLoopbackOnAPortOfItsOwn(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))
	t.Setenv("HEALTH_ADDR", "")
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(cliutil.TokenFileEnv, token)
	c, err := ParseHTTPArgs([]string{"8080"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.HealthAddr != DefaultHealthAddr || DefaultHealthAddr != "127.0.0.1:0" {
		t.Fatalf("health address %q (default %q), want 127.0.0.1:0", c.HealthAddr, DefaultHealthAddr)
	}
	var healthy atomic.Bool
	a, addrA := startHealthServer(c.HealthAddr, &healthy)
	defer a.Close() //nolint:errcheck
	b, addrB := startHealthServer(c.HealthAddr, &healthy)
	defer b.Close() //nolint:errcheck
	for _, addr := range []string{addrA, addrB} {
		if host, _, err := net.SplitHostPort(addr); err != nil || host != "127.0.0.1" {
			t.Fatalf("health server on %q, want 127.0.0.1", addr)
		}
	}
	if addrA == addrB {
		t.Fatalf("two health servers on one address %s", addrA)
	}
}
