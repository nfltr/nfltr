// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/internal/platform/svcname"
)

// Nfltr serve on a revoked machine said `this machine's account
// machine: machine "": HTTP 401: ...`, and with its relay down Go's dial
// error: each names now what happened and the command that fixes it, as
// nfltr status and nfltr pipe do.
func TestCheckOrgNameNamesTheFix(t *testing.T) {
	ctx := context.Background()
	revoked := func(context.Context, string) (string, error) {
		return "", fmt.Errorf("machine %q: HTTP %d: %s", "", 401, "a valid machine certificate required") // machinecred.Machines' refusal
	}
	if _, err := CheckOrgName(ctx, "web-1", revoked); err == nil || !strings.Contains(err.Error(), "the relay no longer accepts this machine") || !strings.Contains(err.Error(), "nfltr status shows which") {
		t.Errorf("a revoked machine: %v", err)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(nfltrtestbin.RefusedPort(t)))
	down := func(ctx context.Context, _ string) (string, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = c.Close()
		}
		return "", fmt.Errorf("Get %q: %w", "https://"+addr+"/api/v1/machines/resolve", err)
	}
	if _, err := CheckOrgName(ctx, "web-1", down); err == nil || !strings.Contains(err.Error(), "is not running") || !strings.Contains(err.Error(), "nfltr status checks it") {
		t.Errorf("the relay down: %v", err)
	}
}

// nfltr pipe NAME with its relay down names the relay and nfltr status,
// not Go's `Get "https://…": dial tcp …: connection refused`.
func TestNamesRelayDownNamesTheFix(t *testing.T) {
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(nfltrtestbin.RefusedPort(t)))
	_, err := NewNames(addr, false, "", nil, false).Target(ctx, Dest{Name: svcname.Name{Where: "box", Service: "svc"}})
	if err == nil || !strings.Contains(err.Error(), "the relay at "+addr+" is not running") || !strings.Contains(err.Error(), "nfltr status checks it") {
		t.Fatalf("resolving with the relay down: %v", err)
	}
}
