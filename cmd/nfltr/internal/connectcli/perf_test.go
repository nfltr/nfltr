// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/perfcli"
	"github.com/nfltr/nfltr/internal/platform/proxyurl"
)

// perf's shared-relay signal: the hosted relay, by any of its names.
func TestPerfSharedRelay(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]bool{
		"nfltr.xyz:443": true, "relay.nfltr.xyz:443": true, "NFLTR.XYZ.:443": true, "nfltr.xyz": true,
		"127.0.0.1:8443": false, "relay.example:443": false, "notnfltr.xyz:443": false,
	} {
		if got := proxyurl.IsHostedRelay(addr); got != want {
			t.Errorf("IsHostedRelay(%q) = %t, want %t", addr, got, want)
		}
	}
}

// Bad perf flags are usage errors (exit 1) before anything connects.
func TestPerfFlags(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"lab/perf", "--time", "0s"},
		{"lab/perf", "--time", "61s"},
		{"lab/perf", "--parallel", "0"},
		{"lab/perf", "--parallel", "16"},
		{"lab/perf", "--relayed", "--direct"},
		{"lab/perf", "--nope"},
	} {
		if code := PerfCmd(args); code != 1 {
			t.Errorf("perf %v: exit %d, want 1", args, code)
		}
	}
}

// A relayed run against a shared relay measures the idle probe only and
// reports bulk refused (the client-side check; the relay has its own refusal).
func TestPerfSharedRelayedRefusesBulk(t *testing.T) {
	t.Parallel()
	o := perfOptions{Time: time.Second, Parallel: 1, Shared: true,
		relay:       "nfltr.xyz:443",
		Events:      &Events{W: &bytes.Buffer{}, Format: FormatJSON},
		OpenTimeout: 50 * time.Second}
	rep, err := runPerfWith(t.Context(), o, loopbackSinkOpener(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rep.Bulk, "refused: ") || rep.Bytes != 0 || rep.RTTIdle.N != perfIdlePings || rep.RTTLoad.N != 0 {
		t.Fatalf("shared relayed run: %+v", rep)
	}
	if rep.RelayBytes > 64<<10 {
		t.Fatalf("relay bytes %d over the 64 KiB probe", rep.RelayBytes)
	}
}

// A run on a private relay uploads on every session and pings under load.
func TestPerfPrivateRelayedRunsBulk(t *testing.T) {
	t.Parallel()
	o := perfOptions{Time: 300 * time.Millisecond, Parallel: 3,
		Events:      &Events{W: &bytes.Buffer{}, Format: FormatJSON},
		OpenTimeout: 50 * time.Second}
	rep, err := runPerfWith(t.Context(), o, loopbackSinkOpener(t))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Bulk != "ok" || rep.Bytes <= 0 || rep.Path != "relayed" || rep.RTTLoad.N == 0 || rep.MbitPerS <= 0 || rep.RelayBytes != rep.BytesTotal || rep.BytesTotal < rep.Bytes {
		t.Fatalf("private relayed run: %+v", rep)
	}
}

// loopbackSinkOpener opens loopback sessions to a perf sink, standing in
// for the relay.
func loopbackSinkOpener(t *testing.T) opener {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = new(perfcli.Sink).Serve(ln) }()
	return func(ctx context.Context) (perfcli.Conn, *perfcli.PathLog, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			return nil, nil, err
		}
		return c.(*net.TCPConn), perfcli.NewPathLog(), nil
	}
}
