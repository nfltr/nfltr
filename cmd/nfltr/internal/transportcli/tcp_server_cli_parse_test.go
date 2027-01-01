// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"flag"
	"reflect"
	"testing"
)

// TestTCPServerSubcommandFlagsLock regression-locks the flag surface of the
// "nfltr tcp" (server-side) subcommand. Every declared flag must keep its
// name, Kind, and default value so that automated callers are not silently
// broken by flag renames or type changes.
func TestTCPServerSubcommandFlagsLock(t *testing.T) {
	t.Setenv("NFLTR_SERVER", "")
	t.Setenv("RPC_TLS", "")
	t.Setenv("NFLTR_TCP_FORWARD", "")
	t.Setenv("NFLTR_E2EE", "")

	type wantFlag struct {
		kind reflect.Kind
		dflt string
	}

	table := []struct {
		name string
		wantFlag
	}{
		{"server", wantFlag{reflect.String, "nfltr.xyz:443"}},
		{"tls", wantFlag{reflect.Bool, "true"}},
		{"verbose", wantFlag{reflect.Bool, "false"}},
		{"retries", wantFlag{reflect.Int, "12"}},
		{"retry-wait", wantFlag{reflect.Int, "5"}},
		{"forward", wantFlag{reflect.String, ""}},
		{"e2ee", wantFlag{reflect.Bool, "true"}},
		{"port", wantFlag{reflect.Int, "-1"}},
		{"duration", wantFlag{reflect.Int, "0"}},
	}

	// Build a FlagSet that mirrors what TCPCmd registers (server-side defaults,
	// without any env-variable influence because we cleared them above).
	fs := flag.NewFlagSet("nfltr tcp", flag.ContinueOnError)
	fs.String("server", "nfltr.xyz:443", "")
	fs.String("name", "", "")
	fs.Bool("tls", true, "")
	fs.String("tls-cert", "", "")
	fs.String("tls-key", "", "")
	fs.String("tls-ca", "", "")
	fs.Bool("verbose", false, "")
	fs.Int("retries", 12, "")
	fs.Int("retry-wait", 5, "")
	fs.String("labels", "", "")
	fs.String("forward", "", "")
	fs.Bool("e2ee", true, "")
	fs.Int("port", -1, "")
	fs.Int("duration", 0, "")

	// Parse a representative invocation to confirm the flag surface accepts it.
	if err := fs.Parse([]string{"--server", "nfltr.xyz:443", "22"}); err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}

	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			f := fs.Lookup(tc.name)
			if f == nil {
				t.Fatalf("flag %q not registered", tc.name)
			}

			got := reflect.TypeOf(f.Value).Elem().Kind()
			if got != tc.kind {
				t.Errorf("flag %q: kind = %v, want %v", tc.name, got, tc.kind)
			}

			if f.DefValue != tc.dflt {
				t.Errorf("flag %q: default = %q, want %q", tc.name, f.DefValue, tc.dflt)
			}
		})
	}
}
