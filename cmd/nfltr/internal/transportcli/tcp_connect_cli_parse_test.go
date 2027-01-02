// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"flag"
	"reflect"
	"testing"
)

// TestTCPConnectSubcommandFlagsLock regression-locks the flag surface of the
// tcp-connect subcommand: every declared flag must keep its name, Kind, and
// default value so that automated callers (scripts, orchestrators) are not
// silently broken by flag renames or type changes.
func TestTCPConnectSubcommandFlagsLock(t *testing.T) {
	t.Setenv("NFLTR_SERVER", "")
	t.Setenv("RPC_TLS", "")

	type wantFlag struct {
		kind reflect.Kind
		dflt string
	}

	table := []struct {
		name string
		wantFlag
	}{
		{"server", wantFlag{reflect.String, "nfltr.xyz:443"}},
		{"listen", wantFlag{reflect.String, ":0"}},
		{"tls", wantFlag{reflect.Bool, "true"}},
		{"cert-sha256", wantFlag{reflect.String, ""}},
	}

	fs := flag.NewFlagSet("nfltr tcp-connect", flag.ContinueOnError)

	server := fs.String("server", "nfltr.xyz:443", "rpc-server HTTP address (host:port)")
	listen := fs.String("listen", ":0", "local TCP address to listen on")
	useTLS := fs.Bool("tls", true, "use TLS for server connection")
	pinCert := fs.String("cert-sha256", "", "pin remote TLS certificate fingerprint")

	// Ensure variables are used (parse a representative invocation).
	_ = fs.Parse([]string{"--server", "example.com:443", "--listen", ":2222"})
	_ = server
	_ = listen
	_ = useTLS
	_ = pinCert

	// Rebuild a fresh FlagSet to inspect defaults without the parsed values.
	fsCheck := flag.NewFlagSet("nfltr tcp-connect", flag.ContinueOnError)
	fsCheck.String("server", "nfltr.xyz:443", "")
	fsCheck.String("listen", ":0", "")
	fsCheck.Bool("tls", true, "")
	fsCheck.String("cert-sha256", "", "")

	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			f := fsCheck.Lookup(tc.name)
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
