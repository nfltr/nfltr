// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecred

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/machinecert/machinecerttest"
)

// A machine enrolled by a client whose default relay was grpc.nfltr.xyz:443
// keeps relay_host "grpc.nfltr.xyz"; the relay now serves its agent link on
// nfltr.xyz:443. Its certificate is still the one that dial presents, and
// machine.json is rewritten to the relay's name. Any other relay_host is
// left as it is.
func TestOldDefaultRelayHostIsTheRelaysOneName(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		saved, server, want string
		used                bool
	}{
		{"grpc.nfltr.xyz", "nfltr.xyz:443", "nfltr.xyz", true},
		{"grpc.nfltr.xyz:443", "nfltr.xyz:443", "nfltr.xyz:443", true},
		{"relay.example.org", "nfltr.xyz:443", "relay.example.org", false},
		{"grpc.relay.example.org", "relay.example.org:443", "grpc.relay.example.org", false},
	} {
		dir := t.TempDir()
		machinecerttest.Save(t, dir, c.saved)
		if got := For(dir, c.server, true, false) != nil; got != c.used {
			t.Errorf("relay_host %q: certificate used dialing %s = %v, want %v", c.saved, c.server, got, c.used)
		}
		b, err := os.ReadFile(machinecert.CertPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		var s struct {
			RelayHost string `json:"relay_host"`
		}
		if err := json.Unmarshal(b, &s); err != nil {
			t.Fatal(err)
		}
		if s.RelayHost != c.want {
			t.Errorf("relay_host %q: machine.json says %q after the dial, want %q", c.saved, s.RelayHost, c.want)
		}
	}
}
