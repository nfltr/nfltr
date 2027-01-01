// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
)

// TestAddressDialConfigCarriesNoCredential: a capability address's dial
// config is the relay's TLS alone, also on a machine enrolled at that
// relay, whose account dial presents its certificate.
func TestAddressDialConfigCarriesNoCredential(t *testing.T) {
	//serial: sets NFLTR_CONFIG (t.Setenv) and the process's credential cache
	machinetest.Enrolled(t, "127.0.0.1")
	if cfg := DialConfig("127.0.0.1:1", true, "", nil, nil); cfg.ClientCert == nil {
		t.Fatal("the account dial presents no machine certificate: the fixture is not enrolled")
	}
	cfg := AddressDialConfig("127.0.0.1:1", true, "")
	if cfg.ClientCert != nil || cfg.Token != "" || cfg.Org != nil {
		t.Fatalf("address dial config: certificate %v, token %q, org %v: want no credential", cfg.ClientCert != nil, cfg.Token, cfg.Org)
	}
	if cfg.RelayTLS == nil || cfg.Relay != "127.0.0.1:1" || cfg.Plaintext {
		t.Fatalf("address dial config: relay %q, TLS %v, plaintext %v: want the relay over TLS", cfg.Relay, cfg.RelayTLS != nil, cfg.Plaintext)
	}
}

// BenchmarkAddressDialConfig is the address dial's config in a fresh
// process (no credential cached) on an enrolled machine: "account" is
// what it cost when it went through DialConfig (the machine credential
// read, then dropped), "address" what it costs now.
func BenchmarkAddressDialConfig(b *testing.B) {
	machinetest.Enrolled(b, "127.0.0.1")
	b.Run("account", func(b *testing.B) {
		for b.Loop() {
			machinecli.Forget()
			_ = DialConfig("127.0.0.1:1", true, "", nil, nil)
		}
	})
	b.Run("address", func(b *testing.B) {
		for b.Loop() {
			machinecli.Forget()
			_ = AddressDialConfig("127.0.0.1:1", true, "")
		}
	})
}
