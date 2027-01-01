// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relayname

import "testing"

// The one rule of a relay's name, every form of it.
func TestPublic(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		host, want string
		public     bool
	}{
		{"relay.example.com", "relay.example.com", true},
		{"Relay.EXAMPLE.com", "relay.example.com", true},
		{"relay.example.com.", "relay.example.com", true},
		{"relay.example.com:8444", "relay.example.com", true},
		{"Relay.Example.com.:443", "relay.example.com", true},
		{"bücher.example", "xn--bcher-kva.example", true},
		{"xn--bcher-kva.example", "xn--bcher-kva.example", true},
		{"203.0.113.7:8444", "203.0.113.7", true},
		{"[2001:DB8:0:0::7]:8444", "2001:db8::7", true},
		{"2001:db8::7", "2001:db8::7", true},
		{"::ffff:203.0.113.7", "203.0.113.7", true},
		// names and addresses that relays on two networks can both have
		{"localhost:8444", "localhost", false},
		{"relay", "relay", false},
		{"relay.lan", "relay.lan", false},
		{"relay.local", "relay.local", false},
		{"RELAY.internal.", "relay.internal", false},
		{"nas.home.arpa", "nas.home.arpa", false},
		{"127.0.0.1:8444", "127.0.0.1", false},
		{"[::1]:8444", "::1", false},
		{"::ffff:10.0.0.1", "10.0.0.1", false},
		{"192.168.1.10", "192.168.1.10", false},
		{"100.100.1.1", "100.100.1.1", false},
		{"fd00::1", "fd00::1", false},
		{"fe80::1%en0", "fe80::1%en0", false},
		{"0.0.0.0", "0.0.0.0", false},
		{"127.1", "127.1", false},
		{"", "", false},
		{"*.example.com", "", false}, // a wildcard names no relay
		{"a\x00b.example.com", "", false},
	} {
		got, public := Public(c.host)
		if got != c.want || public != c.public {
			t.Errorf("Public(%q) = %q, %v, want %q, %v", c.host, got, public, c.want, c.public)
		}
	}
}

// The messages are a wire contract between every nfltr and every relay:
// changing one breaks each released pair.
func TestMessagesGolden(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ got, want string }{
		{string(BindMessage("r.example.com", "o-a", "b")), "nfltr-relay-org-bind-v2\x00r.example.com\x00o-a\x00b"},
		{string(LinkMessage("r.example.com", "o-a", "m-b")), "nfltr-relay-person-link-v2\x00r.example.com\x00o-a\x00m-b"},
		{OfCertificate(nil), "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
	} {
		if c.got != c.want {
			t.Errorf("%q, want %q", c.got, c.want)
		}
	}
}
