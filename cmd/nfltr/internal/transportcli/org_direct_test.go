// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/relay/client/agent"
)

// --direct (tcp-connect, a connect: mapping's direct:) is unset unless
// given (ResolveDirect then applies): alone it is on, =off relayed only;
// =public was removed.
func TestTCPConnectDirectFlag(t *testing.T) {
	for args, want := range map[string]agent.DirectMode{
		"":             agent.DirectOff,
		"--direct":     agent.DirectOn,
		"--direct=off": agent.DirectOff,
	} {
		argv := []string{"web/blob"}
		if args != "" {
			argv = append([]string{args}, argv...)
		}
		c, err := ParseTCPConnectArgs(argv, io.Discard)
		if err != nil || c.Direct != want {
			t.Errorf("%q: direct %q, %v; want %q", args, c.Direct, err, want)
		}
	}
	if _, err := ParseTCPConnectArgs([]string{"--direct=sometimes", "web/blob"}, io.Discard); err == nil {
		t.Error("--direct=sometimes parsed")
	}
	var out strings.Builder // the flag package prints the error
	if _, err := ParseTCPConnectArgs([]string{"--direct=public", "web/blob"}, &out); err == nil || !strings.Contains(out.String(), errDirectPublicText) {
		t.Errorf("--direct=public: %v, %q; want %q", err, out.String(), errDirectPublicText)
	}
}

const errDirectPublicText = `direct "public" was removed (2026-11-16): want on or off`

// ParseDirect reads on and off and refuses public with one line.
func TestParseDirect(t *testing.T) {
	for in, want := range map[string]agent.DirectMode{"on": agent.DirectOn, "true": agent.DirectOn, "off": agent.DirectOff, "false": agent.DirectOff, "": agent.DirectOff} {
		if got, err := ParseDirect(in); err != nil || got != want {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"public", " Public "} {
		if _, err := ParseDirect(in); err == nil || err.Error() != errDirectPublicText {
			t.Errorf("%q: %v; want %q", in, err, errDirectPublicText)
		}
	}
	if _, err := ParseDirect("sometimes"); err == nil || err.Error() != `direct "sometimes": want on or off` {
		t.Errorf("sometimes: %v", err)
	}
}

// writeOrgDirect points nfltr's config at a file whose org_direct is v.
func writeOrgDirect(t *testing.T, v string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nfltr.json")
	t.Setenv("NFLTR_CONFIG", path)
	if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{OrgDirect: v}); err != nil {
		t.Fatal(err)
	}
}

// The organisation default (direct is preferred): a
// setting of the session's or service's own wins, off included; unset
// takes org_direct in organisation mode, on when that is unset too; a
// plain session never goes direct; an unreadable key (public included)
// refuses.
func TestResolveDirect(t *testing.T) {
	type row struct {
		key      string
		set      bool
		own      agent.DirectMode
		org      bool
		want     agent.DirectMode
		wantFail bool
	}
	for name, r := range map[string]row{
		"unset key, unset":           {"", false, agent.DirectOff, true, agent.DirectOn, false},
		"key on, unset":              {"on", false, agent.DirectOff, true, agent.DirectOn, false},
		"key off, unset":             {"off", false, agent.DirectOff, true, agent.DirectOff, false},
		"key public, unset":          {"public", false, agent.DirectOff, true, agent.DirectOff, true},
		"key on, own off wins":       {"on", true, agent.DirectOff, true, agent.DirectOff, false},
		"key public, own on wins":    {"public", true, agent.DirectOn, true, agent.DirectOn, false},
		"key off, own on":            {"off", true, agent.DirectOn, true, agent.DirectOn, false},
		"unset key, own off":         {"", true, agent.DirectOff, true, agent.DirectOff, false},
		"key on, plain session":      {"on", false, agent.DirectOff, false, agent.DirectOff, false},
		"unset key, plain session":   {"", false, agent.DirectOff, false, agent.DirectOff, false},
		"key unreadable, unset":      {"sometimes", false, agent.DirectOff, true, agent.DirectOff, true},
		"key unreadable, own wins":   {"sometimes", true, agent.DirectOn, true, agent.DirectOn, false},
		"key unreadable, plain kept": {"sometimes", false, agent.DirectOff, false, agent.DirectOff, false},
	} {
		writeOrgDirect(t, r.key)
		got, err := ResolveDirect(r.set, r.own, r.org)
		if (err != nil) != r.wantFail || got != r.want {
			t.Errorf("%s: %q, %v; want %q, fail %v", name, got, err, r.want, r.wantFail)
		}
	}
}

// --direct given, off included, is the session's own setting; absent is
// not (org_direct then applies).
func TestTCPConnectDirectSet(t *testing.T) {
	for args, want := range map[string]bool{"": false, "--direct": true, "--direct=off": true} {
		argv := []string{"web/blob"}
		if args != "" {
			argv = append([]string{args}, argv...)
		}
		c, err := ParseTCPConnectArgs(argv, io.Discard)
		if err != nil || c.DirectSet != want {
			t.Errorf("%q: set %v, %v; want %v", args, c.DirectSet, err, want)
		}
	}
}

// TestDialConfigOneRelayAddress: the relay serves gRPC and HTTP on one
// port, so the dial's relay address is its QAD address too: NFLTR_SERVER
// names no second address.
func TestDialConfigOneRelayAddress(t *testing.T) {
	//serial: sets NFLTR_SERVER (t.Setenv)
	t.Setenv("NFLTR_SERVER", "relay:8443")
	if c := DialConfig("relay:8444", true, "", nil, nil); c.Relay != "relay:8444" || c.AgentRelay != "" {
		t.Fatalf("Relay, AgentRelay = %q, %q; want relay:8444 and empty (nfnet uses Relay)", c.Relay, c.AgentRelay)
	}
}

// TestAddressDirect: an nf1 address dial takes a direct path unless it
// says off (direct always preferred); the relay is the
// fallback where the address is served with an account.
func TestAddressDirect(t *testing.T) {
	for _, tc := range []struct {
		set  bool
		m    agent.DirectMode
		want agent.DirectMode
	}{
		{false, agent.DirectOff, agent.DirectOn},
		{true, agent.DirectOn, agent.DirectOn},
		{true, agent.DirectOff, agent.DirectOff},
	} {
		if got := AddressDirect(tc.set, tc.m); got != tc.want {
			t.Errorf("AddressDirect(%v, %q) = %q, want %q", tc.set, tc.m, got, tc.want)
		}
	}
}
