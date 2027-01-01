// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/p2p"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// address: true serves a tcp service under agent: under a capability
// address: end to end (declared tcp+e2ee), never in organisation mode,
// published or direct.
func TestLoadAgentServiceAddress(t *testing.T) {
	machinetest.EnrolledGuard(t)
	f, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n  clip: { tcp: 7000, address: true }\n"), Common{})
	if err != nil {
		t.Fatal(err)
	}
	if !f.Services[0].Address || f.Identity.Services[0].E2EE != agentservices.E2EEOn {
		t.Fatalf("service %+v, spec %+v", f.Services[0], f.Identity.Services[0])
	}
	for name, c := range map[string]struct{ body, key, in string }{
		"without agent": {"services:\n  clip: { tcp: 7000, address: true }\n", "tcp", "a tcp service is a service under agent:"},
		"not a bool":    {"agent: home\nservices:\n  clip: { tcp: 7000, address: maybe }\n", "address", "want true or false"},
		"plain":         {"agent: home\nservices:\n  clip: { tcp: 7000, address: true, e2ee: false }\n", "address", "end to end"},
		"http":          {"agent: home\nservices:\n  web: { http: 3000, address: true }\n", "address", "not supported"},
		"published":     {"agent: home\nservices:\n  clip: { tcp: 7000, address: true, publish: g }\n", "publish", "organisation mode"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, 0o600, c.body), Common{})
			var ce *ConfigError
			if !errors.As(err, &ce) || ce.Key != c.key || !strings.Contains(err.Error(), c.in) {
				t.Fatalf("got %v, want key %q containing %q", err, c.key, c.in)
			}
		})
	}
}

// relay_cap: is the address's daily cap on what strangers' sessions relay:
// a size, for an
// address only; unset leaves the relay's default.
func TestLoadAgentServiceRelayCap(t *testing.T) {
	machinetest.EnrolledGuard(t)
	f, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n  clip: { tcp: 7000, address: true, relay_cap: 2GiB }\n  web: { tcp: 7001, address: true }\n"), Common{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range f.Identity.Services {
		switch {
		case s.Name == "clip" && (s.RelayCap == nil || *s.RelayCap != 2<<30):
			t.Fatalf("clip's relay cap %v, want 2 GiB", s.RelayCap)
		case s.Name == "web" && s.RelayCap != nil:
			t.Fatalf("web's relay cap %v, want the relay's default (none)", *s.RelayCap)
		}
	}
	for name, c := range map[string]struct{ body, in string }{
		"not a size": {"agent: home\nservices:\n  clip: { tcp: 7000, address: true, relay_cap: lots }\n", "want a size"},
		"no address": {"agent: home\nservices:\n  clip: { tcp: 7000, relay_cap: 1GiB }\n", "address: true"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, 0o600, c.body), Common{})
			var ce *ConfigError
			if !errors.As(err, &ce) || ce.Key != "relay_cap" || !strings.Contains(err.Error(), c.in) {
				t.Fatalf("got %v, want key relay_cap containing %q", err, c.in)
			}
		})
	}
	// Without agent: the more basic refusal wins: a tcp service is a
	// service under agent: (SA1b), before relay_cap is read.
	_, err = Load(writeConfig(t, 0o600, "services:\n  clip: { tcp: 7000, address: true, relay_cap: 1GiB }\n"), Common{})
	if ce, ok := errors.AsType[*ConfigError](err); !ok || ce.Key != "tcp" || !strings.Contains(err.Error(), "under agent:") {
		t.Fatalf("relay_cap without agent: got %v, want key tcp containing \"under agent:\"", err)
	}
}

// The address and its key live in one owner-only file beside the config
// (never on argv or in the environment): a restart serves the same
// address, another relay or a new address mints another, and a file
// others can read is refused.
func TestAddressStore(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "nfltr")
	t.Setenv("NFLTR_CONFIG", filepath.Join(cfgDir, "nfltr.json"))
	l, minted, err := LoadOrMintAddress("relay.test", "home", "clip")
	if err != nil || !minted {
		t.Fatalf("mint: %v %v", minted, err)
	}
	path := AddressPath("home", "clip")
	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
			if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
				t.Fatalf("%s: %v %v, want mode %04o", p, fi.Mode(), err, want)
			}
		}
	}
	again, minted, err := LoadOrMintAddress("relay.test", "home", "clip")
	if err != nil || minted || again.Address() != l.Address() {
		t.Fatalf("restart: minted %v err %v, same address %v", minted, err, again.Address() == l.Address())
	}
	shown, err := StoredAddress("home", "clip")
	if err != nil || shown != l.Address().String() {
		t.Fatalf("stored address: %v", err)
	}
	other, minted, err := LoadOrMintAddress("other.test", "home", "clip")
	if err != nil || !minted || other.Address().Relay != "other.test" {
		t.Fatalf("another relay: minted %v err %v", minted, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadOrMintAddress("other.test", "home", "clip"); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("a readable address file: %v", err)
		}
	}
	if _, err := StoredAddress("home", "nothing"); err == nil {
		t.Fatal("an address that was never minted")
	}
}

// An address file minted before rids were bound to keys (its rid not
// RIDOf(n, key)) has no registration proof: refused with the
// --new-address message, never served (relays refuse its declaration).
func TestAddressStoreRefusesUnboundRID(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr", "nfltr.json"))
	l, _, err := LoadOrMintAddress("relay.test", "home", "clip")
	if err != nil {
		t.Fatal(err)
	}
	path := AddressPath("home", "clip")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	old := l.Address()
	old.RID[0] ^= 1 // a random rid, as before the binding
	lines := strings.Fields(string(b))
	if err := os.WriteFile(path, []byte(old.String()+"\n"+lines[1]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, err := LoadOrMintAddress("relay.test", "home", "clip"); got != nil || err == nil || !strings.Contains(err.Error(), "--new-address") {
		t.Fatalf("an unbound address: %v, %v; want the --new-address refusal", got, err)
	}
}

// browser_direct: true lets an address's browser visitors open streams on
// WebRTC data channels to this machine: the service's spec carries a p2p.BrowserDirect with the STUN
// server browser_stun names, else the agent's relay (it answers STUN on its own port).
// Off unless set; refused off an address, on udp, with no account (a
// browser's control session is relayed) and browser_stun without it.
func TestLoadAgentServiceBrowserDirect(t *testing.T) {
	machinetest.EnrolledGuard(t)
	withBrowserDirect(t)
	for body, stun := range map[string]string{
		"agent: home\nservices:\n  clip: { tcp: 7000, address: true, browser_direct: true }\n":                                   "", // the relay's address
		"agent: home\nservices:\n  clip: { tcp: 7000, address: true, browser_direct: true, browser_stun: \"stun.test:3478\" }\n": "stun.test:3478",
	} {
		f, err := Load(writeConfig(t, 0o600, body), Common{})
		if err != nil {
			t.Fatal(err)
		}
		if stun == "" {
			stun = f.Identity.Server // the relay answers STUN on its own port (relay-core core/stunserve)
		}
		bd, ok := f.Identity.Services[0].BrowserDirect.(*p2p.BrowserDirect)
		if !ok || stun == "" || bd.STUN != stun {
			t.Fatalf("%s: browser direct %#v, want STUN %q", body, f.Identity.Services[0].BrowserDirect, stun)
		}
	}
	f, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n  clip: { tcp: 7000, address: true }\n"), Common{})
	if err != nil || f.Identity.Services[0].BrowserDirect != nil {
		t.Fatalf("browser direct without browser_direct: %v %v", f, err)
	}
	for name, c := range map[string]struct{ body, key, in string }{
		"not a bool":   {"agent: home\nservices:\n  clip: { tcp: 7000, address: true, browser_direct: maybe }\n", "browser_direct", "want true or false"},
		"no address":   {"agent: home\nservices:\n  clip: { tcp: 7000, e2ee: false, browser_direct: true }\n", "browser_direct", "address: true"},
		"udp":          {"agent: home\nservices:\n  dns: { udp: 53, address: true, browser_direct: true }\n", "browser_direct", "tcp"},
		"stun alone":   {"agent: home\nservices:\n  clip: { tcp: 7000, address: true, browser_stun: \"stun.test:3478\" }\n", "browser_stun", "browser_direct"},
		"stun no port": {"agent: home\nservices:\n  clip: { tcp: 7000, address: true, browser_direct: true, browser_stun: stun.test }\n", "browser_stun", "host:port"},
		"no agent":     {"services:\n  clip: { tcp: 7000, browser_direct: true }\n", "tcp", "a tcp service is a service under agent:"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, 0o600, c.body), Common{})
			var ce *ConfigError
			if !errors.As(err, &ce) || ce.Key != c.key || !strings.Contains(err.Error(), c.in) {
				t.Fatalf("got %v, want key %q containing %q", err, c.key, c.in)
			}
		})
	}
	t.Run("no account", func(t *testing.T) {
		t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
		_, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n  clip: { tcp: 7000, address: true, browser_direct: true }\n"), Common{})
		var ce *ConfigError
		if !errors.As(err, &ce) || ce.Key != "browser_direct" || !strings.Contains(err.Error(), "account") {
			t.Fatalf("got %v, want browser_direct refused with no account", err)
		}
	})
}

// withBrowserDirect links the browser direct path as nfltr-browser does
// (cmd/nfltr/browserapp) for the test.
func withBrowserDirect(t *testing.T) {
	NewBrowserDirect = func(stun string) agent.BrowserDirect { return &p2p.BrowserDirect{STUN: stun} }
	t.Cleanup(func() { NewBrowserDirect = nil })
}

// nfltr links no WebRTC: it refuses browser_direct with a pointer to
// nfltr-browser.
func TestLoadAgentServiceBrowserDirectNeedsPlugin(t *testing.T) {
	machinetest.EnrolledGuard(t)
	_, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n  clip: { tcp: 7000, address: true, browser_direct: true }\n"), Common{})
	var ce *ConfigError
	if !errors.As(err, &ce) || ce.Key != "browser_direct" || !strings.Contains(err.Error(), "nfltr browser up") {
		t.Fatalf("got %v, want browser_direct refused with a pointer to nfltr browser", err)
	}
}

// --address-file (nfltr serve) writes the address owner-only at every
// start, replacing a file others could read, and the summary names the
// file, never the address (pubcheck 2026-11-18: --address printed it to
// stderr, so > file captured nothing, and a shell's > file is 0644).
func TestServeAddressesAddressFile(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr", "nfltr.json"))
	out := filepath.Join(t.TempDir(), "ssh.addr")
	if err := os.WriteFile(out, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the mint, then a restart
		cfg := &tunnelcli.Config{HTTPAddr: "https://relay.test", Services: make([]tunnelcli.ServiceSpec, 1)}
		var w strings.Builder
		before, _ := os.ReadFile(out)
		announce, err := serveAddresses("home", []Service{{Name: "ssh", Address: true, AddressFile: out}}, cfg, &w)
		if err != nil {
			t.Fatal(err)
		}
		// Nothing is written before the relay accepted the services (r96
		// TestToolParity: a dial with the address beat the registration).
		if b, _ := os.ReadFile(out); string(b) != string(before) || w.Len() != 0 {
			t.Fatalf("before announce: file %q, summary %q; want neither written", b, w.String())
		}
		if err := announce(); err != nil {
			t.Fatal(err)
		}
		addr, err := StoredAddress("home", "ssh")
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(out)
		if err != nil || strings.TrimSpace(string(b)) != addr {
			t.Fatalf("address file: %q %v, want the address", b, err)
		}
		if fi, _ := os.Stat(out); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Fatalf("address file mode %04o, want 0600", fi.Mode().Perm())
		}
		if strings.Contains(w.String(), addr) || !strings.Contains(w.String(), out) {
			t.Fatalf("summary %q: want the file named, never the address", w.String())
		}
	}
}
