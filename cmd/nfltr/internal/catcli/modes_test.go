// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/p2p"
)

// --exec and --recv are refused without --e2ee or --address (never plain,
// mutant exec-plain), and the modes exclude each other.
func TestServeRefusesUnsafeModes(t *testing.T) {
	//serial: sets NFLTR_CONFIG (t.Setenv), which the serve flags and machinecli's cached credential read; and links the browser direct path (upcli.NewBrowserDirect)
	dir := t.TempDir()
	machinetest.EnrolledGuard(t) // so only the mode check refuses
	withBrowserDirect(t)
	for _, args := range [][]string{
		{"clip", "--exec", "--", "pbcopy"},
		{"inbox", "--recv", dir},
		{"clip", "--exec", "--e2ee"},
		{"clip", "--e2ee", "--", "pbcopy"},
		{"inbox", "--recv", filepath.Join(dir, "missing"), "--e2ee"},
		{"inbox", "--recv", dir, "--perf", "--e2ee"},
		{"perf", "--perf", "--once"},
		{"perf", "--perf", "--forward", "localhost:1"},
		{"clip", "--address", "--e2ee"},
		{"clip", "--address", "--publish", "ops"},
		{"clip", "--address", "--ssh"},
		{"clip", "--new-address", "--forward", "localhost:1"},
		{"clip", "--address-file", filepath.Join(dir, "a"), "--forward", "localhost:1"},
		{"db", "--address", "--forward", "localhost:1", "--direct", "public"},
		{"db", "--forward", "localhost:1", "--browser-direct"},
		{"db", "--udp", "--forward", "localhost:1", "--address", "--browser-direct"},
		{"db", "--address", "--forward", "localhost:1", "--browser-stun", "stun.test:3478"},
		{"db", "--address", "--forward", "localhost:1", "--browser-direct", "--browser-stun", "stun.test"},
	} {
		code := serveLoadCode(t, args)
		if code != 1 {
			t.Errorf("serve %q: exit %d, want 1", args, code)
		}
	}
	// A plain service loads in this environment: the refusals above are
	// the mode checks, not a missing key.
	if code := serveLoadCode(t, []string{"clip", "--forward", "localhost:1"}); code >= 0 {
		t.Fatalf("serve --forward: exit %d, want a loaded file", code)
	}
	// An address is an allow of its own: --exec and --recv load with it,
	// and so do --perf and --direct.
	for _, args := range [][]string{{"clip", "--address", "--exec", "--", "pbcopy"}, {"inbox", "--address", "--recv", dir}, {"db", "--address", "--forward", "localhost:1"},
		{"perf", "--address", "--perf", "--direct", "off"}, {"db", "--address", "--forward", "localhost:1", "--direct", "on"},
		{"db", "--address", "--forward", "localhost:1", "--browser-direct", "--browser-stun", "stun.test:3478"},
		{"ssh", "--address", "--forward", "localhost:22", "--address-file", filepath.Join(dir, "ssh.addr")}} {
		if code := serveLoadCode(t, args); code >= 0 {
			t.Errorf("serve %q: exit %d, want a loaded file", args, code)
		}
	}
}

func serveLoadCode(t *testing.T, args []string) int {
	t.Helper()
	{
		var v serveFlags
		fs := serveFlagSet(&v)
		fs.SetOutput(io.Discard)
		a := args
		if i := slices.Index(a, "--"); i >= 0 {
			a, v.execArgv = a[:i], a[i+1:]
		}
		if err := fs.Parse(a[1:]); err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		_, code := v.load(context.Background(), func() {}, []string{a[0]}, map[string]bool{})
		return code
	}
}

// --browser-direct and --browser-stun are nfltr up's browser_direct and
// browser_stun: the
// service's spec carries the browser direct path and its STUN server.
func TestServeBrowserDirect(t *testing.T) {
	//serial: sets NFLTR_CONFIG (t.Setenv), which the serve flags and machinecli's cached credential read; and links the browser direct path (upcli.NewBrowserDirect)
	machinetest.EnrolledGuard(t)
	withBrowserDirect(t)
	var v serveFlags
	fs := serveFlagSet(&v)
	if err := fs.Parse([]string{"--address", "--forward", "localhost:1", "--browser-direct", "--browser-stun", "stun.test:3478"}); err != nil {
		t.Fatal(err)
	}
	f, code := v.load(context.Background(), func() {}, []string{"db"}, map[string]bool{})
	if code >= 0 {
		t.Fatalf("exit %d", code)
	}
	if bd, ok := f.Identity.Services[0].BrowserDirect.(*p2p.BrowserDirect); !ok || bd.STUN != "stun.test:3478" {
		t.Fatalf("browser direct %#v", f.Identity.Services[0].BrowserDirect)
	}
}

// withBrowserDirect links the browser direct path as nfltr-browser does
// (cmd/nfltr/browserapp) for the test.
func withBrowserDirect(t *testing.T) {
	upcli.NewBrowserDirect = func(stun string) agent.BrowserDirect { return &p2p.BrowserDirect{STUN: stun} }
	t.Cleanup(func() { upcli.NewBrowserDirect = nil })
}

// nfltr serve --browser-direct, with no WebRTC linked, is refused
// before anything is served (nfltr browser serve serves it).
func TestServeBrowserDirectNeedsPlugin(t *testing.T) {
	//serial: sets NFLTR_CONFIG (t.Setenv), which the serve flags and machinecli's cached credential read
	machinetest.EnrolledGuard(t)
	if code := serveLoadCode(t, []string{"db", "--address", "--forward", "localhost:1", "--browser-direct"}); code < 0 {
		t.Fatal("--browser-direct loaded with no browser direct path linked")
	}
}

// With no --agent the agent is this machine's name in its account (its
// certificate for the relay), as --agent's help says, not the hostname
// (pubcheck 2026-11-18: a container's hostname, which no client knows);
// with no certificate for the relay it stays the derived name.
func TestServeDefaultAgentIsTheMachineName(t *testing.T) {
	//serial: sets NFLTR_CONFIG (t.Setenv), which the serve flags and machinecli's cached credential read
	machinetest.EnrolledGuard(t) // name box1
	server := os.Getenv("NFLTR_SERVER")
	if got := defaultAgent(server, true, false); got != "box1" {
		t.Fatalf("default agent %q, want the machine's name box1", got)
	}
	if got, want := defaultAgent("other.relay.test:443", true, false), strings.ToLower(cliutil.DefaultAgentID()); got != want {
		t.Fatalf("default agent for another relay %q, want the derived %q", got, want)
	}
}

// --relay-cap is nfltr up's relay_cap:
// the address's daily cap on what the relay carries for clients outside
// this account; refused without --address.
func TestServeRelayCap(t *testing.T) {
	//serial: sets NFLTR_CONFIG (t.Setenv), which the serve flags and machinecli's cached credential read
	machinetest.EnrolledGuard(t)
	var v serveFlags
	fs := serveFlagSet(&v)
	if err := fs.Parse([]string{"--address", "--forward", "localhost:1", "--relay-cap", "1GiB"}); err != nil {
		t.Fatal(err)
	}
	f, code := v.load(context.Background(), func() {}, []string{"db"}, map[string]bool{})
	if code >= 0 {
		t.Fatalf("exit %d", code)
	}
	if c := f.Identity.Services[0].RelayCap; c == nil || *c != 1<<30 {
		t.Fatalf("relay cap %v, want 1 GiB", c)
	}
	if code := serveLoadCode(t, []string{"db", "--forward", "localhost:1", "--relay-cap", "1GiB"}); code < 0 {
		t.Fatal("--relay-cap loaded without --address")
	}
}
