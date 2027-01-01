// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package browserapp

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
	"github.com/nfltr/nfltr/relay/client/machinecert/machinecerttest"
	"github.com/nfltr/nfltr/relay/client/p2p"
)

func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }

// nfltr-browser links the browser direct path nfltr refuses: up's config
// with browser_direct loads into a p2p.BrowserDirect with its STUN server.
func TestBrowserUpLoadsBrowserDirect(t *testing.T) {
	dir := t.TempDir() // an account: a machine certificate for the relay
	machinecerttest.Save(t, dir, "relay.test")
	t.Setenv("NFLTR_CONFIG", filepath.Join(dir, "nfltr.json"))
	upcli.NewBrowserDirect = nil
	Main([]string{"version"}, "test")
	t.Cleanup(func() { upcli.NewBrowserDirect = nil })
	if upcli.NewBrowserDirect == nil {
		t.Fatal("Main did not link the browser direct path")
	}
	f, err := upcli.Parse([]byte("agent: home\nservices:\n  clip: { tcp: 7000, address: true, browser_direct: true, browser_stun: \"stun.test:3478\" }\n"), "test", upcli.Common{Server: "relay.test:443"})
	if err != nil {
		t.Fatal(err)
	}
	if bd, ok := f.Identity.Services[0].BrowserDirect.(*p2p.BrowserDirect); !ok || bd.STUN != "stun.test:3478" {
		t.Fatalf("browser direct %#v", f.Identity.Services[0].BrowserDirect)
	}
}

func TestRunDispatch(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, "v9", &out, &errb); code != 0 || !strings.Contains(out.String(), "nfltr-browser v9") {
		t.Fatalf("version: %d %q", code, out.String())
	}
	if code := run([]string{"orch"}, "v9", &out, &errb); code != 2 || !strings.Contains(errb.String(), "unknown command") {
		t.Fatalf("unknown: %d %q", code, errb.String())
	}
	if code := run(nil, "v9", &out, &errb); code != 2 {
		t.Fatalf("no args: %d", code)
	}
}
