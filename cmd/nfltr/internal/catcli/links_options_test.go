// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"testing"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// A link goes direct where the two can, to a browser page too, through the
// STUN server of the machine's own relay.
func TestLinkOptions(t *testing.T) {
	//serial: LinkBrowserDirect is the process's
	old := LinkBrowserDirect
	t.Cleanup(func() { LinkBrowserDirect = old })
	LinkBrowserDirect = nil
	if o := linkOptions(nil, "relay.example.net", 7); o.Direct != nfnet.DirectOn || o.BrowserDirect != nil || o.RelayCap == nil || *o.RelayCap != 7 {
		t.Fatalf("options %+v", o)
	}
	asked := ""
	LinkBrowserDirect = func(stun string) agent.BrowserDirect { asked = stun; return pageDirect{} }
	if o := linkOptions(nil, "relay.example.net", 7); o.BrowserDirect == nil || asked != "relay.example.net" {
		t.Fatalf("a page's direct path: %v by %q", o.BrowserDirect, asked)
	}
}

type pageDirect struct{ agent.BrowserDirect }
