// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
)

// `nfltr pipe` on an enrolled machine presents the
// machine certificate (transportcli TestDialConfigPresentsTheMachineCertificate).
func TestDialTakesTheMachineCertificate(t *testing.T) {
	//serial: sets the process environment (t.Setenv), which the command reads
	machinetest.Enrolled(t, "relay.test")
	var out bytes.Buffer
	if _, code := parsePipe([]string{"--server", "relay.test:443", "home/db"}, &Events{W: &out, Format: FormatJSON}); code >= 0 {
		t.Fatalf("dial on an enrolled machine: exit %d %s", code, out.String())
	}
}

// A bool flag before the target must not take the target as its value
// (ReorderArgs did: `dial --plain home/db` lost its target).
func TestDialBoolFlagBeforeTarget(t *testing.T) {
	//serial: sets the process environment (t.Setenv), which the command reads
	machinetest.Enrolled(t, "relay.test")
	var out bytes.Buffer
	o, code := parsePipe([]string{"--server", "relay.test:443", "--plain", "home/db", "--exit-with-parent"}, &Events{W: &out, Format: FormatJSON})
	if code >= 0 {
		t.Fatalf("exit %d %s", code, out.String())
	}
	if o.Target.Name.Where != "home" || o.Target.Name.Service != "db" || !o.ExitWithParent {
		t.Fatalf("target %+v exit-with-parent %v", o.Target, o.ExitWithParent)
	}
}
