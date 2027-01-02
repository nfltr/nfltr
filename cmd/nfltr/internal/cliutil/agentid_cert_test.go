// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil_test

import (
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
)

// An enrolled machine's agents default to its name in its account (the
// certificate's), so <machine>.<machine>/<service> reaches them whichever
// command ran first; nothing derived from the hostname is saved over it
// (nfltr http saved "apple-local-635b", and every
// later serve used it).
func TestDefaultAgentIsTheMachineName(t *testing.T) {
	machinetest.EnrolledGuard(t) // name "box1", for the guard's relay
	if got := cliutil.DefaultAgentID(); got != "box1" {
		t.Fatalf("DefaultAgentID = %q, want the certificate's name box1", got)
	}
	id := cliutil.DerivedAgentID() // what an unset flag holds
	cliutil.ResolveAgentID(&id)
	if id != "box1" {
		t.Fatalf("ResolveAgentID = %q, want box1", id)
	}
	if n := cliconfig.LoadConfig().Name; n != "" {
		t.Fatalf("config name %q saved; want none (the certificate names the machine)", n)
	}
}

// A name the user saved still wins over the certificate's.
func TestSavedAgentNameWins(t *testing.T) {
	machinetest.EnrolledGuard(t)
	cfg := cliconfig.LoadConfig()
	cfg.Name = "mine"
	if err := cliconfig.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if got := cliutil.DefaultAgentID(); got != "mine" {
		t.Fatalf("DefaultAgentID = %q, want the saved name", got)
	}
}
