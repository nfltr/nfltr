// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// While this computer's organisation is signed out, no command makes, joins or
// takes over another beside it (spec/identity/SignOut.tla NothingLost), and each still
// shows its help.
func TestNothingBesideASignedOutOrganisation(t *testing.T) {
	//serial: t.Setenv
	cfg := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(cfg, "nfltr.json"))
	t.Setenv("HOME", cfg)
	orgclitest.WriteOrg(t, orgissuer.Dir(cfg), "ops")
	if err := signedout.Keep(t.Context(), cfg, signedout.Note{}); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][]string{{"org", "init"}, {"org", "status"}, {"join"}, {"machines", "list"}, {"access", "list"}, {"people", "list"}} {
		if rc := commandHandlers[c[0]](c[1:]); rc != 1 {
			t.Errorf("nfltr %v: exit %d, want 1", c, rc)
		}
		if rc := commandHandlers[c[0]]([]string{"--help"}); rc != 0 {
			t.Errorf("nfltr %s --help: exit %d", c[0], rc)
		}
	}
	if _, err := os.Lstat(orgissuer.Dir(cfg)); err == nil {
		t.Error("a command made an organisation's directory")
	}
}
