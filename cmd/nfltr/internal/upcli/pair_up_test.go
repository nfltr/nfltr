// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
)

// nfltr up with no config on a computer in no organisation (no issuer, no
// enrolment) pairs it (package pairup): with no terminal it refuses before
// any QR, naming nfltr up at a terminal and the code way; at a relay that
// serves no pairing it refuses naming the code way and nfltr org init.
// A computer in an organisation keeps the issuer refusal.
func TestUpNotJoinedPairs(t *testing.T) {
	machinetest.EnrolledGuard(t)
	t.Chdir(t.TempDir())
	if _, _, err := upcli.LoadForTest("nfltr.yaml", false, upcli.Common{}); !errors.Is(err, upcli.ErrNotJoined) {
		t.Fatalf("no config, no organisation: %v, want ErrNotJoined", err)
	}
	var out, errw bytes.Buffer
	if code := upcli.PairHereForTest(false, &out, &errw); code != 1 || out.Len() != 0 ||
		!strings.Contains(errw.String(), "run nfltr up at a terminal") || !strings.Contains(errw.String(), "nfltr machines add NAME") {
		t.Errorf("no terminal: exit %d, out %q, err %q", code, out.String(), errw.String())
	}
	out.Reset()
	errw.Reset()
	if code := upcli.PairHereForTest(true, &out, &errw); code != 1 || out.Len() != 0 ||
		!strings.Contains(errw.String(), "nfltr join <code>") || !strings.Contains(errw.String(), "nfltr org init") {
		t.Errorf("no pairing at the relay: exit %d, out %q, err %q", code, out.String(), errw.String())
	}
	orgclitest.WriteOrg(t, transportcli.OrgIssuerDir(), "ops")
	if _, _, err := upcli.LoadForTest("nfltr.yaml", false, upcli.Common{}); errors.Is(err, upcli.ErrNotJoined) {
		t.Fatalf("with an organisation: %v", err)
	}
	// Signed out of it: no pairing puts another beside it.
	if err := signedout.Keep(t.Context(), filepath.Dir(transportcli.OrgIssuerDir()), signedout.Note{}); err != nil {
		t.Fatal(err)
	}
	errw.Reset()
	if code := upcli.PairHereForTest(true, &out, &errw); code != 1 || out.Len() != 0 || !strings.Contains(errw.String(), "run nfltr login") {
		t.Errorf("signed out: exit %d, out %q, err %q", code, out.String(), errw.String())
	}
}

// A computer joined already shows no QR: the refusal names leaving its
// organisation (nfltr logout) and then nfltr up (pair-qr "a computer
// already joined").
func TestUpJoinedRefusesNamingLogout(t *testing.T) {
	machinetest.EnrolledGuard(t)
	t.Chdir(t.TempDir())
	now := time.Now()
	orgmachinetest.New(t, now).Enrol(t, filepath.Join(transportcli.OrgIssuerDir(), "machine"), "laptop", now)
	_, _, err := upcli.LoadForTest("nfltr.yaml", false, upcli.Common{})
	if err == nil || errors.Is(err, upcli.ErrNotJoined) || !strings.Contains(err.Error(), "joined to an organisation already") ||
		!strings.Contains(err.Error(), "nfltr logout, then nfltr up") {
		t.Fatalf("a joined computer: %v, want the refusal naming nfltr logout, then nfltr up", err)
	}
}
