// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/machinecert/machinecerttest"
)

// The service (one process) asked with the enrolment it started with. A
// login beside it enrols the machine again: the link names the id on disk,
// so it is sent with the certificate on disk.
func TestServiceAsksWithTheNewEnrolment(t *testing.T) {
	//serial: t.Setenv names the config directory
	cfg := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(cfg, "nfltr.json"))
	dir := filepath.Dir(cliconfig.ConfigPath())
	machinecerttest.Save(t, dir, "relay.example")
	if c := machinecli.ForRelay("relay.example:443"); c == nil || c.MachineID() != relayMachineID(dir) {
		t.Fatal("setup")
	}
	p := machinecert.CertPath(dir) // the login's: another id
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), machinecerttest.MachineID, "m-bbbbbbbbbbbbbbbbbbbbbbbbbb", 1))
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if asks := machinecli.OnDisk("relay.example:443").MachineID(); asks != relayMachineID(dir) || asks == machinecerttest.MachineID {
		t.Errorf("the service proves machine %s and asks as %s", relayMachineID(dir), asks)
	}
	if machinecli.OnDisk("other.example:443") != nil {
		t.Error("another relay's credential")
	}
	// The link asks as that enrolment, not by the client of the old one.
	h, relay := grantSetup(t)
	now := &fakeRelay{}
	_, m := codeJoined(t, h, relay, &fakeRelay{postErr: errors.New("relay unreachable")}, "bob-laptop", "bob@example.com")
	_ = os.Remove(filepath.Join(m.env.dir, "machine", linkedFile))
	m.env.relayNow = func() (relayAPI, error) { return now, nil }
	m.env.stdout, m.env.stderr = io.Discard, io.Discard
	if linkOnUp(m.env) != linkSettled || now.nposts != 1 {
		t.Errorf("the link was asked %d times as the enrolment on disk, want once", now.nposts)
	}
}

// The machine's name was revoked: the service's link is refused for good.
// It joins again under a new name on the same relay enrolment, and that
// join's own link fails: the service must make it.
func TestServiceLinksANewNameOnTheSameEnrolment(t *testing.T) {
	t.Parallel()
	h, relay := grantSetup(t)
	bob := &fakeRelay{}
	_, m := codeJoined(t, h, relay, bob, "bob-laptop", "bob@example.com")
	_, again := codeJoined(t, h, relay, &fakeRelay{postErr: errors.New("relay unreachable")}, "bob-2", "bob@example.com")
	dir := filepath.Join(m.env.dir, "machine")
	_ = os.Remove(filepath.Join(dir, linkedFile))
	bob.nposts, bob.postErr = 0, fleetapi.NewStatusError(http.StatusForbidden, errors.New("org_refused: bob-laptop was revoked in the organisation"))
	var out strings.Builder
	m.env.stdout, m.env.stderr = &out, &out
	m.env.linkEvery = 1
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	asked := 0
	m.env.machineID = func() string { // called by the loop's own goroutine
		switch asked++; {
		case asked == 20:
			if err := os.Rename(dir, dir+".old"); err != nil {
				t.Error(err)
			}
			if err := os.Rename(filepath.Join(again.env.dir, "machine"), dir); err != nil {
				t.Error(err)
			}
			bob.postErr = nil
		case asked > 60:
			cancel()
		}
		return machinecerttest.MachineID
	}
	linkUntil(ctx, m.env)
	if !strings.Contains(out.String(), "linked this relay machine") {
		t.Errorf("bob-2's enrolment was never linked (%d posts):\n%s", bob.nposts, out.String())
	}
}
