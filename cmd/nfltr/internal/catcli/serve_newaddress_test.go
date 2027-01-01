// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
)

// --show-address --new-address replaces the stored address of a service
// nfltr up serves (address: true) and prints the new one, without
// serving: the one rotation command for up's services (
// it rotated nothing before).
func TestShowNewAddressRotates(t *testing.T) {
	//serial: sets NFLTR_CONFIG (t.Setenv), where serve keeps addresses, and captures os.Stderr
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr", "nfltr.json"))
	old, _, err := upcli.LoadOrMintAddress("relay.test", "desk", "share2")
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "addr")
	code, stderr := runServe(t, "share2", "--agent", "desk", "--show-address", "--new-address", "--address-file", f)
	b, _ := os.ReadFile(f)
	got := strings.TrimSpace(string(b))
	stored, err := upcli.StoredAddress("desk", "share2")
	if code != 0 || err != nil || got == "" || got != stored || got == old.Address().String() || !strings.HasPrefix(got, "nf1") {
		t.Fatalf("exit %d, stderr %q, file %q, stored %q (%v), old %q", code, stderr, got, stored, err, old.Address())
	}
	if !strings.Contains(stderr, "restart") {
		t.Fatalf("stderr %q: want the note that a running nfltr up serves the old address until it restarts", stderr)
	}
}
