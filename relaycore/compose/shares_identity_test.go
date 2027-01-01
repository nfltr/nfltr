// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// TestServiceIdentity: a relay given accounts.service starts only with
// its identity key (it signs every request to the service with it); the
// refusal names the setting and where the pin goes.
func TestServiceIdentity(t *testing.T) {
	t.Parallel()
	if _, err := serviceIdentity(""); err == nil || !strings.Contains(err.Error(), "anon.share.identity_key") || !strings.Contains(err.Error(), "NFLTR_RELAY_PIN") {
		t.Fatalf("no key: %v, want a refusal naming anon.share.identity_key and NFLTR_RELAY_PIN", err)
	}
	if _, err := serviceIdentity(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a missing key file was taken")
	}
	f := filepath.Join(t.TempDir(), "relay-identity.key")
	want, _, err := relaylist.CreateIdentity(f)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := serviceIdentity(f); err != nil || !got.Equal(want) {
		t.Fatalf("the key file: %v, want its key", err)
	}
}
