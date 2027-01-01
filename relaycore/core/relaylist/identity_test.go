// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaylist

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestIdentityFile: the identity key is made once (0600) and the same key
// is read after; a second create keeps it; a file others may read, or
// garbage, is refused naming the fix and left as it was.
func TestIdentityFile(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "relay-identity.key")
	k, created, err := CreateIdentity(p)
	if err != nil || !created {
		t.Fatalf("first create: %v %v", created, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
	k2, created, err := CreateIdentity(p)
	if err != nil || created || !bytes.Equal(k, k2) {
		t.Fatalf("second create replaced the key: %v %v", created, err)
	}
	k3, err := LoadIdentity(p)
	if err != nil || !bytes.Equal(k, k3) {
		t.Fatalf("load: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".identity-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Chmod(p, 0o644))
	if _, err := LoadIdentity(p); err == nil || !strings.Contains(err.Error(), "chmod 600 "+p) {
		t.Fatalf("a readable key: %v, want the chmod", err)
	}
	if _, _, err := CreateIdentity(p); err == nil {
		t.Fatal("create over a readable key went on")
	}
	bad := filepath.Join(t.TempDir(), "k")
	must(os.WriteFile(bad, []byte("nope\n"), 0o600))
	if _, _, err := CreateIdentity(bad); err == nil || !strings.Contains(err.Error(), "move it aside") {
		t.Fatalf("garbage: %v, want refused naming the fix", err)
	}
	if b, _ := os.ReadFile(bad); string(b) != "nope\n" {
		t.Fatal("a bad key file was replaced")
	}
}
