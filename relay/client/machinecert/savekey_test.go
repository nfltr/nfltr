// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecert

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
	"path/filepath"
	"testing"

	"github.com/nfltr/nfltr/relay/client/orgaudit/crashfs"
)

// A machine key is never torn or lost. SaveKey is
// durable when it returns nil (a crash keeps the new key), and a failed
// sync keeps the old key, also across a crash.
func TestSaveKeySurvivesACrash(t *testing.T) {
	path := filepath.Join("d", "machine.key")
	oldKey, newKey := mustKey(t), mustKey(t)
	oldPEM, _ := keyPEM(oldKey)
	newPEM, _ := keyPEM(newKey)

	var fsys crashfs.FS
	fsys.WriteFile(path, oldPEM)
	if err := saveKey(&fsys, path, newKey); err != nil {
		t.Fatal(err)
	}
	fsys.Crash()
	if got, _ := fsys.ReadFile(path); !bytes.Equal(got, newPEM) {
		t.Fatalf("after a crash the key file is %q, want the new key", got)
	}

	fsys = crashfs.FS{}
	fsys.WriteFile(path, oldPEM)
	fsys.FailSync(errors.New("eio"))
	if err := saveKey(&fsys, path, newKey); err == nil {
		t.Fatal("saveKey with a failed sync: want an error")
	}
	for _, crash := range []bool{false, true} {
		if crash {
			fsys.Crash()
		}
		if got, _ := fsys.ReadFile(path); !bytes.Equal(got, oldPEM) {
			t.Fatalf("crash=%v: the key file is %q, want the old key", crash, got)
		}
	}
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
