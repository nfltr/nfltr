// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaylist

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// A relay's identity key (Relay.Pin's) is an Ed25519 seed in a file of
// its own (base64, one line, 0600), made once on the relay
// (CreateIdentity, at install) and read at each start (LoadIdentity): it
// outlives the relay's certificates and leaves the relay only in its
// encrypted backup.

// CreateIdentity makes the identity key at path unless one is there, and
// returns the key at path either way (created: made now). Safe to re-run
// and to interrupt: the seed is written and synced to a temporary file,
// then linked into place, so path is either absent or whole, and an
// existing key is never replaced.
func CreateIdentity(path string) (key ed25519.PrivateKey, created bool, err error) {
	if k, err := LoadIdentity(path); err == nil {
		return k, false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".identity-*")
	if err != nil {
		return nil, false, err
	}
	defer os.Remove(tmp.Name()) // #nosec G703 -- our own temporary file
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, false, err
	}
	if _, err := tmp.WriteString(base64.StdEncoding.EncodeToString(k.Seed()) + "\n"); err != nil {
		_ = tmp.Close()
		return nil, false, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, false, err
	}
	if err := tmp.Close(); err != nil {
		return nil, false, err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, fs.ErrExist) { // made meanwhile: that one stands
			k, err := LoadIdentity(path)
			return k, false, err
		}
		return nil, false, err
	}
	if d, err := os.Open(dir); err == nil { // #nosec G304 -- the key's directory
		_ = d.Sync()
		_ = d.Close()
	}
	return k, true, nil
}

// LoadIdentity reads the identity key at path; a file others may read, or
// that holds no key, is refused naming the fix.
func LoadIdentity(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("the relay identity key %s may be read by others (mode %v): chmod 600 %s", path, fi.Mode().Perm(), path)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- the operator names the key file
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a relay identity key (base64 of a 32-byte Ed25519 seed); it is not replaced: move it aside and run nfltr-relay identity --key %s to make a new one, then put the new pin in the relay list", path, path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}
