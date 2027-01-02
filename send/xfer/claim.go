// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// NewClaim is a new Receiving.Claim: 32 random bytes (hex).
func NewClaim() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// DeviceClaim is this device's Receiving.Claim for what address serves: the
// same at each try, also after this process ended, so that a lost answer locks
// nobody out (spec InboxLink.tla new-key). It is derived from one secret, made
// on first use and kept in file (0600), so that no address leaves a trace
// there, and two addresses' claims say nothing of each other.
func DeviceClaim(file, address string) (string, error) {
	secret, err := deviceSecret(file)
	if err != nil {
		return "", fmt.Errorf("this device's own secret for links, %s: %w", file, err)
	}
	h := hmac.New(sha256.New, secret)
	h.Write([]byte("nfltr link claim 1\x00" + address))
	return hex.EncodeToString(h.Sum(nil)), nil
}

// deviceSecret reads file's 32 bytes, made when it is not there: written
// whole aside, then linked into place, so that of two processes one's stays
// and both read it.
func deviceSecret(file string) ([]byte, error) {
	read := func() ([]byte, error) {
		b, err := os.ReadFile(file) // #nosec G304 -- the caller's own file
		if err != nil {
			return nil, err
		}
		if b, err = hex.DecodeString(strings.TrimSpace(string(b))); err != nil || len(b) != 32 {
			return nil, errors.New("it is not one (delete it to make another: links for one device that this device opened are lost then)")
		}
		return b, nil
	}
	if b, err := read(); !errors.Is(err, fs.ErrNotExist) {
		return b, err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
		return nil, err
	}
	f, err := os.CreateTemp(filepath.Dir(file), filepath.Base(file)+".*.tmp") // 0600
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name()) //nolint:errcheck
	_, err = f.WriteString(NewClaim() + "\n")
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return nil, err
	}
	if err := os.Link(f.Name(), file); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	return read()
}
