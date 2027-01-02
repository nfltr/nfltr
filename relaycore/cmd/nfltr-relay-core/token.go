// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// The guard binary's credential: one token for one machine, the binary's
// own provider (as examples/custom-auth's): the key file authenticates
// machine certificates only, which this binary's plain
// agent port cannot ask for. RELAY_CORE_TOKEN ("<machine id> <name>
// <token>") names it, else the last line of RELAY_CORE_TOKEN_FILE
// (default zeroTokenFile).
const (
	tokenEnv      = "RELAY_CORE_TOKEN"       // #nosec G101 -- a variable's name, not a credential
	tokenFileEnv  = "RELAY_CORE_TOKEN_FILE"  // #nosec G101 -- a variable's name, not a credential
	zeroTokenFile = "nfltr-relay-core.token" // #nosec G101 -- a file name, not a credential
)

// token authenticates its one secret as machine m (its own account).
type token struct {
	secret string
	m      identity.MachineID
}

func (token) Name() string { return "token" }

func (t token) Authenticate(_ context.Context, c identity.Credential) (identity.Principal, error) {
	if c.Token == "" || subtle.ConstantTimeCompare([]byte(c.Token), []byte(t.secret)) != 1 {
		return identity.Principal{}, identity.ErrUnknownCredential
	}
	return identity.Principal{Owner: string(t.m), Machine: t.m, Subject: string(t.m)}, nil
}

// tokenFile is the token file's path.
func tokenFile() string {
	if f := os.Getenv(tokenFileEnv); f != "" {
		return f
	}
	return zeroTokenFile
}

// loadToken reads RELAY_CORE_TOKEN, else the token file's last line.
func loadToken() (token, error) {
	v := os.Getenv(tokenEnv)
	if v == "" {
		data, err := os.ReadFile(tokenFile()) // #nosec G304 -- the operator's token file
		if err != nil {
			return token{}, fmt.Errorf("no token: set %s or %s: %w", tokenEnv, tokenFileEnv, err)
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		v = lines[len(lines)-1]
	}
	f := strings.Fields(v)
	if len(f) != 3 {
		return token{}, errors.New(`a token is "<machine id> <name> <token>"`)
	}
	id, err := identity.ParseMachineID(f[0])
	if err != nil {
		return token{}, err
	}
	return token{secret: f[2], m: id}, nil
}

// tokenFS is the file system calls the token file's durability rests on;
// a test swaps them for an injected error.
var tokenFS = struct {
	syncFile func(*os.File) error
	link     func(oldpath, newpath string) error
	syncDir  func(dir string) error
}{(*os.File).Sync, os.Link, syncDir}

// syncDir makes the names in dir durable. Windows cannot open a directory
// to sync it.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir) // #nosec G304 -- the token file's directory
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// writeZeroToken creates the token file 0600 with one generated machine
// "quickstart" when it does not exist (a local agent and client read it).
// The file is written whole and synced aside, then linked into place (an
// existing one is never replaced) and its directory synced: a crash leaves
// no file (the next start generates one) or the whole token, never an
// empty or torn file the next start would keep and fail to parse.
func writeZeroToken(logger *slog.Logger) (err error) {
	path := tokenFile()
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		return err // it exists (nil), or it cannot be read
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // the link holds the file
	id := identity.NewMachineID()
	_, err = fmt.Fprintf(f, "# nfltr-relay-core zero-config machine quickstart (%s): agents and clients send its token\n%s quickstart tok_%s\n", id, id, hex.EncodeToString(secret))
	if err == nil {
		err = tokenFS.syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = tokenFS.link(f.Name(), path)
	}
	if err == nil {
		err = tokenFS.syncDir(filepath.Dir(path))
	}
	if err != nil {
		return fmt.Errorf("write the token file %s (remove it if it exists, and start again): %w", path, err)
	}
	logger.Info("generated a token", "file", path)
	return nil
}
