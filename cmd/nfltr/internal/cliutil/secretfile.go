// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ReadSecretFile reads one secret (what: e.g. "nf1 address") from
// path (surrounding whitespace trimmed). On Unix a file readable or
// writable by group or others is refused, except the group's read bit on
// a read-only mount (a Kubernetes Secret volume: root's file, mode 0440
// with the pod's fsGroup); the error never carries the file's content.
func ReadSecretFile(path, what string) (string, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- the secret file the operator names (--address-file)
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" {
		if err := keyFileModeErr(path, info.Mode().Perm(), info.Mode().Perm()&0o077 == 0o040 && readOnlyMount(f)); err != nil {
			return "", err
		}
	}
	b := make([]byte, 4096)
	n, err := f.Read(b)
	if err != nil && n == 0 {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	key := strings.TrimSpace(string(b[:n]))
	if key == "" || strings.ContainsAny(key, " \t\r\n") {
		return "", errors.New(path + ": want one " + what)
	}
	return key, nil
}

// ReadSecretArg is ReadSecretFile(path, what), or with path "-" the one
// secret stdin holds until EOF (at most 4 KiB): a secret given either way
// never shows in a process list, as argv does.
func ReadSecretArg(path, what string, stdin io.Reader) (string, error) {
	if path != "-" {
		return ReadSecretFile(path, what)
	}
	b, err := io.ReadAll(io.LimitReader(stdin, 4<<10))
	if err != nil {
		return "", fmt.Errorf("stdin: %w", err)
	}
	s := strings.TrimSpace(string(b))
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", errors.New("stdin: want one " + what)
	}
	return s, nil
}

// keyFileModeErr refuses a key file mode that lets group or others read or
// write it; on a read-only mount the group may read it (only read).
func keyFileModeErr(path string, mode os.FileMode, readOnlyMount bool) error {
	open := mode & 0o077
	if readOnlyMount {
		open &^= 0o040
	}
	if open != 0 {
		return fmt.Errorf("%s is readable by group or others (mode %04o): chmod 600 %s (a read-only mount, such as a Kubernetes Secret volume, may also grant its group read: mode 0440)", path, mode, path)
	}
	return nil
}

// TokenFileEnv names the file holding an identity provider's token for the
// relay's OIDC identity provider (never an nfltr key): --token-file sets it,
// so every connection of the process, and its re-reads, use one file.
const TokenFileEnv = "NFLTR_TOKEN_FILE" // #nosec G101 -- the name of an environment variable, not a credential

// TokenFileUsage is the help text of --token-file.
const TokenFileUsage = "read an identity provider's token (the relay's OIDC identity provider), never an nfltr key, from this `file` (mode 0600 on Unix; read again at each connection, so a token helper may rewrite it; default $" + TokenFileEnv + "); it is the credential instead of this machine's certificate"

// TokenFile is the token file this process presents ("" none).
func TokenFile() string { return strings.TrimSpace(os.Getenv(TokenFileEnv)) }

// Token reads TokenFile's token ("" without one).
func Token() (string, error) {
	path := TokenFile()
	if path == "" {
		return "", nil
	}
	return ReadSecretFile(path, "identity provider token")
}

// UseTokenFile makes path (--token-file; "" keeps $NFLTR_TOKEN_FILE) this
// process's token file and checks it now (mode, one token).
func UseTokenFile(path string) error {
	if path != "" {
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if err := os.Setenv(TokenFileEnv, abs); err != nil {
			return err
		}
	}
	_, err := Token()
	return err
}
