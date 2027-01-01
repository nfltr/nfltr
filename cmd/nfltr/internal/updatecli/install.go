// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
)

// ErrInstalled is an Install over a file.
var ErrInstalled = errors.New("a file is there already")

// AtLeast reports whether version is atLeast or newer; one that is no release
// ("dev") is.
func AtLeast(version, atLeast string) bool { return !isOlder(version, atLeast) }

// Install puts the latest released nfltr at path, where no file is, for a
// program that has none (Ferryit for computers): fetched and checked as nfltr
// update does, by the same release keys. A release older than atLeast or
// signed too long ago is refused. It leaves the whole file or none.
func Install(client *http.Client, path, atLeast string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s: %w", path, ErrInstalled)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	m, err := fetchManifest(client, componentNfltr)
	if err != nil {
		return err
	}
	if now := time.Now(); m.Stale(now) {
		return fmt.Errorf("the signed release manifest is of %s: this computer's clock is wrong, or the network hides newer releases", m.Date.UTC().Format(time.DateOnly))
	}
	if parseVersion(m.Version) == nil || isOlder(m.Version, atLeast) {
		return fmt.Errorf("the signed release manifest offers %s, and %s or newer is needed", m.Version, atLeast)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- a directory of programs, as nfltr's installer makes it // nosemgrep: incorrect-default-permission -- same reason
		return err
	}
	_, err = fetchInto(component{Name: componentNfltr, Path: path, Latest: m.Version, manifest: m}, io.Discard, client)
	if errors.Is(err, atomicfile.ErrDirNotSynced) {
		return nil // it is there; after a crash it may not be, and is fetched again
	}
	return err
}
