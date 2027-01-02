// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfertest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/send/xfer"
)

// StoppedSave leaves dir as a receive of the offer of paths does whose
// process was killed after it moved the first moved of the offer's top-level
// names into place: those in dir, the others verified in the offer's stage
// with its intent record (spec Commit.tla Stop). It returns the stage.
func StoppedSave(dir string, paths []string, moved int) (stage string, err error) {
	s, err := xfer.NewSource(paths)
	if err != nil {
		return "", err
	}
	sum, err := s.Sum()
	if err != nil {
		return "", err
	}
	offer, err := json.Marshal(s.Manifest)
	if err != nil {
		return "", err
	}
	if d := sha256.Sum256(offer); hex.EncodeToString(d[:]) != sum {
		return "", fmt.Errorf("the offer's manifest is not one frame of its JSON")
	}
	stage = filepath.Join(dir, xfer.StagePrefix+sum[:16])
	if err := os.Mkdir(stage, 0o700); err != nil {
		return "", err
	}
	intent, _ := json.Marshal(map[string]any{"manifest": sum, "offer": offer})
	if err := os.WriteFile(filepath.Join(stage, xfer.StagePrefix+"intent"), intent, 0o600); err != nil {
		return "", err
	}
	var tops []string
	for _, e := range s.Manifest.Entries {
		if top, _, _ := strings.Cut(e.Path, "/"); !slices.Contains(tops, top) {
			tops = append(tops, top)
		}
	}
	for i, top := range tops {
		at := slices.IndexFunc(paths, func(p string) bool { return filepath.Base(p) == top })
		if at < 0 {
			return "", fmt.Errorf("%s is none of %q", top, paths)
		}
		to := filepath.Join(stage, top)
		if i < moved {
			to = filepath.Join(dir, top)
		}
		if err := put(paths[at], to); err != nil {
			return "", err
		}
	}
	return stage, nil
}

// put copies the file or directory from to to.
func put(from, to string) error {
	fi, err := os.Stat(from)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return os.CopyFS(to, os.DirFS(from))
	}
	b, err := os.ReadFile(from) // #nosec G304 -- a test's file
	if err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o600) // #nosec G703 -- a directory the test made
}
