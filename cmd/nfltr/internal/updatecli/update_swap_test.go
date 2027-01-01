// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
)

// The binary swap writes a private temp file, fsyncs
// it, renames it over the binary and fsyncs the directory (atomicfile), so a
// crash leaves the old or the new binary, never a missing or torn one. A
// fixed "<path>.update" temp name left by an interrupted run (here a
// directory in its place) must not block the next update.
func TestUpdateIgnoresLeftoverFixedTempName(t *testing.T) {
	good := []byte("new nfltr binary")
	exe := installedNfltr(t, "v1.0.0")
	if err := os.Mkdir(exe+".update", 0o700); err != nil {
		t.Fatal(err)
	}
	serveRelease(t, signedRelease(t, good, releaseSeed))
	var stdout, stderr bytes.Buffer
	rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
	if got, _ := os.ReadFile(exe); rc != 0 || !bytes.Equal(got, good) {
		t.Fatalf("rc=%d binary=%q stderr=%s", rc, got, stderr.String())
	}
	if fi, err := os.Stat(exe); err != nil || fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("installed binary not executable: %v %v", fi, err)
	}
}

// A failed swap (the temp file could not be synced or renamed) keeps the old
// binary, leaves no temp file and names the next step.
func TestUpdateFailedSwapKeepsOldBinary(t *testing.T) {
	exe := installedNfltr(t, "v1.0.0")
	serveRelease(t, signedRelease(t, []byte("new nfltr binary"), releaseSeed))
	prev := updateReplaceExecutable
	t.Cleanup(func() { updateReplaceExecutable = prev })
	updateReplaceExecutable = func(string, os.FileMode, func(io.Writer) error) error {
		return os.ErrPermission
	}
	var stdout, stderr bytes.Buffer
	rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
	if rc != 2 || !strings.Contains(stderr.String(), "nfltr update --apply") {
		t.Fatalf("rc=%d stderr=%q, want 2 and the rerun command", rc, stderr.String())
	}
	if got, _ := os.ReadFile(exe); string(got) != "old" {
		t.Fatalf("binary = %q, want old", got)
	}
	assertOnlyBinary(t, exe)
}

// assertOnlyBinary: exe's directory holds exe and nothing else (no temp).
func assertOnlyBinary(t *testing.T, exe string) {
	t.Helper()
	ents, _ := os.ReadDir(filepath.Dir(exe))
	if len(ents) != 1 || ents[0].Name() != filepath.Base(exe) {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("dir holds %v, want only %s", names, filepath.Base(exe))
	}
}

// A directory sync failure after the rename: the new binary is in place, so
// the update is reported done with a warning naming the rerun.
func TestUpdateDirNotSyncedWarns(t *testing.T) {
	exe := installedNfltr(t, "v1.0.0")
	serveRelease(t, signedRelease(t, []byte("new nfltr binary"), releaseSeed))
	prev := updateReplaceExecutable
	t.Cleanup(func() { updateReplaceExecutable = prev })
	updateReplaceExecutable = func(path string, perm os.FileMode, fill func(io.Writer) error) error {
		if err := prev(path, perm, fill); err != nil {
			return err
		}
		return fmt.Errorf("%w: eio", atomicfile.ErrDirNotSynced)
	}
	var stdout, stderr bytes.Buffer
	rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
	if rc != 0 || !strings.Contains(stderr.String(), "run `nfltr update --apply` again") || !strings.Contains(stdout.String(), "Updated") {
		t.Fatalf("rc=%d stdout=%q stderr=%q", rc, stdout.String(), stderr.String())
	}
	if got, _ := os.ReadFile(exe); string(got) != "new nfltr binary" {
		t.Fatalf("binary = %q", got)
	}
}
