// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

// Moved from cmd/nfltr's cmd_aux_test.go (2026-05-20 iter-fc-i74-sPPP11: TDD
// — pin contracts of nfltr update) as part of extracting "nfltr update" into
// its own package. updateCmdIO takes stdout/stderr as explicit io.Writer
// params (never writes to os.Stdout/os.Stderr directly), so these tests
// capture output via plain bytes.Buffer instead of the package main
// withStdRedirectTo/captureAuxCmd helpers that swapped os.Stdout/os.Stderr —
// same behavior, no need to replicate that machinery here.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUpdateChecksLatest: nfltr update --check emits current vs latest; exits 0.
func TestUpdateChecksLatest(t *testing.T) {
	serveRelease(t, signedRelease(t, []byte("n"), releaseSeed))

	var stdout, stderr bytes.Buffer
	rc := updateCmdIO([]string{"--check"}, &stdout, &stderr, &http.Client{})
	if rc != 0 {
		t.Fatalf("update --check rc=%d, want 0; stderr=%q", rc, stderr.String())
	}
	combined := stdout.String() + stderr.String()
	if !strings.Contains(combined, buildVersion) {
		t.Errorf("output missing current buildVersion %q: %q", buildVersion, combined)
	}
	if !strings.Contains(combined, "v9.9.9") {
		t.Errorf("output missing latest v9.9.9: %q", combined)
	}
	if !strings.Contains(stdout.String(), "Release notes: https://nfltr.xyz/docs/guides/release-notes#v9-9-9") {
		t.Errorf("output missing the latest version's release notes link: %q", stdout.String())
	}
}

// TestUpdateSaysWhereItGoesWithYourOwnRelay: with a self-hosted relay
// configured, nfltr update names the download host it contacts before it
// does (it is never the relay), so the request is never silent.
func TestUpdateSaysWhereItGoesWithYourOwnRelay(t *testing.T) {
	serveRelease(t, signedRelease(t, []byte("n"), releaseSeed))

	for _, tc := range []struct {
		server string
		notice bool
	}{{"", false}, {"relay.lan:8443", true}} {
		t.Setenv("NFLTR_SERVER", tc.server)
		t.Setenv("NFLTR_PROXY_URL", "")
		var stdout, stderr bytes.Buffer
		if rc := updateCmdIO([]string{"--check", "--json"}, &stdout, &stderr, &http.Client{}); rc != 0 {
			t.Fatalf("rc=%d stderr=%q", rc, stderr.String())
		}
		got := strings.Contains(stderr.String(), updateDownloadBaseURL) && strings.Contains(stderr.String(), "not your relay")
		if got != tc.notice {
			t.Errorf("NFLTR_SERVER=%q: notice shown=%v, want %v; stderr=%q", tc.server, got, tc.notice, stderr.String())
		}
	}
}

// TestUpdateRequiresWritablePath: --apply on read-only binary path → exit 2.
func TestUpdateRequiresWritablePath(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "nfltr")
	if err := os.WriteFile(exePath, []byte("#!/bin/sh\necho mock\n"), 0o555); err != nil {
		t.Fatalf("write exe: %v", err)
	}

	serveRelease(t, signedRelease(t, []byte("binary-bytes"), releaseSeed))

	prevExe := updateResolveExecutable
	updateResolveExecutable = func() (string, error) { return exePath, nil }
	defer func() { updateResolveExecutable = prevExe }()

	prevRename := updateReplaceExecutable
	updateReplaceExecutable = func(string, os.FileMode, func(io.Writer) error) error {
		return os.ErrPermission
	}
	defer func() { updateReplaceExecutable = prevRename }()

	var stdout, stderr bytes.Buffer
	rc := updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
	if rc != 2 {
		t.Fatalf("update --apply read-only rc=%d, want 2; stderr=%q", rc, stderr.String())
	}
	if !strings.Contains(strings.ToLower(stderr.String()), "replace") && !strings.Contains(strings.ToLower(stderr.String()), "writable") && !strings.Contains(strings.ToLower(stderr.String()), "cannot") {
		t.Errorf("stderr missing read-only hint: %q", stderr.String())
	}
}

// TestUpdateJSON: --json --check emits current/latest fields.
func TestUpdateJSON(t *testing.T) {
	serveRelease(t, signedRelease(t, []byte("n"), releaseSeed))

	var stdout bytes.Buffer
	rc := updateCmdIO([]string{"--check", "--json"}, &stdout, io.Discard, &http.Client{})
	if rc != 0 {
		t.Fatalf("update --check --json rc=%d", rc)
	}
	var obj struct {
		Current string `json:"current"`
		Latest  string `json:"latest"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &obj); err != nil {
		t.Fatalf("update --json: %v; out=%q", err, stdout.String())
	}
	if obj.Current != buildVersion {
		t.Errorf("current=%q want %q", obj.Current, buildVersion)
	}
	if obj.Latest != "v9.9.9" {
		t.Errorf("latest=%q want v9.9.9", obj.Latest)
	}
}

// nfltr update --apply restarts an installed nfltr daemon once nfltr's
// binary is replaced, and not when the replacement failed
// (the access agent ran an old binary for days).
func TestUpdateRestartsTheService(t *testing.T) {
	good := []byte("new nfltr")
	for _, tc := range []struct {
		name     string
		files    map[string][]byte
		restarts int
	}{
		{"replaced", signedRelease(t, good, releaseSeed), 1},
		{"refused", signedRelease(t, good, strangerSeed), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exe := filepath.Join(t.TempDir(), "nfltr")
			if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
				t.Fatal(err)
			}
			prevExe, prevRestart := updateResolveExecutable, updateRestartService
			restarts := 0
			updateResolveExecutable = func() (string, error) { return exe, nil }
			updateRestartService = func(io.Writer, string) { restarts++ }
			t.Cleanup(func() { updateResolveExecutable, updateRestartService = prevExe, prevRestart })
			serveRelease(t, tc.files)
			var stdout, stderr bytes.Buffer
			updateCmdIO([]string{"--apply"}, &stdout, &stderr, &http.Client{})
			if restarts != tc.restarts {
				t.Fatalf("restarts = %d, want %d; stderr=%s", restarts, tc.restarts, stderr.String())
			}
		})
	}
}
