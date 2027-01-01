// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// nfltr update updates every nfltr-* binary installed next to nfltr, each
// from its own release directory and each verified on its own: a bad
// nfltr-browser signature leaves only nfltr-browser untouched. --with
// installs one that is missing.
func TestUpdateUpdatesEveryInstalledComponent(t *testing.T) {
	newNfltr, newBrowser, newRelay, newMailbox, newAccounts := []byte("nfltr v9.9.9"), []byte("nfltr-browser v9.9.9"), []byte("nfltr-relay v9.9.9"), []byte("nfltr-mailbox v9.9.9"), []byte("nfltr-accounts v9.9.9")
	for _, tc := range []struct {
		name        string
		browserSeed []byte
		args        []string
		wantRC      int
		wantBrowser []byte // nfltr-browser afterwards
		wantRelay   []byte // nil = not installed
	}{
		{name: "both updated", browserSeed: releaseSeed, args: []string{"--apply"}, wantBrowser: newBrowser},
		{name: "bad nfltr-browser signature leaves it alone", browserSeed: strangerSeed, args: []string{"--apply"}, wantRC: 1, wantBrowser: []byte("old browser")},
		{name: "--with relay installs nfltr-relay", browserSeed: releaseSeed, args: []string{"--apply", "--with", "relay"}, wantBrowser: newBrowser, wantRelay: newRelay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			exe := filepath.Join(dir, "nfltr")
			browser := filepath.Join(dir, "nfltr-browser"+exeSuffix())
			for path, body := range map[string]string{exe: "old nfltr", browser: "old browser"} {
				if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			prevExe, prevVersion, prevBuild := updateResolveExecutable, updateSiblingVersion, buildVersion
			updateResolveExecutable = func() (string, error) { return exe, nil }
			updateSiblingVersion = func(string) string { return "v1.0.0" }
			buildVersion = "v1.0.0"
			t.Cleanup(func() { updateResolveExecutable, updateSiblingVersion, buildVersion = prevExe, prevVersion, prevBuild })
			files := componentRelease(t, componentNfltr, newNfltr, releaseSeed)
			maps.Copy(files, componentRelease(t, componentBrowser, newBrowser, tc.browserSeed))
			maps.Copy(files, componentRelease(t, componentRelay, newRelay, releaseSeed))
			maps.Copy(files, componentRelease(t, componentMailbox, newMailbox, releaseSeed))
			maps.Copy(files, componentRelease(t, componentAccounts, newAccounts, releaseSeed))
			serveRelease(t, files)

			var stdout, stderr bytes.Buffer
			rc := updateCmdIO(tc.args, &stdout, &stderr, &http.Client{})
			if rc != tc.wantRC {
				t.Fatalf("rc=%d want %d\nstdout=%s\nstderr=%s", rc, tc.wantRC, stdout.String(), stderr.String())
			}
			for path, want := range map[string][]byte{exe: newNfltr, browser: tc.wantBrowser} {
				if got, _ := os.ReadFile(path); !bytes.Equal(got, want) {
					t.Errorf("%s = %q, want %q", filepath.Base(path), got, want)
				}
			}
			got, err := os.ReadFile(filepath.Join(dir, "nfltr-relay"+exeSuffix()))
			if tc.wantRelay == nil && err == nil || tc.wantRelay != nil && !bytes.Equal(got, tc.wantRelay) {
				t.Errorf("nfltr-relay = %q (%v), want %q", got, err, tc.wantRelay)
			}
			// The blob service is gone: never fetched.
			if _, err := os.Stat(filepath.Join(dir, "nfltr-blobs"+exeSuffix())); err == nil {
				t.Error("nfltr-blobs installed; the blob service no longer ships")
			}
			// So does the mailbox service.
			got, err = os.ReadFile(filepath.Join(dir, "nfltr-mailbox"+exeSuffix()))
			if tc.wantRelay == nil && err == nil || tc.wantRelay != nil && !bytes.Equal(got, newMailbox) {
				t.Errorf("nfltr-mailbox = %q (%v), want it exactly when nfltr-relay is installed", got, err)
			}
			// And the accounts service.
			got, err = os.ReadFile(filepath.Join(dir, "nfltr-accounts"+exeSuffix()))
			if tc.wantRelay == nil && err == nil || tc.wantRelay != nil && !bytes.Equal(got, newAccounts) {
				t.Errorf("nfltr-accounts = %q (%v), want it exactly when nfltr-relay is installed", got, err)
			}
		})
	}
}

// --check --json lists every component with its current and latest version.
func TestUpdateCheckListsComponents(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "nfltr")
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	// nfltr-orch left nfltr's releases (the orch plugin, its own key
	// and nfltr-orch update): one installed next to nfltr is not nfltr's.
	for _, name := range []string{"nfltr-browser", "nfltr-orch"} {
		if err := os.WriteFile(filepath.Join(dir, name+exeSuffix()), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	prevExe, prevVersion := updateResolveExecutable, updateSiblingVersion
	updateResolveExecutable = func() (string, error) { return exe, nil }
	updateSiblingVersion = func(string) string { return "v9.9.9" }
	t.Cleanup(func() { updateResolveExecutable, updateSiblingVersion = prevExe, prevVersion })
	files := componentRelease(t, componentNfltr, []byte("n"), releaseSeed)
	maps.Copy(files, componentRelease(t, componentBrowser, []byte("o"), releaseSeed))
	serveRelease(t, files)

	var stdout, stderr bytes.Buffer
	if rc := updateCmdIO([]string{"--check", "--json"}, &stdout, &stderr, &http.Client{}); rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, stderr.String())
	}
	var out struct {
		Components []component `json:"components"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Components) != 2 || out.Components[1].Name != "nfltr-browser" || out.Components[1].UpdateAvailable || out.Components[1].Latest != "v9.9.9" {
		t.Fatalf("components = %+v", out.Components)
	}
	if bad := updateCmdIO([]string{"--with", "nope"}, &stdout, &stderr, &http.Client{}); bad != 1 || !strings.Contains(stderr.String(), "want relay or browser") {
		t.Fatalf("--with nope: rc=%d stderr=%s", bad, stderr.String())
	}
}
