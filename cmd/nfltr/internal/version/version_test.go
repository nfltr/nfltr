// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package version

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
)

func TestVersionDefaultPrintsText(t *testing.T) {
	stdout := captureVersionStdout(t, func() {
		if rc := VersionCmd(nil); rc != 0 {
			t.Fatalf("VersionCmd(nil) = %d, want 0", rc)
		}
	})
	if strings.HasPrefix(strings.TrimSpace(stdout), "{") {
		t.Fatalf("default version output looks like JSON: %q", stdout)
	}
	if !strings.Contains(stdout, "nfltr") {
		t.Fatalf("default version output missing nfltr banner: %q", stdout)
	}
	if !strings.Contains(stdout, buildVersion) {
		t.Fatalf("default version output missing buildVersion %q: %q", buildVersion, stdout)
	}
}

func TestVersionJSON(t *testing.T) {
	stdout := captureVersionStdout(t, func() {
		if rc := VersionCmd([]string{"--json"}); rc != 0 {
			t.Fatalf("VersionCmd(--json) = %d, want 0", rc)
		}
	})
	var got map[string]string
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("json unmarshal: %v; stdout=%q", err, stdout)
	}
	for _, key := range []string{"version", "git_sha", "build_date"} {
		if _, ok := got[key]; !ok {
			t.Fatalf("JSON missing key %q; got=%v", key, got)
		}
	}
	if got["version"] != CurrentVersionBuildInfo().Version {
		t.Fatalf("version = %q, want current build info version %q", got["version"], CurrentVersionBuildInfo().Version)
	}
	// The CLI is SaaS; its output never names the source repository.
	if _, ok := got["source"]; ok {
		t.Fatalf("JSON has a source key: %v", got)
	}
}

// A release names the commit of the public source it is built from, in both
// forms, after the line nfltr update reads the version from; a local build
// has no such line.
func TestVersionPublicCommit(t *testing.T) {
	//serial: PublicCommit is a package variable
	const commit = "0123456789abcdef0123456789abcdef01234567"
	if s := formatVersionText(VersionBuildInfo{Version: "v1.2.3", PublicCommit: commit}); s != "nfltr v1.2.3\npublic commit: "+commit+"\n" {
		t.Errorf("text: %q", s)
	}
	if s := formatVersionText(VersionBuildInfo{Version: "v1.2.3"}); s != "nfltr v1.2.3\n" {
		t.Errorf("text without one: %q", s)
	}
	old := PublicCommit
	t.Cleanup(func() { PublicCommit = old })
	for _, c := range []string{commit, ""} {
		PublicCommit = c
		var got map[string]string
		out := captureVersionStdout(t, func() { VersionCmd([]string{"--json"}) })
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if v, ok := got["public_commit"]; v != c || ok != (c != "") {
			t.Errorf("json with %q: %q", c, out)
		}
	}
}

func TestVersionEmptyBuildVersionFallback(t *testing.T) {
	info := versionBuildInfoFromDebug("", "", "", nil)
	if info.Version != "dev" {
		t.Fatalf("version = %q, want dev when buildVersion ldflag is unset", info.Version)
	}
}

func TestVersionBuildInfoUsesGoVCSMetadataForDevFreshness(t *testing.T) {
	info := versionBuildInfoFromDebug("dev", "", "", &debug.BuildInfo{
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "abcdef1234567890abcdef"},
			{Key: "vcs.time", Value: "2026-06-25T01:26:48Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	})
	if info.Version != "dev-abcdef1" {
		t.Fatalf("version = %q, want dev short-SHA freshness marker", info.Version)
	}
	if info.GitSHA != "abcdef1234567890abcdef" {
		t.Fatalf("git_sha = %q, want Go VCS revision", info.GitSHA)
	}
	if info.BuildDate != "2026-06-25T01:26:48Z" {
		t.Fatalf("build_date = %q, want Go VCS time", info.BuildDate)
	}
	if info.VCSModified != "true" {
		t.Fatalf("vcs_modified = %q, want true", info.VCSModified)
	}
}

func TestVersionBuildInfoPrefersReleaseLdflags(t *testing.T) {
	info := versionBuildInfoFromDebug("v1.2.3", "release-sha", "2026-01-02T03:04:05Z", &debug.BuildInfo{
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "abcdef1234567890abcdef"},
			{Key: "vcs.time", Value: "2026-06-25T01:26:48Z"},
		},
	})
	if info.Version != "v1.2.3" || info.GitSHA != "release-sha" || info.BuildDate != "2026-01-02T03:04:05Z" {
		t.Fatalf("info = %+v, want release ldflags preserved", info)
	}
}

func TestVersionExitsZero(t *testing.T) {
	if rc := VersionCmd(nil); rc != 0 {
		t.Fatalf("VersionCmd(nil) exit = %d, want 0", rc)
	}
	if rc := VersionCmd([]string{"--json"}); rc != 0 {
		t.Fatalf("VersionCmd(--json) exit = %d, want 0", rc)
	}
}

// captureVersionStdoutMu serializes tests in this package that redirect
// os.Stdout; scoped to this package's own test binary, so it does not need
// to share a lock with package main.
var captureVersionStdoutMu sync.Mutex

func captureVersionStdout(t *testing.T, cb func()) string {
	t.Helper()
	captureVersionStdoutMu.Lock()
	defer captureVersionStdoutMu.Unlock()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	done := make(chan []byte, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.Bytes()
	}()
	cb()
	_ = w.Close()
	os.Stdout = old
	return string(<-done)
}
