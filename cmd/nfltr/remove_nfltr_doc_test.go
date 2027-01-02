// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Getting Started's "Remove nfltr" stays true (a documented removal): the one background
// service nfltr installs (launchd job, systemd unit, cron entry) is nfltr
// service's (internal/agentsvc), and the removal runs
// nfltr daemon uninstall first. That it deletes every binary
// install.sh installs is checked beside install.sh.
func TestRemoveNfltrDocIsTrue(t *testing.T) {
	guide, err := os.ReadFile(filepath.Join("..", "..", "web", "docs", "guides", "00-getting-started.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, remove, ok := strings.Cut(string(guide), "## 8. Remove nfltr\n")
	if !ok {
		t.Fatal(`Getting Started has no "## 8. Remove nfltr"`)
	}
	if !strings.Contains(remove, "$ nfltr daemon uninstall") {
		t.Error(`"Remove nfltr" does not run nfltr daemon uninstall`)
	}
	service := regexp.MustCompile(`LaunchAgents|launchctl (load|bootstrap)|systemctl (--user )?enable|systemd/user|crontab`)
	err = filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Dir(path) == filepath.Join("internal", "agentsvc") {
			return err
		}
		b, err := os.ReadFile(path)
		if err == nil && service.Match(b) {
			t.Errorf("%s installs a background service: Remove nfltr in Getting Started must stop it", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
