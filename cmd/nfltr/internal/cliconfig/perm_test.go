// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliconfig

import (
	"os"
	"strings"
	"testing"
)

// A config file group or others can read warns with the command that
// fixes it; on Windows no warning: Go's mode there is 0666 or 0444 for
// every file (the ACL decides; the profile's grants only its owner), and
// chmod is no Windows command (found on a Windows laptop 2026-12-13: every command warned
// on the owner's laptop).
func TestConfigPermWarning(t *testing.T) {
	const p = "/h/.config/nfltr/nfltr.json"
	if w := configPermWarning(p, 0o644, "linux"); !strings.Contains(w, "chmod 600 "+p) {
		t.Errorf("0644 on linux: %q, want the chmod 600 step", w)
	}
	if w := configPermWarning(p, 0o600, "darwin"); w != "" {
		t.Errorf("0600: %q, want none", w)
	}
	for _, m := range []os.FileMode{0o666, 0o444} {
		if w := configPermWarning(`C:\Users\u\.config\nfltr\nfltr.json`, m, "windows"); w != "" {
			t.Errorf("%o on windows: %q, want none", m, w)
		}
	}
}
