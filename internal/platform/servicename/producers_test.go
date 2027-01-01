// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package servicename

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hostnameUsesNotNames are the files that read os.Hostname for something
// other than a name an agent registers as, or whose name is made from it
// elsewhere through Of.
var hostnameUsesNotNames = map[string]string{
	"cmd/nfltr/internal/catcli/machinename.go": "machineName is what a person reads: whose inbox a link is",
	"cmd/nfltr/internal/agenthold/hold.go":     "replacedBy tells a person which machine stopped",
}

// TestDefaultNameProducersUseOf fails when a file derives a name from the
// hostname without Of: a dotted or long hostname then makes an agent name
// the relay refuses (agent name not allowed for this credential).
func TestDefaultNameProducersUseOf(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path) // #nosec G304 -- this repository's own sources
			if err != nil || !strings.Contains(string(src), "os.Hostname()") {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			if _, ok := hostnameUsesNotNames[rel]; !ok && !strings.Contains(string(src), "servicename.Of(") {
				t.Errorf("%s reads os.Hostname() and never calls servicename.Of: route the name it derives through it (or list the file here with why it is not a name)", rel)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for rel := range hostnameUsesNotNames {
		if src, err := os.ReadFile(filepath.Join(root, rel)); err != nil || !strings.Contains(string(src), "os.Hostname()") {
			t.Errorf("stale entry %s: it no longer reads os.Hostname()", rel)
		}
	}
}
