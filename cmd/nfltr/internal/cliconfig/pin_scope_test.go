// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliconfig

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// defaultTransportMutation is code that changes Go's process-wide HTTP
// transport: assigning it, its TLS config, or taking it (not a Clone) into
// a variable in a file that sets a TLSClientConfig.
var (
	defaultTransportMutation = regexp.MustCompile(`http\.DefaultTransport\s*=[^=]|http\.DefaultTransport\.\(\*http\.Transport\)\.TLSClientConfig\s*=`)
	defaultTransportBound    = regexp.MustCompile(`=\s*http\.DefaultTransport\.\(\*http\.Transport\)($|[^.])`)
	setsTLSClientConfig      = regexp.MustCompile(`\.TLSClientConfig\s*=[^=]`)
)

// pinScopeAllowed are the files that may still configure the default
// transport, each with its reason.
var pinScopeAllowed = map[string]string{
	"cmd/tools/relay-" + "soak/main.go": "a soak tool's own process: every client of the run verifies the one relay under test (-relay-ca); not shipped",
}

// TestNoCodeConfiguresTheDefaultTransportTLS: the relay certificate pin is
// scoped to the relay's own clients (relaytrust.Transport, grpcclient), not
// put into http.DefaultTransport for the whole process, where the first pin
// was kept and every other client trusted it (the second
// run of TestMachineCertificateThroughTheRelay was refused its relay's
// certificate). Shipped code here and the github.com/nfltr modules it
// vendors never configure the default transport.
func TestNoCodeConfiguresTheDefaultTransportTLS(t *testing.T) {
	root := moduleRoot(t)
	var found []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			const nfltrVendor = "vendor/github.com/nfltr/"
			vendorOutOfScope := strings.HasPrefix(rel, "vendor/") && !strings.HasPrefix(nfltrVendor, rel+"/") && !strings.HasPrefix(rel+"/", nfltrVendor)
			if d.Name() == ".git" || d.Name() == "node_modules" || vendorOutOfScope {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path) // #nosec G304,G122 -- this module's own source tree
		if err != nil {
			return err
		}
		src := string(b)
		if defaultTransportMutation.MatchString(src) || defaultTransportBound.MatchString(src) && setsTLSClientConfig.MatchString(src) {
			if _, ok := pinScopeAllowed[rel]; !ok {
				found = append(found, rel)
			}
		} else if _, ok := pinScopeAllowed[rel]; ok {
			t.Errorf("%s is allowed to configure http.DefaultTransport but no longer does: drop it from pinScopeAllowed", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Fatalf("code configures http.DefaultTransport (a relay pin belongs to the relay's own client: relaytrust.Transport):\n%s", strings.Join(found, "\n"))
	}
}

// moduleRoot is the directory of this module's go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test's directory")
		}
		dir = parent
	}
}
