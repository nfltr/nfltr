// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLocalNamesKey: local_names: is on, off or a loopback stub address,
// and a file may hold it alone.
func TestLocalNamesKey(t *testing.T) {
	for v, want := range map[string]string{"on": "127.0.0.1:5053", "true": "127.0.0.1:5053", "off": "", "127.0.0.1:0": "127.0.0.1:0", "[::1]:53": "[::1]:53"} {
		if got, err := parseLocalNames(v); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", v, got, err, want)
		}
	}
	for _, v := range []string{"0.0.0.0:53", "10.0.0.1:53", "yes", "127.0.0.1"} {
		if _, err := parseLocalNames(v); err == nil {
			t.Errorf("%s accepted", v)
		}
	}
	p := filepath.Join(t.TempDir(), "names.yaml")
	if err := os.WriteFile(p, []byte("local_names: on\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(p, Common{})
	if err != nil || f.LocalNames != "127.0.0.1:5053" {
		t.Fatalf("Load: %+v %v", f, err)
	}
}
