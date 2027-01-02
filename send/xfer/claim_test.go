// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// TestDeviceClaim: a device's claim of an address is the same at each try,
// also when many begin at once with no secret there yet; another address's, or
// another device's, is another; a file that is no secret is said, never
// replaced.
func TestDeviceClaim(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "nfltr", "link-device")
	claims := make([]string, 16)
	var wg sync.WaitGroup
	for i := range claims {
		wg.Go(func() {
			c, err := DeviceClaim(file, "nf1a")
			if err != nil {
				t.Error(err)
			}
			claims[i] = c
		})
	}
	wg.Wait()
	for _, c := range claims {
		if c != claims[0] || len(c) != 64 {
			t.Fatalf("claims differ: %q", claims)
		}
	}
	if es, _ := os.ReadDir(filepath.Dir(file)); len(es) != 1 {
		t.Fatalf("left beside it: %v", es)
	}
	if fi, err := os.Stat(file); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v, want 0600", fi, err)
	}
	if b, _ := os.ReadFile(file); strings.Contains(string(b), claims[0]) {
		t.Fatal("the file holds a claim")
	}
	other, err := DeviceClaim(file, "nf1b")
	must(t, err)
	device, err := DeviceClaim(file+"2", "nf1a")
	must(t, err)
	if other == claims[0] || device == claims[0] || NewClaim() == NewClaim() {
		t.Fatal("another address, device or call has the same claim")
	}
	must(t, os.WriteFile(file, []byte("short\n"), 0o600))
	if c, err := DeviceClaim(file, "nf1a"); err == nil || c != "" || !strings.Contains(err.Error(), "delete it") {
		t.Fatalf("a file that is no secret: %q %v", c, err)
	}
}
