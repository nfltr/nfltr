// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestIssuerServicesAreJoined guards the tests' issuer services: a Service run on t.Context()
// in a goroutine nobody waits for still writes into the issuer's
// directory after the test, and TempDir's cleanup then fails "directory
// not empty" (r97: TestAccessLogShowsAGrantSession, grantSetup). Each
// such goroutine signals its end (defer close(done) or done <-), so a
// t.Cleanup can join it before TempDir's.
func TestIssuerServicesAreJoined(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(b), "\n")
		for i, l := range lines {
			if !strings.Contains(l, "orgenrol.Service{") || strings.Contains(l, "done <-") {
				continue
			}
			if i == 0 || !strings.Contains(lines[i-1], "defer close(done)") {
				t.Errorf("%s:%d: an issuer Service in a goroutine nothing joins: defer close(done) and t.Cleanup(func() { <-done })", f, i+1)
			}
		}
	}
}
