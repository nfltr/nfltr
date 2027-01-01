// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfltrtestbin

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A reused NFLTR_TEST_BIN built without the test tags (an nfltr whose
// Secure Enclave is the Mac's real one) is refused, naming the build;
// one built with them is used.
func TestReusedBinaryNeedsTheTestTags(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	tags, err := Tags(root)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tags, "nfltr_fakeenclave") {
		t.Fatalf("scripts/nfltr-test-tags %q has no nfltr_fakeenclave", tags)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	build := func(name string, args ...string) string {
		out := filepath.Join(dir, name)
		cmd := exec.Command("go", append(append([]string{"build"}, args...), "-o", out, ".")...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, b)
		}
		return out
	}
	untagged := build("untagged")
	err = checkTags(untagged, tags)
	if err == nil || !strings.Contains(err.Error(), "nfltr_fakeenclave") || !strings.Contains(err.Error(), `go build -mod=vendor -tags "$(cat scripts/nfltr-test-tags)"`) {
		t.Fatalf("an untagged reused binary: %v; want a refusal naming the build", err)
	}
	if err := checkTags(build("tagged", "-tags", "democlock,"+tags), tags); err != nil {
		t.Fatalf("a binary built with the test tags: %v", err)
	}
}
