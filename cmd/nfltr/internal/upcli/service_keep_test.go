// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An up file with nothing in it (nfltr daemon's daemon.yaml) loads and
// runs until stopped, publishing nothing: the process keeps the machine's
// certificates (spec/identity/Keep.tla).
func TestUpEmptyConfigKeeps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.yaml")
	if err := os.WriteFile(path, []byte("# nothing here yet\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(path, Common{})
	if err != nil {
		t.Fatalf("Load(empty) = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- Run(ctx, f, &out, RunOptions{}) }()
	select {
	case err := <-done:
		t.Fatalf("Run returned before it was stopped: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run = %v", err)
	}
	if !strings.Contains(out.String(), "keeping this machine's certificates") {
		t.Fatalf("stdout = %q", out.String())
	}
}
