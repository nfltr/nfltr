// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func init() { stalltest.LongHandshake() }

// TestMain keeps these tests off every real relay and agent CLI the host or
// a node agent's environment points at, and fails the run when a test left
// a recovery key in the package directory: nfltr org init writes
// ./nfltr-recovery.key by default (under the harness's home), so a test runs it under t.Chdir(t.TempDir())
// or passes --recovery-out (two such keys were once committed from here).
func TestMain(m *testing.M) {
	code := agentcliguard.Run(m)
	if n := copyBehind.Load(); n != 0 {
		fmt.Fprintf(os.Stderr, "the relay's status copy was behind an issuer's answer %d times: the issuer must put its status before it answers (sendRules' wait is a safety net)\n", n)
		code = 1
	}
	if err := strayRecoveryKeys("."); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}
	os.Exit(code)
}

// strayRecoveryKeys reports the recovery key files (recoveryFile and its
// .N backups) in dir.
func strayRecoveryKeys(dir string) error {
	found, err := filepath.Glob(filepath.Join(dir, recoveryFile+"*"))
	if err != nil {
		return err
	}
	if len(found) > 0 {
		return fmt.Errorf("a test left %v in the package directory: run nfltr org init under t.Chdir(t.TempDir()) or with --recovery-out", found)
	}
	return nil
}

func TestStrayRecoveryKeysFindsAKey(t *testing.T) {
	dir := t.TempDir()
	if err := strayRecoveryKeys(dir); err != nil {
		t.Fatalf("empty dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, recoveryFile+".2"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := strayRecoveryKeys(dir); err == nil {
		t.Fatal("a recovery key in the directory was not reported")
	}
}
