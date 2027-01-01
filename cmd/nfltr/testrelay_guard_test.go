// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

// TestTestBinaryNeverDialsHostedRelay: the tests' nfltr, run with no relay
// named, dials cliconfig.NoTestRelay, never the production relay (a test
// without --relay once reached nfltr.xyz).
func TestTestBinaryNeverDialsHostedRelay(t *testing.T) {
	bin := nfltrtestbin.Build(t)
	home := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "status")
	cmd.Env = []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home, "NFLTR_STATE_DIR=" + home, "TMPDIR=" + home,
		"NFLTR_CONFIG=" + home + "/nfltr.json", "PATH=" + home, "NO_COLOR=1", "NFLTR_TEST_FAKE_ENCLAVE=1"}
	cmd.Dir, cmd.WaitDelay = home, 20*time.Second // only against a child that keeps the pipe
	out, _ := cmd.CombinedOutput()
	s := string(out)
	host := strings.TrimSuffix(cliconfig.NoTestRelay, ":443")
	if !strings.Contains(s, host) || strings.Contains(s, "nfltr.xyz:443") || strings.Contains(s, "https://nfltr.xyz") {
		t.Fatalf("nfltr status with no relay named must dial %s, never nfltr.xyz:\n%s", host, s)
	}
}
