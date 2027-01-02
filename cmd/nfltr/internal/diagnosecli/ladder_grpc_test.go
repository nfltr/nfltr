// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package diagnosecli

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

// With nothing listening, the ladder's gRPC row fails too: the channel is
// dialled until it connects, not created lazily (
// "✓ gRPC channel 0s" with the relay down), and the summary names a fix.
func TestLadderGRPCRowFailsWhenNothingListens(t *testing.T) {
	// A port the test holds: a probed free port can be taken by a parallel
	// package, and the row would then reach a stranger.
	addr := "127.0.0.1:" + strconv.Itoa(nfltrtestbin.RefusedPort(t))
	r, w, _ := os.Pipe()
	stdout := os.Stdout
	os.Stdout = w
	code := Ladder([]string{"--server", addr})
	os.Stdout = stdout
	_ = w.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(r)
	out := b.String()
	if code != 2 {
		t.Fatalf("exit %d, want 2\n%s", code, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "gRPC channel") && !strings.Contains(line, "✗") {
			t.Fatalf("gRPC row passed with nothing listening: %q\n%s", line, out)
		}
	}
	if !strings.Contains(out, "nfltr status") {
		t.Fatalf("no fix named:\n%s", out)
	}
}
