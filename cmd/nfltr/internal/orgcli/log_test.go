// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// logLine is the line nfltr org status prints of the issuer's log, which
// it verifies; status's exit code is not checked (in the harness nothing
// serves the issuer, so it exits 1).
func (h *harness) logLine() string {
	h.t.Helper()
	_, out, errs := h.run("", "status")
	for l := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(l, "log: verified ") {
			return l
		}
	}
	h.t.Fatalf("nfltr org status prints no log line:\n%s%s", out, errs)
	return ""
}

// logFile is the issuer's log as it is on disk, the file nfltr org status
// names.
func (h *harness) logFile() string {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join(h.env.dir, orgissuer.LogFile)) // #nosec G304 -- the test's own directory
	if err != nil {
		h.t.Fatal(err)
	}
	return string(data)
}

// nfltr org status verifies the issuer's log: the verify line names the
// entries, the head, the last root checkpoint and the log's file (a
// rewritten line: TestOrgCommands's end).
func TestStatusVerifiesTheLog(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	h.ok("token", "--name", "web-1", "--group", "web")
	l := h.logLine()
	path := filepath.Join(h.env.dir, orgissuer.LogFile)
	if !strings.Contains(l, " entries; head ") || !strings.Contains(l, "; last root checkpoint ") || !strings.HasSuffix(l, " ("+path+")") {
		t.Fatalf("log line: %q", l)
	}
}
