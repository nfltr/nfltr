// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// A command of the root's machine typed on a member machine names that
// machine, never nfltr org init: a member making a second organisation is
// no way on. A machine in no organisation is still told nfltr org init.
func TestRootCommandsOnAMemberNameTheRootsMachine(t *testing.T) {
	t.Parallel()
	member := newHarness(t)
	dir := filepath.Join(member.env.dir, "machine")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, orgmachine.CertFile), []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"access", "allow", "web", "web-1/pg"}, {"org", "audit-sink"}} {
		run := func(h *harness) (int, string) {
			if args[0] == "access" {
				code, _, errs := h.access(args[1:]...)
				return code, errs
			}
			code, _, errs := h.run("", args[1:]...)
			return code, errs
		}
		if code, errs := run(member); code == 0 || !strings.Contains(errs, "this machine is a member") || !strings.Contains(errs, "nothing was changed") {
			t.Errorf("%v on a member: exit %d, %s", args, code, errs)
		}
		if code, errs := run(newHarness(t)); code == 0 || !strings.Contains(errs, "no organisation on this machine: nfltr org init") {
			t.Errorf("%v with no organisation: exit %d, %s", args, code, errs)
		}
	}
}
