// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// nfltr login --join takes the relay and the enrolment from the code or
// invite: with another source of either it refuses before anything, and
// an empty file is refused naming the flag.
func TestLoginJoinRefusals(t *testing.T) {
	configTestSetup(t)
	f := filepath.Join(t.TempDir(), "join.code")
	if err := os.WriteFile(f, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		rc   int
		want string
	}{
		{[]string{"login", "--join", f, "--code-file", f}, 1, "--join: the file is empty"},
		{[]string{"login", "--join", f, "--relay", "127.0.0.1:1"}, 2, "run nfltr login --join FILE|- alone"},
		{[]string{"login", "--join", f}, 1, "--join: the file is empty"},
	} {
		if _, stderr, rc := captureConfigCmd(t, c.args); rc != c.rc || !strings.Contains(stderr, c.want) {
			t.Fatalf("%q: exit %d, want %d naming %q\n%s", c.args, rc, c.rc, c.want, stderr)
		}
	}
}

// A wrong line pasted at nfltr login --join, or half an invite, is refused
// before the browser opens: this machine would sign in at nfltr.xyz first,
// whatever relay the invite was for.
func TestLoginJoinRefusesWhatIsNoInviteBeforeTheSignIn(t *testing.T) {
	//serial: the browser step is a package variable
	configTestSetup(t)
	orig := loginOpenBrowser
	loginOpenBrowser = func(u string) error { t.Errorf("the browser opened %s", u); return nil }
	t.Cleanup(func() { loginOpenBrowser = orig })
	for _, text := range []string{
		"invited ana@example.com as member until 2027-01-02T16:38:30Z.",
		"invite nfltr-org-invite-v1.o-abc.def root sha256:12",
		"nfltr-join-v1.not-a-code",
	} {
		f := filepath.Join(t.TempDir(), "invite")
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, stderr, rc := captureConfigCmd(t, []string{"login", "--timeout", "1s", "--join", f})
		if rc != 1 || !strings.Contains(stderr, "paste the whole") || !strings.Contains(stderr, "then run nfltr login --join "+f+" again; nothing was changed") {
			t.Errorf("%q: exit %d, want 1 and the next command\n%s", text, rc, stderr)
		}
	}
}
