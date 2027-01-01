// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// signedSafe is recovery_safe in the status h's issuer signs now.
func signedSafe(t *testing.T, h *harness) *bool {
	t.Helper()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	ss, err := iss.SignedStatus(h.clock())
	if err != nil {
		t.Fatal(err)
	}
	var st orgpki.Status
	if err := json.Unmarshal(ss.Body, &st); err != nil {
		t.Fatal(err)
	}
	return st.RecoverySafe
}

// nfltr org init asks once whether both recovery keys are in a safe place.
// A no is asked again by the next nfltr org init and nfltr status reminds;
// a yes while a file is still on this machine is not taken; a yes after is
// kept, asked no more, and all the issuer's status says of it is yes.
func TestInitAsksWhetherTheRecoveryKeysAreSafe(t *testing.T) {
	t.Parallel()
	h, ty := fileHarness(t)
	h.setNow(time.Now())
	h.env.tty = func() bool { return true }
	answer, asked := false, 0
	h.env.confirm = func(prompt string) (bool, error) {
		if !strings.Contains(prompt, "Are both recovery keys in a safe place") {
			t.Errorf("asked %q", prompt)
		}
		asked++
		return answer, nil
	}
	open := func(step, out, want string, asks int) {
		t.Helper()
		if asked != asks || !strings.Contains(out, want) {
			t.Fatalf("%s: asked %d times, want %d; want %q in\n%s", step, asked, asks, want, out)
		}
		if RecoveryReminder(h.env.dir) == "" || orgissuer.RecoverySafe(h.env.dir) {
			t.Fatalf("%s: no reminder while the keys are not safe", step)
		}
		if s := signedSafe(t, h); s == nil || *s {
			t.Fatalf("%s: the signed status says recovery_safe %v, want false", step, s)
		}
	}
	const later = "run nfltr org init and say so"
	open("init, a no", h.ok("init"), later, 1)
	rec := filepath.Join(h.home, "nfltr-recovery", recoveryFile)
	open("again, a no", h.ok("init"), "still on this machine: "+rec+" "+rec+".2", 2)
	answer = true
	open("a yes with both files here", h.ok("init"), "Not yet: still on this machine: "+rec, 3)
	if err := os.Remove(rec); err != nil {
		t.Fatal(err)
	}
	open("a yes with the second file here", h.ok("init"), "Not yet: still on this machine: "+rec+".2", 4)
	if err := os.Remove(rec + ".2"); err != nil {
		t.Fatal(err)
	}
	answer = false
	open("a no with both files gone", h.ok("init"), later, 5)
	answer = true
	if out := h.ok("init"); asked != 6 || !strings.Contains(out, "Noted: both recovery keys are safe") {
		t.Fatalf("a yes: asked %d times\n%s", asked, out)
	}
	if fi, err := os.Stat(filepath.Join(h.env.dir, orgissuer.RecoverySafeFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the answer's file: %v %v", fi, err)
	}
	if s := signedSafe(t, h); s == nil || !*s || RecoveryReminder(h.env.dir) != "" {
		t.Fatalf("after a yes the status says %v, the reminder %q", s, RecoveryReminder(h.env.dir))
	}
	if h.ok("init"); asked != 6 {
		t.Fatalf("asked again after a yes (%d times)", asked)
	}
	if len(ty.prompts) != 2 {
		t.Fatalf("the question asked for the root's passphrase: %q", ty.prompts)
	}
}

// Files named with --recovery-out: under the home they are on this machine
// still, elsewhere (a USB key) they are where they belong.
func TestRecoveryOutElsewhereIsSafe(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, dir string
		safe      bool
	}{{"under the home", "home/keys", false}, {"a USB key", "usb", true}} {
		h, _ := fileHarness(t)
		h.setNow(time.Now())
		h.env.tty, h.env.confirm = func() bool { return true }, func(string) (bool, error) { return true, nil }
		dir := filepath.Join(h.tmp, filepath.FromSlash(c.dir))
		if err := os.MkdirAll(dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
			t.Fatal(err)
		}
		out := h.ok("init", "--recovery-out", filepath.Join(dir, "r.key"))
		if got := orgissuer.RecoverySafe(h.env.dir); got != c.safe {
			t.Errorf("%s: a yes is kept: %v, want %v\n%s", c.name, got, c.safe, out)
		}
	}
}

// With no terminal, or one that ends, nothing is asked twice or kept: the
// line names the command that asks.
func TestRecoveryQuestionNeedsATerminal(t *testing.T) {
	t.Parallel()
	for _, tty := range []bool{false, true} {
		h, _ := fileHarness(t)
		h.setNow(time.Now())
		h.env.tty = func() bool { return tty }
		h.env.confirm = func(string) (bool, error) {
			if !tty {
				t.Error("asked with no terminal")
			}
			return true, io.EOF
		}
		// Outside the home, so only the lost answer keeps it open.
		if out := h.ok("init", "--recovery-out", filepath.Join(h.tmp, "r.key")); !strings.Contains(out, "run nfltr org init and say so") || orgissuer.RecoverySafe(h.env.dir) {
			t.Fatalf("tty %v:\n%s", tty, out)
		}
	}
}

// A machine without the root (the issuer moved to it) is not asked about
// keys it never had, and its status says nothing of them.
func TestNoRecoveryQuestionWithoutTheRoot(t *testing.T) {
	t.Parallel()
	h, _ := fileHarness(t)
	h.setNow(time.Now())
	h.ok("init")
	if err := os.Remove(filepath.Join(h.env.dir, "root-org.key")); err != nil {
		t.Fatal(err)
	}
	h.env.tty = func() bool { return true }
	h.env.confirm = func(string) (bool, error) { t.Error("asked"); return false, errors.New("asked") }
	h.ok("init")
	if s := signedSafe(t, h); s != nil || RecoveryReminder(h.env.dir) != "" {
		t.Fatalf("status %v, reminder %q, want neither", s, RecoveryReminder(h.env.dir))
	}
}
