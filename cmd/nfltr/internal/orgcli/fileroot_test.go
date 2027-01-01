// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// typist answers the file root's passphrase prompts, as the owner at the
// terminal would, and counts them.
type typist struct {
	answer  string
	prompts []string
	during  func() // at each prompt, while the owner types
}

func (ty *typist) passphrase(prompt string) ([]byte, error) {
	ty.prompts = append(ty.prompts, prompt)
	if ty.during != nil {
		ty.during()
	}
	return []byte(ty.answer), nil
}

const goodPass = "correct horse battery staple"

// fileHarness is an owner off a Mac: init's default is the file root.
func fileHarness(t *testing.T) (*harness, *typist) {
	h := newHarness(t)
	ty := &typist{answer: goodPass}
	h.env.roots = map[string]rootKeys{orgpki.RootFile: fileRoot{dir: h.env.dir, passphrase: ty.passphrase}}
	return h, ty
}

func (h *harness) logLines() int {
	data, _ := os.ReadFile(filepath.Join(h.env.dir, orgissuer.LogFile))
	return strings.Count(string(data), "\n")
}

// Init, renew and rotate on the file root: one passphrase per signature
// (and two to make a key; one for a renewal's signatures), the kind recorded, the files 0600.
func TestFileRootInitRenewRotate(t *testing.T) {
	h, ty := fileHarness(t)
	rec := filepath.Join(h.tmp, "recovery.key")
	h.ok("init", "--groups", "web", "--recovery-out", rec)
	if len(ty.prompts) != 2 || !strings.HasPrefix(ty.prompts[0], "New passphrase") || ty.prompts[1] != "The passphrase again: " {
		t.Fatalf("init prompts %q, want new and again only", ty.prompts)
	}
	root := filepath.Join(h.env.dir, "root-org.key")
	if fi, err := os.Stat(root); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("root file: %v %v", fi, err)
	}
	if data, _ := os.ReadFile(root); strings.Contains(string(data), "PRIVATE") {
		t.Fatal("the root file holds a clear private key")
	}
	if out := h.logFile(); !strings.Contains(out, `"root_kind":"file"`) {
		t.Fatalf("the init line records no root kind:\n%s", out)
	}

	ty.prompts = nil
	h.setNow(h.clock().Add(time.Minute)) // a renewal ends after the current certificate
	h.ok("issuer", "renew")
	if len(ty.prompts) != 1 {
		t.Fatalf("renew prompts %q, want one for the renewal's two signatures (OneTouchRenew)", ty.prompts)
	}
	recData := bothKeys(t, rec)
	h.setNow(h.clock().Add(time.Hour))
	ty.prompts = nil
	if code, _, errs := h.run(recData, "rotate", "--recovery-key-file", "-"); code != 0 {
		t.Fatalf("rotate: exit %d %s", code, errs)
	}
	if len(ty.prompts) != 2 {
		t.Fatalf("rotate prompts %q, want new and again: the key it made signs the rules, the issuer and the checkpoint", ty.prompts)
	}
	ty.prompts = nil
	h.setNow(h.clock().Add(time.Minute))
	h.ok("issuer", "renew") // the new root, of the same kind
	if len(ty.prompts) != 1 {
		t.Fatalf("renew after rotate prompts %q, want one", ty.prompts)
	}
	h.logLine()
}

func TestFileRootWrongPassphraseRefused(t *testing.T) {
	h, ty := fileHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	before := h.logLines()
	ty.answer = "incorrect horse battery staple"
	if code, _, errs := h.run("", "issuer", "renew"); code != 1 || !strings.Contains(errs, "wrong passphrase") {
		t.Fatalf("renew with a wrong passphrase: exit %d %s", code, errs)
	}
	if h.logLines() != before {
		t.Fatal("a refused signature wrote the log")
	}
}

func TestFileRootRefusesReadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows keeps the file's access in its ACL, not its mode")
	}
	h, _ := fileHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	if err := os.Chmod(filepath.Join(h.env.dir, "root-org.key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := h.run("", "issuer", "renew"); code != 1 || !strings.Contains(errs, "want 0600") {
		t.Fatalf("renew with a 0644 root file: exit %d %s", code, errs)
	}
}

func TestFileRootNewPassphrase(t *testing.T) {
	h, ty := fileHarness(t)
	ty.answer = "short"
	if code, _, errs := h.run("", "init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "r")); code != 1 || !strings.Contains(errs, "fewer than") {
		t.Fatalf("a short passphrase: exit %d %s", code, errs)
	}
	// Two answers that differ.
	n := 0
	h.env.roots[orgpki.RootFile] = fileRoot{dir: h.env.dir, passphrase: func(string) ([]byte, error) {
		n++
		return []byte(strings.Repeat("x", 11+n)), nil
	}}
	if code, _, errs := h.run("", "init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "r")); code != 1 || !strings.Contains(errs, "differ") {
		t.Fatalf("differing passphrases: exit %d %s", code, errs)
	}
}

// The root signs outside the issuer directory's lock: a renewal waiting at
// its passphrase (or Touch ID) leaves the issuer service answering
// enrolments and renewals, each of which takes that lock; one held for
// minutes made an issuer answer after the machine's join had given up.
func TestIssuerRenewPromptsOutsideTheLock(t *testing.T) {
	h, ty := fileHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	var held int
	ty.during = func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if s, err := orgissuer.Lock(h.env.dir); err == nil {
				s.Unlock()
			}
		}()
		select {
		case <-done:
		case <-stalltest.After(5 * time.Second):
			held++
		}
	}
	ty.prompts = nil
	h.setNow(h.clock().Add(time.Minute))
	if out := h.ok("issuer", "renew"); !strings.Contains(out, "issuer renewed") {
		t.Fatalf("renew printed %q", out)
	}
	if held != 0 || len(ty.prompts) != 1 {
		t.Fatalf("%d of %d prompts under the issuer's lock, want none of 1", held, len(ty.prompts))
	}
	h.logLine()
}

// A rotation makes its new root (the new passphrase, twice) with the issuer
// directory's lock released, as a renewal signs: the issuer service keeps
// answering while the owner types. The new root's two signatures (its
// issuer, the checkpoint) are made under the lock with the key the new
// root holds: no prompt there.
func TestRotateMakesTheNewRootOutsideTheLock(t *testing.T) {
	h, ty := fileHarness(t)
	rec := filepath.Join(h.tmp, "recovery.key")
	h.ok("init", "--groups", "web", "--recovery-out", rec)
	var under []bool
	ty.during = func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if s, err := orgissuer.Lock(h.env.dir); err == nil {
				s.Unlock()
			}
		}()
		select {
		case <-done:
			under = append(under, false)
		case <-stalltest.After(2 * time.Second):
			under = append(under, true)
		}
	}
	recData := bothKeys(t, rec)
	h.setNow(h.clock().Add(time.Hour))
	ty.prompts = nil
	if code, _, errs := h.run(recData, "rotate", "--recovery-key-file", "-"); code != 0 {
		t.Fatalf("rotate: exit %d %s", code, errs)
	}
	if len(under) != 2 || under[0] || under[1] {
		t.Fatalf("rotate prompts %q under the issuer's lock %v: want the new root's two (new, again) outside it", ty.prompts, under)
	}
	h.logLine()
}

// org's help says what init asks: with --root file the passphrase twice
// (new, again; its two signatures use the key it just made:
// TestFileRootInitRenewRotate counts them).
func TestOrgHelpCountsInitsPassphrases(t *testing.T) {
	for _, want := range []string{"asks the passphrase twice", "the root's own certificate and the issuer's", "forgotten when init ends"} {
		if !strings.Contains(strings.Join(strings.Fields(usage), " "), want) {
			t.Errorf("org help lacks %q", want)
		}
	}
}

// A signature by the file root with no terminal (a script, ssh without
// -t) said only "...none is attached; nothing was signed": the next step
// was in the docs. It now names it: run it in a terminal, or over ssh -t.
func TestFileRootNoTerminalNamesTheWayOn(t *testing.T) {
	h, _ := fileHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	h.env.roots[orgpki.RootFile] = fileRoot{dir: h.env.dir, passphrase: func(string) ([]byte, error) {
		return nil, noTerminal{errors.New("the file root's passphrase is read from a terminal, and none is attached")}
	}}
	if code, _, errs := h.run("", "issuer", "renew"); code != 1 || !strings.Contains(errs, "run it in a terminal (or over ssh -t)") || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("renew with no terminal: exit %d %s", code, errs)
	}
}
