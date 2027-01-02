// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"crypto"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// An init killed after it made keys and before it made the organisation
// (Ctrl-C, a lost terminal) asked the user, run again, to rm five key files
// by hand. Run again it now removes the files its marker says it made,
// says so, and makes the organisation; a file it did not make stays.
func TestInitRunAgainClearsWhatAStoppedInitMade(t *testing.T) {
	h := newHarness(t)
	if err := os.MkdirAll(h.env.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	rec := filepath.Join(h.tmp, "recovery.key")
	made := initMade(h.env.dir, "org", rec)
	if err := writeInitMarker(h.env.dir, made); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(h.env.dir, "root-org.key"), rec, rec + ".2", filepath.Join(h.env.dir, orgissuer.IssuerKeyFile)} { // the kill came after the issuer key
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := filepath.Join(h.env.dir, "root-other.key") // not the stopped init's: never removed
	if err := os.WriteFile(other, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 0 || !strings.Contains(out, "removed the files it had made") || !strings.Contains(out, filepath.Join(h.env.dir, orgissuer.IssuerKeyFile)) {
		t.Fatalf("init after a stopped init: exit %d, want it to clear the leftovers, say so and make the organisation\n%s%s", code, out, errs)
	}
	if !orgissuer.Exists(h.env.dir) {
		t.Fatal("init run again made no organisation")
	}
	if b, err := os.ReadFile(other); err != nil || string(b) != "keep" {
		t.Fatalf("init removed or changed a key it did not make: %v %q", err, b)
	}
	if b, err := os.ReadFile(rec); err != nil || string(b) == "x" {
		t.Fatalf("the recovery key is the stopped init's, not the new organisation's: %v", err)
	}
	if initStopped(h.env.dir) {
		t.Fatal("init left its marker")
	}
}

// A marker from a version that listed no files (or none at all) clears
// nothing: the leftovers are named to remove, as before.
func TestInitOldMarkerStillNamesTheLeftovers(t *testing.T) {
	h := newHarness(t)
	if err := os.MkdirAll(h.env.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.env.dir, initMarker), []byte("nfltr org init has not finished: run it again\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(h.env.dir, orgissuer.IssuerKeyFile)
	if err := os.WriteFile(left, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := h.run("", "init", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	if code != 1 || !strings.Contains(errs, "rm "+left) {
		t.Fatalf("init over an old marker: exit %d, want 1 naming rm %s\n%s%s", code, left, out, errs)
	}
	if _, err := os.Stat(left); err != nil {
		t.Fatalf("init removed a file no marker listed: %v", err)
	}
}

// An init refused on a recovery key's second file it would not write over
// refuses before it asks the root or makes anything.
func TestInitRefusesAnExistingSecondRecoveryKey(t *testing.T) {
	h := newHarness(t)
	rec := filepath.Join(h.tmp, "recovery.key")
	if err := os.WriteFile(rec+".2", []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 1 || !strings.Contains(errs, rec+".2 exists") || !strings.Contains(errs, "nfltr org init --recovery-out FILE") {
		t.Fatalf("init over an existing %s.2: exit %d\n%s%s", rec, code, out, errs)
	}
	if len(h.keys.summaries) != 0 {
		t.Fatalf("the refused init asked the root: %q", h.keys.summaries)
	}
	if b, _ := os.ReadFile(rec + ".2"); string(b) != "keep" {
		t.Fatal("init wrote over the second recovery key's file")
	}
}

// failingRoot's root signs n times, then fails: an init that fails after
// it wrote keys (the recovery keys, the issuer key) and before it made the
// organisation.
type failingRoot struct {
	*softRoot
	n int
}

type failingSigner struct {
	crypto.Signer
	left *int
}

func (s failingSigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	if *s.left--; *s.left < 0 {
		return nil, errors.New("the root is gone")
	}
	return s.Signer.Sign(r, d, o)
}

func (f *failingRoot) Create(label, summary string) (crypto.Signer, error) {
	k, err := f.softRoot.Create(label, summary)
	return failingSigner{k, &f.n}, err
}

// An init that fails part way leaves none of the keys it wrote: a re-run
// starts clean, with no rm by hand.
func TestInitThatFailsLeavesNoKeys(t *testing.T) {
	h := newHarness(t)
	f := &failingRoot{softRoot: h.keys, n: 4} // the root, recovery and issuer certificates, the member log's genesis
	h.env.roots = map[string]rootKeys{orgpki.RootSecureEnclave: f, orgpki.RootFile: f}
	rec := filepath.Join(h.tmp, "recovery.key")
	if code, out, errs := h.run("", "init", "--recovery-out", rec); code != 1 || !strings.Contains(errs, "the root is gone") {
		t.Fatalf("the failing init: exit %d\n%s%s", code, out, errs)
	}
	if _, err := os.Stat(rec); err == nil {
		t.Fatal("this test's init failed before it wrote the recovery key: raise n")
	}
	for _, p := range append(initMade(h.env.dir, "org", rec), filepath.Join(h.env.dir, initMarker)) {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("the failed init left %s", p)
		}
	}
}
