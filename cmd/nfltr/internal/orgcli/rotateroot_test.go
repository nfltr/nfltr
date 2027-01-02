// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/secureenclave"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// rootKeyFiles are the root-*.key files in dir: the file roots made there.
func rootKeyFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "root-*.key"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// linesAfter is the log's lines after the first before.
func (h *harness) linesAfter(before int) string {
	lines := strings.Split(strings.TrimSpace(h.logFile()), "\n")
	return strings.Join(lines[before:], "\n")
}

// org rotate --root secure-enclave on a machine with no Enclave is refused
// before anything is read, asked or made, naming --root file.
func TestRotateRootSecureEnclaveRefusedWithoutAnEnclave(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(t *testing.T) (*harness, *typist, *fakeSE)
	}{
		{"no Enclave known (not a Mac)", func(t *testing.T) (*harness, *typist, *fakeSE) {
			h, ty := fileHarness(t)
			return h, ty, nil
		}},
		{"Enclave unavailable", func(t *testing.T) (*harness, *typist, *fakeSE) {
			se := &fakeSE{}
			h, ty := macHarness(t, se)
			return h, ty, se
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, ty, se := c.setup(t)
			rec := filepath.Join(h.tmp, "recovery.key")
			h.ok("init", "--groups", "web", "--recovery-out", rec)
			if se != nil {
				se.avail = secureenclave.ErrUnavailable
				se.approvals = nil
			}
			ty.prompts = nil
			before, keys := h.logFile(), rootKeyFiles(t, h.env.dir)
			code, out, errs := h.run("", "rotate", "--recovery-key-file", rec, "--root", "secure-enclave")
			if code == 0 || !strings.Contains(errs, "nfltr org rotate --recovery-key-file FILE --root file") || !strings.Contains(errs, "nothing was made") {
				t.Fatalf("rotate --root secure-enclave with no Enclave: exit %d, want a refusal naming --root file\n%s%s", code, out, errs)
			}
			if len(ty.prompts) != 0 || (se != nil && len(se.approvals) != 0) {
				t.Fatalf("the refusal asked: prompts %q", ty.prompts)
			}
			if h.logFile() != before || len(rootKeyFiles(t, h.env.dir)) != len(keys) {
				t.Fatal("the refused rotate changed the organisation")
			}
		})
	}
}

// Enclave -> file -> (default: keeps file) -> Enclave, each kind change
// by its flag: the file root's passphrase twice, a plain word that the
// root is now a file that can be copied off this machine, and the next
// step (back up the file, nfltr org status).
func TestRotateEnclaveToFileAndBack(t *testing.T) {
	se := &fakeSE{}
	h, ty := macHarness(t, se)
	rec := filepath.Join(h.tmp, "recovery.key")
	h.ok("init", "--groups", "web", "--recovery-out", rec)

	before := h.logLines()
	se.approvals, ty.prompts = nil, nil
	h.setNow(h.clock().Add(time.Hour))
	code, out, errs := h.run("", "rotate", "--recovery-key-file", rec, "--root", "file")
	if code != 0 {
		t.Fatalf("rotate --root file: exit %d\n%s%s", code, out, errs)
	}
	if len(ty.prompts) != 2 || !strings.HasPrefix(ty.prompts[0], "New passphrase") || ty.prompts[1] != "The passphrase again: " || len(se.approvals) != 0 {
		t.Fatalf("rotate --root file: prompts %q, %d approvals; want the new passphrase twice", ty.prompts, len(se.approvals))
	}
	if !strings.Contains(errs, "a file that can be copied off this machine") {
		t.Fatalf("rotate --root file does not say the root becomes a copyable file:\n%s", errs)
	}
	keys := rootKeyFiles(t, h.env.dir)
	if len(keys) != 1 || !strings.Contains(out, "Next: back up "+keys[0]) || !strings.Contains(out, "nfltr org status") {
		t.Fatalf("rotate --root file names no next step (back up %v, nfltr org status):\n%s", keys, out)
	}
	if !strings.Contains(h.linesAfter(before), `"root_kind":"file"`) {
		t.Fatalf("the rotate line records no file root:\n%s", h.logFile())
	}

	// No flag on a Mac with an Enclave: the file root stays a file root.
	before = h.logLines()
	se.approvals, ty.prompts = nil, nil
	h.setNow(h.clock().Add(time.Hour))
	if code, out, errs := h.run("", "rotate", "--recovery-key-file", rec); code != 0 || len(se.approvals) != 0 || len(ty.prompts) != 2 {
		t.Fatalf("rotate with no --root from a file root: exit %d, %d approvals, prompts %q\n%s%s", code, len(se.approvals), ty.prompts, out, errs)
	}
	if after := h.linesAfter(before); !strings.Contains(after, `"root_kind":"file"`) || strings.Contains(after, `"root_kind":"secure-enclave"`) {
		t.Fatalf("rotate with no --root changed the root's kind:\n%s", after)
	}

	before = h.logLines()
	se.approvals, ty.prompts = nil, nil
	h.setNow(h.clock().Add(time.Hour))
	code, out, errs = h.run("", "rotate", "--recovery-key-file", rec, "--root", "secure-enclave")
	if code != 0 || len(se.approvals) != 1 || len(ty.prompts) != 0 {
		t.Fatalf("rotate --root secure-enclave: exit %d, %d approvals, prompts %q\n%s%s", code, len(se.approvals), ty.prompts, out, errs)
	}
	if !strings.Contains(h.linesAfter(before), `"root_kind":"secure-enclave"`) {
		t.Fatalf("the rotate line records no Enclave root:\n%s", h.logFile())
	}
	if !strings.Contains(out, "Next: nfltr org status") {
		t.Fatalf("rotate --root secure-enclave names no next step:\n%s", out)
	}
	se.approvals, ty.prompts = nil, nil
	h.setNow(h.clock().Add(time.Minute))
	h.ok("issuer", "renew") // the new root, in the Enclave
	if len(se.approvals) != 1 || len(ty.prompts) != 0 {
		t.Fatalf("renew after rotating into the Enclave: %d approvals, prompts %q", len(se.approvals), ty.prompts)
	}
}

// Rotating onto a file root with no terminal is refused before any root is
// made, naming the command to run at one.
func TestRotateOntoAFileRootNeedsATerminal(t *testing.T) {
	se := &fakeSE{}
	h, _ := macHarness(t, se)
	rec := filepath.Join(h.tmp, "recovery.key")
	h.ok("init", "--groups", "web", "--recovery-out", rec)
	h.env.roots[orgpki.RootFile] = fileRoot{dir: h.env.dir, passphrase: func(string) ([]byte, error) {
		return nil, noTerminal{errors.New("the file root's passphrase is read from a terminal, and none is attached")}
	}}
	before := h.logFile()
	code, out, errs := h.run("", "rotate", "--recovery-key-file", rec, "--root", "file")
	if code == 0 || !strings.Contains(errs, "run it at a terminal: nfltr org rotate --recovery-key-file FILE --root file") || !strings.Contains(errs, "nothing was made") {
		t.Fatalf("rotate --root file with no terminal: exit %d\n%s%s", code, out, errs)
	}
	if h.logFile() != before || len(rootKeyFiles(t, h.env.dir)) != 0 {
		t.Fatal("the refused rotate changed the organisation")
	}
	if _, err := os.Stat(filepath.Join(h.env.dir, "issuer.key.new")); err == nil {
		t.Fatal("the refused rotate left a new issuer key")
	}
}

// --root takes init's values only.
func TestRotateRootUnknownKind(t *testing.T) {
	h, _ := fileHarness(t)
	rec := filepath.Join(h.tmp, "recovery.key")
	h.ok("init", "--groups", "web", "--recovery-out", rec)
	if code, _, errs := h.run("", "rotate", "--recovery-key-file", rec, "--root", "tpm"); code != 2 || !strings.Contains(errs, "secure-enclave or file") {
		t.Fatalf("rotate --root tpm: exit %d\n%s", code, errs)
	}
}
