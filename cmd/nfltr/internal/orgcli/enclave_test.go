// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/secureenclave"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// fakeSE is a Mac's Secure Enclave: its keys stay in it, a reference
// names one; approvals counts the Touch IDs asked.
type fakeSE struct {
	avail     error
	keys      map[string]*ecdsa.PrivateKey
	approvals []string
	refuse    error // each approval's signature fails with it
}

func (f *fakeSE) Available() error { return f.avail }

func (f *fakeSE) Create() ([]byte, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ref := make([]byte, 96)
	_, _ = rand.Read(ref)
	if f.keys == nil {
		f.keys = map[string]*ecdsa.PrivateKey{}
	}
	f.keys[string(ref)] = k
	pub, err := k.PublicKey.Bytes()
	return ref, pub, err
}

func (f *fakeSE) PublicKey(ref []byte) ([]byte, error) {
	k := f.keys[string(ref)]
	if k == nil {
		return nil, secureenclave.ErrNotHere
	}
	return k.PublicKey.Bytes()
}

func (f *fakeSE) Approve(reason string) (secureenclave.Approval, error) {
	if f.avail != nil {
		return nil, f.avail
	}
	f.approvals = append(f.approvals, reason)
	return &fakeApproval{f: f}, nil
}

type fakeApproval struct {
	f      *fakeSE
	closed bool
}

func (a *fakeApproval) Sign(ref, digest []byte) ([]byte, error) {
	if a.closed {
		return nil, errors.New("closed")
	}
	if a.f.refuse != nil {
		return nil, a.f.refuse
	}
	k := a.f.keys[string(ref)]
	if k == nil {
		return nil, secureenclave.ErrNotHere
	}
	return ecdsa.SignASN1(rand.Reader, k, digest)
}

func (a *fakeApproval) Close() { a.closed = true }

// macHarness is an owner on a Mac with a Secure Enclave (se) and the file
// root at hand (its typist).
func macHarness(t *testing.T, se *fakeSE) (*harness, *typist) {
	h, ty := fileHarness(t)
	h.env.roots[orgpki.RootSecureEnclave] = enclave{dir: h.env.dir, se: se}
	return h, ty
}

// On a Mac with an Enclave init makes the root in it with no passphrase:
// one approval for init's signatures, one per rule change, renewal and
// rotation; the org directory holds the Enclave's reference, never a
// private key.
func TestEnclaveRootIsTheMacDefault(t *testing.T) {
	se := &fakeSE{}
	h, ty := macHarness(t, se)
	rec := filepath.Join(h.tmp, "recovery.key")
	h.ok("init", "--groups", "web", "--recovery-out", rec)
	if len(ty.prompts) != 0 || len(se.approvals) != 1 {
		t.Fatalf("init asked passphrases %q and %d approvals, want none and one", ty.prompts, len(se.approvals))
	}
	if out := h.logFile(); !strings.Contains(out, `"root_kind":"secure-enclave"`) {
		t.Fatalf("init's default root on a Mac:\n%s", out)
	}
	path := filepath.Join(h.env.dir, "root-org.enclave")
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("root reference: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(h.env.dir, "root-org.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an enclave root left a file root: %v", err)
	}
	data, _ := os.ReadFile(path)
	var f map[string]json.RawMessage
	if err := json.Unmarshal(data, &f); err != nil || len(f) != 3 || f["v"] == nil || f["public_key"] == nil || f["key_ref"] == nil {
		t.Fatalf("root reference %s: want v, public_key and key_ref only (%v)", data, err)
	}
	var ref []byte
	_ = json.Unmarshal(f["key_ref"], &ref)
	k := se.keys[string(ref)]
	if k == nil {
		t.Fatal("key_ref is not the Enclave's reference")
	}
	scalar, _ := k.Bytes()
	if strings.Contains(string(data), string(scalar)) || strings.Contains(string(data), string(must(json.Marshal(scalar)))) {
		t.Fatal("the root reference holds the private scalar")
	}
	if _, err := x509.ParsePKCS8PrivateKey(ref); err == nil {
		t.Fatal("key_ref parses as a private key")
	}

	se.approvals = nil
	h.setNow(h.clock().Add(time.Minute))
	h.ok("issuer", "renew")
	if len(se.approvals) != 1 || len(ty.prompts) != 0 {
		t.Fatalf("renew: %d approvals, passphrases %q; want one approval for its signatures", len(se.approvals), ty.prompts)
	}
	recData := bothKeys(t, rec)
	h.setNow(h.clock().Add(time.Hour))
	se.approvals = nil
	if code, _, errs := h.run(recData, "rotate", "--recovery-key-file", "-"); code != 0 {
		t.Fatalf("rotate: exit %d %s", code, errs)
	}
	if len(se.approvals) != 1 || len(ty.prompts) != 0 {
		t.Fatalf("rotate: %d approvals, passphrases %q; want one", len(se.approvals), ty.prompts)
	}
	se.approvals = nil
	h.setNow(h.clock().Add(time.Minute))
	h.ok("issuer", "renew") // the new root, in the Enclave too
	if len(se.approvals) != 1 {
		t.Fatalf("renew after rotate: %d approvals, want one", len(se.approvals))
	}
}

// A rule change on a Mac is one Touch ID, no passphrase (the journey's
// "passphrase per rule" hand step goes).
func TestEnclaveRootRuleChangeIsOneApproval(t *testing.T) {
	se := &fakeSE{}
	h, ty := macHarness(t, se)
	h, _, _, _ = approveOn(t, h)
	se.approvals = nil
	if code, out, errs := h.access("allow", "web", "web-1/pg"); code != 0 || out != accessDone+"\n" {
		t.Fatalf("allow: %d %q %s", code, out, errs)
	}
	if len(se.approvals) != 1 || len(ty.prompts) != 0 {
		t.Fatalf("a rule change: %d approvals %q, passphrases %q; want one approval", len(se.approvals), se.approvals, ty.prompts)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Without an Enclave init's default is the file root; --root
// secure-enclave is refused before anything is made, naming --root file.
func TestEnclaveRootWithoutEnclave(t *testing.T) {
	se := &fakeSE{avail: secureenclave.ErrUnavailable}
	h, ty := macHarness(t, se)
	rec := filepath.Join(h.tmp, "r")
	if code, _, errs := h.run("", "init", "--root", "secure-enclave", "--groups", "web", "--recovery-out", rec); code != 1 || !strings.Contains(errs, "nfltr org init --root file") || !strings.Contains(errs, "nothing was made") {
		t.Fatalf("init --root secure-enclave without an Enclave: exit %d %s", code, errs)
	}
	if _, err := os.Stat(rec); len(ty.prompts) != 0 || orgissuer.Exists(h.env.dir) || err == nil {
		t.Fatalf("a refused init made something: prompts %q, recovery %v", ty.prompts, err)
	}
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "r2"))
	if out := h.logFile(); !strings.Contains(out, `"root_kind":"file"`) || len(ty.prompts) != 2 {
		t.Fatalf("init's default without an Enclave: prompts %q\n%s", ty.prompts, out)
	}
	if code, _, _ := h.run("", "init", "--root", "keychain", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "r3")); code != 2 {
		t.Fatalf("--root keychain: exit %d, want 2", code)
	}
}

// Each refused root signature signs nothing and names the way on: Touch
// ID cancelled (run again), the key not in this Enclave (another Mac, or
// reinstalled: rotate with the recovery key), no desktop session, no
// Enclave (the owner's Mac), the reference deleted.
func TestEnclaveRootRefusals(t *testing.T) {
	cases := []struct {
		name  string
		spoil func(se *fakeSE, dir string)
		want  []string
	}{
		{"cancelled", func(se *fakeSE, _ string) { se.refuse = secureenclave.ErrCancelled }, []string{"cancelled", "Run the command again"}},
		{"reinstalled", func(se *fakeSE, _ string) { se.keys = nil }, []string{"another Mac", "nfltr org rotate --recovery-key-file FILE"}},
		{"over ssh", func(se *fakeSE, _ string) { se.refuse = secureenclave.ErrNoDesktop }, []string{"desktop"}},
		{"not a Mac", func(se *fakeSE, _ string) { se.avail = secureenclave.ErrUnavailable }, []string{"Run this on that Mac", "nfltr org rotate --recovery-key-file FILE"}},
		{"reference deleted", func(_ *fakeSE, dir string) { _ = os.Remove(filepath.Join(dir, "root-org.enclave")) }, []string{"no Secure Enclave root reference", "nfltr org rotate --recovery-key-file FILE"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			se := &fakeSE{}
			h, _ := macHarness(t, se)
			h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
			c.spoil(se, h.env.dir)
			before := h.logLines()
			h.setNow(h.clock().Add(time.Minute))
			code, _, errs := h.run("", "issuer", "renew")
			if code != 1 || !strings.Contains(errs, "nothing was signed") {
				t.Fatalf("renew: exit %d %s", code, errs)
			}
			for _, w := range c.want {
				if !strings.Contains(errs, w) {
					t.Errorf("renew's refusal lacks %q: %s", w, errs)
				}
			}
			if h.logLines() != before {
				t.Fatal("a refused signature wrote the log")
			}
		})
	}
}

// A second init over a left reference refuses before the Enclave makes a
// key.
func TestEnclaveRootNeverOverwritesAReference(t *testing.T) {
	se := &fakeSE{}
	e := enclave{dir: t.TempDir(), se: se}
	if _, err := e.Create("org", "make"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Create("org", "make"); err == nil || !strings.Contains(err.Error(), "nothing was made") || len(se.keys) != 1 {
		t.Fatalf("a second Create: %v, %d keys", err, len(se.keys))
	}
}

// Moving the issuer off a Mac says the Enclave root stays and names the
// recovery path.
func TestMoveSendSaysTheEnclaveRootStays(t *testing.T) {
	relay := &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}
	old, _ := macHarness(t, &fakeSE{})
	nw := newHarness(t)
	for _, h := range []*harness{old, nw} {
		h.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	}
	root := old.initRoot("--groups", "web", "--recovery-out", filepath.Join(old.tmp, "rec.key"))
	_, out, _ := nw.run("", "move", "receive", "--root", root, "--wait", "100ms")
	if out := old.ok("move", "send", "--to", strings.Fields(out)[2]); !strings.Contains(out, "no copy carries") || !strings.Contains(out, "nfltr org rotate --recovery-key-file FILE") {
		t.Fatalf("move send from an Enclave root: %q", out)
	}
}

// nfltr login says how the organisation of one's root is approved: Touch
// ID on a Mac with an Enclave, else the passphrase it asks next.
func TestLoginRootPrompt(t *testing.T) {
	if got := loginRootPrompt(&fakeSE{}); !strings.Contains(got, "Secure Enclave") || !strings.Contains(got, "Touch ID") || strings.Contains(got, "passphrase") {
		t.Errorf("with an Enclave: %q", got)
	}
	if got := loginRootPrompt(&fakeSE{avail: secureenclave.ErrUnavailable}); !strings.Contains(got, "passphrase you choose now") {
		t.Errorf("without one: %q", got)
	}
}

// An init stopped right after the Enclave made the root left only its
// reference; run again it refused with "exists" and no command. It now
// names the reference to remove and the command to run, and asks the
// Enclave for nothing.
func TestEnclaveRootStoppedInitNamesTheReference(t *testing.T) {
	se := &fakeSE{}
	h, _ := macHarness(t, se)
	if err := os.MkdirAll(h.env.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := (enclave{dir: h.env.dir, se: se}).Create("org", "make"); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(h.env.dir, "root-org.enclave")
	rec := filepath.Join(h.tmp, "recovery.key")
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 1 || !strings.Contains(errs, "stopped before it made the organisation") || !strings.Contains(errs, "rm "+left+" && nfltr org init") {
		t.Fatalf("init over a stopped init's enclave root: exit %d, want 1 naming rm %s\n%s%s", code, left, out, errs)
	}
	if len(se.keys) != 1 {
		t.Fatalf("the refused init made %d Enclave keys, want the first only", len(se.keys))
	}
}

// The Mac holding the Enclave root is lost; the issuer's machine has no
// Enclave. org rotate makes the new root a passphrase file there and says
// so; the log records the kind, and the root's next signature asks the
// passphrase.
func TestEnclaveRootRotatesOntoAFileRoot(t *testing.T) {
	se := &fakeSE{}
	h, ty := macHarness(t, se)
	rec := filepath.Join(h.tmp, "recovery.key")
	h.ok("init", "--groups", "web", "--recovery-out", rec)
	se.avail = secureenclave.ErrUnavailable // another machine, or the issuer moved off the Mac
	before := h.logLines()
	h.setNow(h.clock().Add(time.Hour))
	code, out, errs := h.run("", "rotate", "--recovery-key-file", rec)
	if code != 0 || len(ty.prompts) != 2 || !strings.Contains(errs, "the new root is a passphrase-protected file here") ||
		!strings.Contains(errs, "a file that can be copied off this machine") || !strings.Contains(out, "Next: back up ") {
		t.Fatalf("rotate with no Enclave: exit %d, prompts %q\n%s%s", code, ty.prompts, out, errs)
	}
	if lines := strings.Split(strings.TrimSpace(h.logFile()), "\n"); !strings.Contains(strings.Join(lines[before:], "\n"), `"root_kind":"file"`) {
		t.Fatalf("the rotate line records no file root:\n%s", h.logFile())
	}
	if _, err := os.Stat(filepath.Join(h.env.dir, "root-org.enclave")); err != nil {
		t.Fatalf("rotate removed the old root reference: %v", err)
	}
	ty.prompts = nil
	h.setNow(h.clock().Add(time.Minute))
	h.ok("issuer", "renew") // the new root: its passphrase, no Enclave
	if len(ty.prompts) != 1 || len(se.approvals) != 1 {
		t.Fatalf("renew after rotating onto a file root: prompts %q, %d approvals (init's only)", ty.prompts, len(se.approvals))
	}
}
