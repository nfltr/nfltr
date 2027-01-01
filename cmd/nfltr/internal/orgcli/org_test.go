// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// softRoot stands in for the Secure Enclave: no test needs Touch ID.
type softRoot struct {
	keys      map[string]*ecdsa.PrivateKey
	summaries []string // what each Open was asked to sign, as Touch ID's prompt says it
	onOpen    func()   // runs while the prompt is up (nil: none)
	// onePerOpen: Open's signer signs once, as the file root's (its
	// passphrase asked again at each signature).
	onePerOpen bool
}

func (r *softRoot) Create(label, _ string) (crypto.Signer, error) {
	if r.keys[label] != nil {
		return nil, errors.New("exists")
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r.keys[label] = k
	return k, err
}

func (r *softRoot) Open(label string, pub crypto.PublicKey, summary string) (crypto.Signer, error) {
	r.summaries = append(r.summaries, summary)
	if r.onOpen != nil {
		r.onOpen()
	}
	k := r.keys[label]
	if k == nil || !k.PublicKey.Equal(pub) {
		return nil, errors.New("not the root")
	}
	if r.onePerOpen {
		return &countedBatch{Signer: k, left: 1}, nil
	}
	return k, nil
}

// OpenBatch holds the root for at most n signatures, as the file root and
// the Secure Enclave do (org rotate signing one more than
// it asked for passed here and failed on the file root).
func (r *softRoot) OpenBatch(label string, pub crypto.PublicKey, summary string, n int) (batchSigner, error) {
	one := r.onePerOpen
	r.onePerOpen = false // a batch's one approval covers its n signatures
	k, err := r.Open(label, pub, summary)
	r.onePerOpen = one
	return &countedBatch{Signer: k, left: n}, err
}

type countedBatch struct {
	crypto.Signer
	left int
}

func (b *countedBatch) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if b.left <= 0 {
		return nil, errors.New("the root was opened for fewer signatures; nothing was signed")
	}
	b.left--
	return b.Signer.Sign(rnd, digest, opts)
}

func (*countedBatch) Approve() error { return nil } // Open's
func (*countedBatch) Close() error   { return nil }

type harness struct {
	t    *testing.T
	env  env
	mu   sync.Mutex // guards at: the in-process issuer reads the clock while a test moves it
	at   time.Time
	tmp  string
	home string // HOME: nfltr org init's default recovery key goes under it
	keys *softRoot
	box  *relayCRL // the relay's CRL broadcast status reads
}

func newHarness(t *testing.T) *harness {
	h := &harness{t: t, at: time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC), tmp: t.TempDir(), keys: &softRoot{keys: map[string]*ecdsa.PrivateKey{}}, box: &relayCRL{}}
	h.env = env{dir: filepath.Join(h.tmp, "org"), now: func() time.Time { return h.clock() }, stderr: io.Discard, roots: map[string]rootKeys{orgpki.RootSecureEnclave: h.keys, orgpki.RootFile: h.keys},
		mailbox: func() (orgenrol.Mailbox, error) { return h.box, nil }}
	h.home = filepath.Join(h.tmp, "home")
	h.env.home = h.home
	return h
}

func (h *harness) run(stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	e := h.env
	e.stdin, e.stdout, e.stderr = strings.NewReader(stdin), &out, &errb
	return run(args, e), out.String(), errb.String()
}

// revoke revokes name in the harness's issuer, as nfltr machines revoke
// does on the issuer's machine.
func (h *harness) revoke(name string) error { return revokeName(h.env, name, h.clock()) }

func (h *harness) ok(args ...string) string {
	h.t.Helper()
	code, out, errs := h.run("", args...)
	if code != 0 {
		h.t.Fatalf("nfltr org %s: exit %d: %s", strings.Join(args, " "), code, errs)
	}
	return out
}

// initRoot runs nfltr org init with args and returns the root's
// fingerprint, which nfltr org status prints (init does not).
func (h *harness) initRoot(args ...string) string {
	h.t.Helper()
	h.ok(append([]string{"init"}, args...)...)
	_, out, _ := h.run("", "status")
	return field(h.t, out, "root")
}

// enrol redeems tok as a machine would (carries it over the relay).
func (h *harness) enrol(tok, name string) {
	h.t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.redeemCode(tok, name, key, csr); err != errNotCode {
		if err != nil {
			h.t.Fatal(err)
		}
		return
	}
	req, err := orgpki.NewEnrolRequest(tok, csr)
	if err != nil {
		h.t.Fatal(err)
	}
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err == nil {
		_, err = iss.Enrol(req, h.clock())
	}
	if err != nil {
		h.t.Fatal(err)
	}
}

func TestOrgCommands(t *testing.T) {
	h := newHarness(t)
	rec := filepath.Join(h.tmp, "recovery.key")
	out := h.ok("init", "--groups", "web,db", "--recovery-out", rec)
	if !strings.HasPrefix(out, "Your organisation is ready (groups web,db).") {
		t.Fatalf("init printed %q", out)
	}
	if fi, err := os.Stat(rec); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("recovery key file: %v %v", fi, err)
	}
	if code, out, _ := h.run("", "init", "--groups", "web", "--recovery-out", rec+"2"); code != 0 || !strings.Contains(out, "nothing to do") {
		t.Fatalf("a second init: exit %d %q, want 0 and nothing to do", code, out)
	}
	if code, _, _ := h.run("", "token", "--name", "ci-1", "--group", "ci"); code != 1 {
		t.Fatalf("a token outside the issuer's groups: exit %d, want 1", code)
	}
	tok := strings.TrimSpace(h.ok("token", "--name", "web-1", "--group", "web"))
	h.enrol(tok, "web-1")
	if code, _, _ := h.run("", "token", "--name", "web-1", "--group", "web"); code != 1 {
		t.Fatalf("a token for an enrolled name: exit %d, want 1", code)
	}

	h.setNow(h.clock().Add(time.Hour))
	h.ok("issuer", "renew")
	if err := h.revoke("web-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.env.dir, orgissuer.CRLFile)); err != nil {
		t.Fatalf("no CRL after revoke: %v", err)
	}
	if h.revoke("web-1") == nil {
		t.Fatal("revoking twice: want an error")
	}

	h.setNow(h.clock().Add(time.Hour))
	other := filepath.Join(h.tmp, "other.key")
	_, okey, _ := ed25519.GenerateKey(rand.Reader)
	if err := orgissuer.WriteKey(other, orgissuer.PEMRecovery, okey, true); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := h.run("", "rotate", "--recovery-key-file", other); code != 1 || !strings.Contains(errs, "not this organisation's recovery key") {
		t.Fatalf("rotate with another recovery key: exit %d %s", code, errs)
	}
	recData := bothKeys(t, rec)
	if code, _, errs := h.run(recData, "rotate", "--recovery-key-file", "-"); code != 0 {
		t.Fatalf("rotate: exit %d %s", code, errs)
	}
	if len(h.keys.keys) != 2 {
		t.Fatalf("root keys after the rotation: %d, want 2", len(h.keys.keys))
	}
	// The new issuer works: a token, and the log verifies end to end.
	h.ok("token", "--name", "web-2", "--group", "db")
	if out := h.logLine(); strings.Contains(out, "last root checkpoint none") {
		t.Fatalf("status's log line: %q", out)
	}
	for _, act := range []string{"init", "issuer", "issued", "revoked", "crl", "checkpoint", "rotated"} { // a code is the member log's entry, not the issuer log's
		if out := h.logFile(); !strings.Contains(out, `"act":"`+act+`"`) {
			t.Fatalf("the log has no %s entry:\n%s", act, out)
		}
	}

	// A rewritten log line is found.
	path := filepath.Join(h.env.dir, orgissuer.LogFile)
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, bytes.Replace(data, []byte(`"name":"web-1"`), []byte(`"name":"web-9"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := h.run("", "status"); code != 1 || strings.Contains(out, "log: verified") {
		t.Fatalf("status of a rewritten log: exit %d, want 1 and no verify line\n%s", code, out)
	}
}

func TestOrgUsage(t *testing.T) {
	h := newHarness(t)
	for _, args := range [][]string{{"nope"}, {"init", "extra"}, {"token", "--name", "x"}, {"rotate"}, {"issuer"}} {
		if code, _, _ := h.run("", args...); code != 2 {
			t.Errorf("nfltr org %s: exit %d, want 2", strings.Join(args, " "), code)
		}
	}
	if code, _, errs := h.run("", "token", "--name", "x", "--group", "web"); code != 1 || !strings.Contains(errs, "nfltr org init") {
		t.Errorf("token without an organisation: exit %d %s", code, errs)
	}
}

// The org commands name only nfltr's own commands: nfltr node and
// nfltr-orch node left nfltr (orch is now a separate repository), so the
// issuer is served by nfltr up and a machine renewed by nfltr up
// and nfltr serve.
func TestOrgOutputNamesNoOrchNode(t *testing.T) {
	h := newHarness(t)
	_, initOut, initErrs := h.run("", "init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	_, status, _ := h.run("", "status")
	texts := append([]string{usage, initOut, initErrs, status}, HelpDoc().Examples...)
	for _, text := range texts {
		for _, stale := range []string{"nfltr node", "nfltr-orch node"} {
			if strings.Contains(text, stale) {
				t.Errorf("names %q:\n%s", stale, text)
			}
		}
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// nfltr org status: the CRL's next update and whether a process serves
// the issuer; exit 1 when none does, or when the CRL has lapsed. The root
// and recovery fingerprints as init printed them (what join takes).
func TestStatusShowsCRLNextUpdateAndServing(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	h.enrol(strings.TrimSpace(h.ok("token", "--name", "web-1", "--group", "web")), "web-1")
	if err := h.revoke("web-1"); err != nil { // signs a CRL
		t.Fatal(err)
	}
	h.publish()
	code, out, errs := h.run("", "status")
	if code != 1 || !strings.Contains(out, "CRL #") || !strings.Contains(out, "next update ") || !strings.Contains(out, "served: no (nfltr is not installed as a service on this machine: nfltr daemon install)") || !strings.Contains(errs, "no process serves the issuer") {
		t.Fatalf("status, not served: exit %d\n%s%s", code, out, errs)
	}
	unlock, err := filelock.TryLock(filepath.Join(h.env.dir, "serve.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	out = h.ok("status")
	if !strings.Contains(out, "served: yes") {
		t.Fatalf("status, served:\n%s", out)
	}
	for _, k := range []string{"root", "recovery"} { // the fingerprints init no longer prints
		if fp := field(t, out, k); !strings.HasPrefix(fp, "sha256:") {
			t.Fatalf("status's %s is %q:\n%s", k, fp, out)
		}
	}
	h.setNow(h.clock().Add(orgpki.CRLLife))
	if code, _, errs := h.run("", "status"); code != 1 || !strings.Contains(errs, "the CRL has lapsed") {
		t.Fatalf("status, CRL lapsed: exit %d %s", code, errs)
	}
}

// clock and setNow: the harness's time, safe to read from the issuer
// goroutines a test runs (orgenrol.Service.Run) while the test moves it.
func (h *harness) clock() time.Time { h.mu.Lock(); defer h.mu.Unlock(); return h.at }

func (h *harness) setNow(t time.Time) { h.mu.Lock(); h.at = t; h.mu.Unlock() }

var errNotCode = errors.New("not a code")

// redeemCode is a code's enrolment, as nfltr org join's (orgenrol
// JoinByCode) reaches the issuer: key's redeem entry as name, signed by
// the code's key on the issuer's head; errNotCode for a token.
func (h *harness) redeemCode(tok, name string, key ed25519.PrivateKey, csr []byte) (*x509.Certificate, error) {
	return h.redeemCodeIn(h.env.dir, tok, name, key, csr)
}

// redeemCodeAt is a new machine's join as name with code tok at the
// issuer of directory dir.
func redeemCodeAt(h *harness, dir, tok, name string) (*x509.Certificate, error) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		return nil, err
	}
	return h.redeemCodeIn(dir, tok, name, key, csr)
}

// redeemCodeIn is redeemCode at the issuer of directory dir.
func (h *harness) redeemCodeIn(dir, tok, name string, key ed25519.PrivateKey, csr []byte) (*x509.Certificate, error) {
	_, code, _, ok, err := parseCode(tok)
	if !ok {
		return nil, errNotCode
	}
	if err != nil {
		return nil, err
	}
	s, err := orgissuer.Lock(dir)
	if err != nil {
		return nil, err
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return nil, err
	}
	org, prev, n, err := head(iss.MemberLog())
	if err != nil {
		return nil, err
	}
	mk, err := orglog.EncodeKey(key.Public())
	if err != nil {
		return nil, err
	}
	entry, err := orgpki.SignLogEntry(code, org, prev, n, orglog.OpRedeem, orglog.Redeem{Key: mk, Machine: name}, h.clock())
	if err != nil {
		return nil, err
	}
	der, _, err := iss.EnrolByLog(orgpki.EnrolRequest{CSR: csr, Entry: entry}, h.clock())
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// memberLines is the issuer's member log here (what it publishes).
func (h *harness) memberLines(t *testing.T) [][]byte {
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
	return iss.MemberLog()
}

// memberCheckpoint is the checkpoint the issuer here carries.
func (h *harness) memberCheckpoint(t *testing.T) []byte {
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
	return iss.Checkpoint()
}

// memberState is what the issuer's member log here admits.
func (h *harness) memberState(t *testing.T) *orglog.State {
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
	return iss.MemberLogState()
}

// --help of nfltr join, org init and org join says what the command is for
// and gives an example, not a bare flag dump (found by a misuse audit).
func TestHelpNamesPurposeAndExample(t *testing.T) {
	for _, tc := range []struct {
		args          []string
		usage, sample string
	}{
		{[]string{"join", "--help"}, "Usage: nfltr join [--code-file FILE|-] | nfltr join <relay link>", "Example: nfltr join --code-file - < box.code"},
		{[]string{"org", "init", "--help"}, "Usage: nfltr org init [--groups G,G] [--recovery-out FILE] [--root file|secure-enclave]", "Example: nfltr org init --groups web,db --recovery-out /Volumes/USB/recovery.key"},
		{[]string{"org", "join", "--help"}, "Usage: nfltr org join --root sha256:... --recovery sha256:... --token-file FILE|-", "Example: nfltr org join --root sha256:... --recovery sha256:... --token-file - < web-1.token"},
	} {
		h := newHarness(t)
		var code int
		var out, errs string
		if tc.args[0] == "join" {
			var o, eb bytes.Buffer
			e := h.env
			e.stdin, e.stdout, e.stderr = strings.NewReader(""), &o, &eb
			code, out, errs = runJoin(tc.args[1:], e), o.String(), eb.String()
		} else {
			code, out, errs = h.run("", tc.args[1:]...)
		}
		text := out + errs
		lines := strings.Split(text, "\n")
		if code != 0 || lines[0] != tc.usage || len(lines) < 2 || lines[1] == "" || strings.HasPrefix(lines[1], " ") || !strings.Contains(text, "\n"+tc.sample+"\n") {
			t.Errorf("nfltr %s: exit %d, want the usage line, a purpose and %q\n%s", strings.Join(tc.args, " "), code, tc.sample, text)
		}
	}
}
