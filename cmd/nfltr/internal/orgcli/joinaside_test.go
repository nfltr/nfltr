// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// A machine whose organisation certificate expired joins again with its
// owner's reissue token with no
// step of its own: join sets the expired enrolment aside (kept, never
// deleted); a current one is still refused.
func TestJoinSetsAnExpiredEnrolmentAside(t *testing.T) {
	h := newHarness(t)
	dir := filepath.Join(h.env.dir, "machine")
	cert := orgmachinetest.New(t, h.clock()).Enrol(t, dir, "web", h.clock(), "web")
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return nil, errors.New("no relay") }
	join := func() string {
		_, _, errs := h.run("", "join", "--root", "sha256:r", "--recovery", "sha256:c", "--token-file", tok)
		return errs
	}
	if errs := join(); !strings.Contains(errs, "enrolled already") {
		t.Fatalf("join over a current enrolment: %s", errs)
	}
	h.setNow(cert.NotAfter)
	errs := join()
	aside := dir + ".expired-" + hex.EncodeToString(cert.SerialNumber.Bytes())
	if strings.Contains(errs, "enrolled already") || !strings.Contains(errs, aside) {
		t.Fatalf("join over an expired enrolment: %s", errs)
	}
	if _, err := os.Stat(filepath.Join(aside, "machine.pem")); err != nil {
		t.Fatalf("the expired enrolment was not kept at %s: %v", aside, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("%s still there: %v", dir, err)
	}
}

// nfltr join with a code of nfltr machines add: a
// machine whose enrolment expired before the member log started is not in
// it, and the code joins it again; JoinLogin kept the expired enrolment
// ("kept this machine's organisation enrolment", exit 0) and joined
// nothing. It sets the expired one aside as nfltr org join does.
func TestJoinLoginSetsAnExpiredEnrolmentAside(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(cfg, "nfltr.json"))
	dir := filepath.Join(cfg, "org", "machine")
	past := time.Now().Add(-48 * time.Hour)
	cert := orgmachinetest.New(t, past).Enrol(t, dir, "metrics", past, "web")
	m, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	join := []byte("root sha256:" + strings.Repeat("a", 64) + "\nrecovery sha256:" + strings.Repeat("b", 64) + "\ntoken " + formatCode(m.OrgID(), key, "metrics") + "\n")
	var out, errb strings.Builder
	_ = JoinLogin(join, &out, &errb)
	if strings.Contains(out.String(), "kept") {
		t.Fatalf("JoinLogin kept the expired enrolment: %s", out.String())
	}
	if _, err := os.Stat(filepath.Join(dir+".expired-"+hex.EncodeToString(cert.SerialNumber.Bytes()), "machine.pem")); err != nil {
		t.Fatalf("the expired enrolment was not set aside: %v (%s)", err, errb.String())
	}
}

// The metrics sidecar's path: nfltr org join --token-file - with the
// owner's code (nfltr machines add) over an expired enrolment whose key
// the member log does not hold. The expired one is set aside and the
// code joins the machine, as nfltr join --code-file does.
func TestOrgJoinCodeOverAnExpiredEnrolment(t *testing.T) {
	h, relay := grantSetup(t)
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	var code string
	if err == nil {
		code, err = h.rootCode(iss, "metrics", "", []string{"web"})
	}
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	m := newHarness(t)
	m.setNow(h.clock())
	m.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	dir := filepath.Join(m.env.dir, "machine")
	past := h.clock().Add(-48 * time.Hour)
	old := orgmachinetest.New(t, past).Enrol(t, dir, "metrics", past, "web")
	st := h.ok("status")
	rc, out, errs := m.run(code+"\n", "join", "--root", field(t, st, "root"), "--recovery", field(t, st, "recovery"), "--token-file", "-")
	if rc != 0 || !strings.Contains(out, "enrolled as metrics") {
		t.Fatalf("org join over an expired enrolment: exit %d, %s %s", rc, out, errs)
	}
	if _, err := os.Stat(filepath.Join(dir+".expired-"+hex.EncodeToString(old.SerialNumber.Bytes()), "machine.pem")); err != nil {
		t.Fatalf("the expired enrolment was not set aside: %v", err)
	}
}

// The metrics sidecar's case in production (v2.1.101): its enrolment was
// current, but the member log started without its key, so the issuer
// renews it never. nfltr org join with the owner's code for it said
// "enrolled already" and the sidecar ran on until the certificate lapsed,
// its renewals refused ("the organisation's member log does not admit
// this key"). A code of the enrolment's organisation sets aside an
// enrolment the log does not admit, and joins.
func TestOrgJoinCodeOverAnEnrolmentOutOfTheLog(t *testing.T) {
	h, relay := grantSetup(t)
	m := h.joinPerson(t, relay, "metrics-old", "")
	dir := filepath.Join(m.env.dir, "machine")
	om, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := om.Current()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	var code string
	if err == nil { // the root takes metrics-old out of the log, then adds metrics by a code
		code, err = h.removeFromLog(iss, old)
	}
	if err == nil {
		code, err = h.rootCode(iss, "metrics", "", []string{"web"})
	}
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	root, err := om.Root()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := orglog.KeyID(old.PublicKey)
	waitFor(t, "the relay serves the log without metrics-old", func() bool {
		l, err := orgenrol.ReadLog(t.Context(), relay, om.OrgID(), root.PublicKey, time.Second)
		if err != nil || l == nil {
			return false
		}
		_, ok := l.State().Admits(id)
		return !ok
	})
	st := h.ok("status")
	join := func() (int, string, string) {
		return m.run(code+"\n", "join", "--root", field(t, st, "root"), "--recovery", field(t, st, "recovery"), "--token-file", "-")
	}
	rc, out, errs := join()
	if rc != 0 || !strings.Contains(out, "enrolled as metrics") {
		t.Fatalf("org join over an enrolment out of the log: exit %d, %s %s", rc, out, errs)
	}
	if _, err := os.Stat(filepath.Join(dir+".expired-"+hex.EncodeToString(old.SerialNumber.Bytes()), "machine.pem")); err != nil {
		t.Fatalf("the enrolment out of the log was not set aside: %v", err)
	}
	// The new one is in the log: a code again keeps it.
	if rc, _, errs := join(); rc == 0 || !strings.Contains(errs, "enrolled already") {
		t.Fatalf("org join over a logged enrolment: exit %d, %s", rc, errs)
	}
}

// removeFromLog has the root take cert's key out of the member log.
func (h *harness) removeFromLog(iss *orgpki.Issuer, cert *x509.Certificate) (string, error) {
	key, err := orglog.KeyID(cert.PublicKey)
	if err != nil {
		return "", err
	}
	org, prev, n, err := head(iss.MemberLog())
	if err != nil {
		return "", err
	}
	line, err := orgpki.SignLogEntry(h.keys.keys[iss.RootLabel()], org, prev, n, orglog.OpMachineRemove, orglog.MachineRemove{Key: key}, h.clock())
	if err != nil {
		return "", err
	}
	_, err = iss.AppendLog(line, h.clock())
	return "", err
}

// nfltr org join (and nfltr join, which runs it) says whether the daemon
// that renews the enrolment is installed, names nfltr daemon install only
// when it is not, and names the next step: serve a service (a misuse
// audit found it named nfltr daemon install also when installed).
func TestOrgJoinSaysTheDaemonStateAndTheNextStep(t *testing.T) {
	for _, installed := range []bool{false, true} {
		h, relay := grantSetup(t)
		s, err := orgissuer.Lock(h.env.dir)
		if err != nil {
			t.Fatal(err)
		}
		iss, err := s.Open()
		var code string
		if err == nil {
			code, err = h.rootCode(iss, "metrics", "", []string{"web"})
		}
		s.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		m := newHarness(t)
		m.setNow(h.clock())
		m.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
		m.env.installed = func() bool { return installed }
		st := h.ok("status")
		rc, out, errs := m.run(code+"\n", "join", "--root", field(t, st, "root"), "--recovery", field(t, st, "recovery"), "--token-file", "-")
		daemon := "the nfltr daemon (installed here) renews it"
		if !installed {
			daemon = "nfltr daemon install renews it (no service is installed here yet)"
		}
		if rc != 0 || !strings.Contains(out, daemon) || !strings.Contains(out, "\nNext: nfltr serve <service> --forward <host:port> serves a service of this machine to the organisation.\n") {
			t.Fatalf("org join (daemon installed %v): exit %d, want %q and the next step\n%s%s", installed, rc, daemon, out, errs)
		}
		if installed && strings.Contains(out, "nfltr daemon install") {
			t.Fatalf("org join with the daemon installed names nfltr daemon install:\n%s", out)
		}
	}
}

// mintCode is a code of the harness's organisation for name in group web
// (nfltr machines add's).
func mintCode(t *testing.T, h *harness, name string) string {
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
	code, err := h.rootCode(iss, name, "", []string{"web"})
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// A machine in the organisation given another machine's code is told the
// code was not spent (found by a misuse audit), and the refusal names the way
// back in for a revoked machine: a code for a new name, which sets
// the revoked enrolment aside and joins.
func TestOrgJoinEnrolledSaysTheCodeIsUnspentAndTheRevokedWayBack(t *testing.T) {
	h, relay := grantSetup(t)
	m := newHarness(t)
	m.setNow(h.clock())
	m.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	m.env.installed = func() bool { return true }
	st := h.ok("status")
	join := func(code string) (int, string, string) {
		return m.run(code+"\n", "join", "--root", field(t, st, "root"), "--recovery", field(t, st, "recovery"), "--token-file", "-")
	}
	if rc, out, errs := join(mintCode(t, h, "metrics")); rc != 0 {
		t.Fatalf("first join: exit %d %s%s", rc, out, errs)
	}
	rc, out, errs := join(mintCode(t, h, "other"))
	if rc != 1 || !strings.Contains(errs, "The code for other was not spent: it still joins other until it expires.\n") ||
		!strings.Contains(errs, "if this machine was revoked or its certificate expired, it joins again: nfltr machines add <new-name> on an admin's machine of the organisation, then nfltr join --code-file - here with its code") {
		t.Fatalf("join with another machine's code: exit %d, want 1, the code unspent and the way back\n%s%s", rc, out, errs)
	}
	// nfltr machines revoke on an admin issuer's machine: the CRL lists it
	// and the member log no longer admits it (revokeName, adminRemove).
	if err := h.revoke("metrics"); err != nil {
		t.Fatal(err)
	}
	om, err := orgmachine.Open(filepath.Join(m.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	old, _ := om.Current()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	if err == nil {
		_, err = h.removeFromLog(iss, old)
	}
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	code := mintCode(t, h, "metrics-2")
	waitFor(t, "the revoked machine is set aside and joins again", func() bool {
		rc, out, errs = join(code)
		return rc == 0
	})
	if !strings.Contains(out, "enrolled as metrics-2") {
		t.Fatalf("join again under a new name: %s%s", out, errs)
	}
}

// A person's join at a terminal installs the service that renews the
// enrolment, as nfltr org init does on the root's machine: a joined
// machine left without it lapsed a day later, its way back a new code
// from an admin. A failed install names nfltr daemon install;
// with no terminal (a script, a test) nothing is installed.
func TestOrgJoinAtATerminalInstallsTheDaemon(t *testing.T) {
	for _, c := range []struct {
		tty     bool
		fail    error
		want    string
		install int
	}{
		{tty: true, want: "this machine's nfltr service renews it, installed now (nfltr daemon status)", install: 1},
		{tty: true, fail: errors.New("launchctl bootstrap: no GUI session"), want: "nfltr daemon install renews it (installing its service here failed: launchctl bootstrap: no GUI session)", install: 1},
		{want: "nfltr daemon install renews it (no service is installed here yet)"},
	} {
		h, relay := grantSetup(t)
		s, err := orgissuer.Lock(h.env.dir)
		if err != nil {
			t.Fatal(err)
		}
		iss, err := s.Open()
		var code string
		if err == nil {
			code, err = h.rootCode(iss, "metrics", "", []string{"web"})
		}
		s.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		m := newHarness(t)
		m.setNow(h.clock())
		m.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
		m.env.installed = func() bool { return false }
		m.env.tty = func() bool { return c.tty }
		installs := 0
		m.env.daemon = func(io.Writer) error { installs++; return c.fail }
		st := h.ok("status")
		rc, out, errs := m.run(code+"\n", "join", "--root", field(t, st, "root"), "--recovery", field(t, st, "recovery"), "--token-file", "-")
		if rc != 0 || !strings.Contains(out, c.want) || installs != c.install {
			t.Fatalf("org join (tty %v, install error %v): exit %d, %d installs, want %q\n%s%s", c.tty, c.fail, rc, installs, c.want, out, errs)
		}
	}
}
