// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// restoreRelay is a relay that also holds the signed status.
type restoreRelay struct {
	*moveRelay
	status []byte
}

func (r *restoreRelay) OrgStatus(context.Context, string) ([]byte, error) { return r.status, nil }

// publish puts p, iss's, on the relay as the issuer's service does.
func (r *restoreRelay) publish(t *testing.T, iss *orgpki.Issuer, p orgpki.Published) {
	t.Helper()
	r.status = p.Status
	for box, m := range map[string]any{
		orgid.CRLMailbox(iss.OrgID()):        orgid.CRLMessage{CRL: p.CRL, Issuer: iss.Cert().Raw},
		orgpki.MemberLogMailbox(iss.OrgID()): orgpki.LogMessage{Lines: p.Log},
	} {
		msg, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Append(t.Context(), box, msg, mailboxclient.AppendOptions{ReplaceKey: "current"}); err != nil {
			t.Fatal(err)
		}
	}
}

// holds is what iss publishes once it signs its next CRL at at.
func holds(t *testing.T, iss *orgpki.Issuer, at time.Time) orgpki.Published {
	t.Helper()
	crl, err := iss.CRL(at)
	if err != nil {
		t.Fatal(err)
	}
	s, err := iss.SignedStatus(at)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return orgpki.Published{CRL: crl, Status: b, Log: iss.MemberLog()}
}

// keepMember writes p as a member keeps it and returns its crl.der.
func keepMember(t *testing.T, p orgpki.Published) string {
	t.Helper()
	dir := t.TempDir()
	log := append(slices.Clone(p.Log), []byte(orglog.PeersMark), p.Log[len(p.Log)-1]) // and an entry a session peer handed it
	for name, b := range map[string][]byte{orgid.CRLFile: p.CRL, orgid.StatusFile: p.Status, orgid.LogFile: bytes.Join(log, []byte("\n"))} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, orgid.CRLFile)
}

// A backup and restore end to end: web-1 and web-2 are enrolled, a backup
// is taken, web-1 is revoked, the issuer's machine is lost. A relay that
// lost the status refuses the restore, changes nothing and names the
// commands that complete it; with a member's files the new machine serves,
// web-2 renews and web-1 never does, a day later too.
func TestRestoreNeverForgetsARevocation(t *testing.T) {
	t.Parallel()
	relay := &restoreRelay{moveRelay: &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}}
	old, cp, nw := newHarness(t), newHarness(t), newHarness(t)
	for _, h := range []*harness{old, cp, nw} {
		h.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	}
	root := old.initRoot("--groups", "web", "--recovery-out", filepath.Join(old.tmp, "rec.key"))
	open := func(h *harness, do func(*orgpki.Issuer)) {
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
		do(iss)
	}
	type machine struct {
		key  ed25519.PrivateKey
		cert []byte
	}
	csr := func(k ed25519.PrivateKey, name string) []byte {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, k)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	ms := map[string]machine{}
	for _, name := range []string{"web-1", "web-2"} {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c, err := old.redeemCode(strings.TrimSpace(old.ok("token", "--name", name, "--group", "web")), name, k, csr(k, name))
		if err != nil {
			t.Fatal(err)
		}
		ms[name] = machine{k, c.Raw}
	}
	if err := os.CopyFS(cp.env.dir, os.DirFS(old.env.dir)); err != nil { // the backup
		t.Fatal(err)
	}
	if err := old.revoke("web-1"); err != nil {
		t.Fatal(err)
	}
	var member string
	open(old, func(iss *orgpki.Issuer) {
		p := holds(t, iss, old.clock())
		relay.publish(t, iss, p)
		member = keepMember(t, p)
	})
	relay.status = nil // the relay restarted since
	_, out, _ := nw.run("", "move", "receive", "--root", root, "--from", os.DevNull)
	key := strings.Fields(out)[2]
	cp.setNow(old.clock().Add(2 * time.Hour))
	before, err := os.ReadFile(filepath.Join(cp.env.dir, orgissuer.LogFile))
	if err != nil {
		t.Fatal(err)
	}
	code, _, errs := cp.run("", "move", "send", "--restored", "--to", key)
	for _, want := range []string{"no signed status of this issuer", "Nothing was changed", "for f in crl.der status.json log.jsonl; do scp ", "nfltr org move send --restored --crl member/crl.der --to " + key} {
		if code != 1 || !strings.Contains(errs, want) {
			t.Fatalf("send --restored with no status: exit %d, want %q in: %s", code, want, errs)
		}
	}
	if after, err := os.ReadFile(filepath.Join(cp.env.dir, orgissuer.LogFile)); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("a refused restore changed the copy's log (%v)", err)
	}
	if out := cp.ok("move", "send", "--restored", "--crl", member, "--to", key); !strings.Contains(out, "revoked since the backup, and still revoked: web-1\n") {
		t.Fatalf("send --restored: %q", out)
	}
	nw.setNow(cp.clock())
	nw.ok("move", "receive", "--root", root)
	open(nw, func(iss *orgpki.Issuer) {
		for _, at := range []time.Time{nw.clock(), nw.clock().Add(orgpki.MachineLife), nw.clock().Add(7 * orgpki.MachineLife)} {
			for name, m := range ms {
				_, err := iss.Renew(orgpki.NewRenewRequest(m.cert, m.key, csr(m.key, name)), at)
				if (err == nil) != (name == "web-2") {
					t.Fatalf("%s at %s after the restore: %v", name, at.Sub(nw.clock()), err)
				}
			}
		}
	})
}

// A restore from a backup: move send --restored on a copy behind the published
// CRL takes that CRL first, refused (nothing fenced) while it is current;
// the new machine then goes on above it.
func TestMoveSendRestored(t *testing.T) {
	relay := &restoreRelay{moveRelay: &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}}
	old, cp, nw := newHarness(t), newHarness(t), newHarness(t)
	for _, h := range []*harness{old, cp, nw} {
		h.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	}
	root := old.initRoot("--groups", "web", "--recovery-out", filepath.Join(old.tmp, "rec.key"))
	if err := os.CopyFS(cp.env.dir, os.DirFS(old.env.dir)); err != nil { // the backup
		t.Fatal(err)
	}
	// The old machine signs and publishes two CRLs after the backup.
	s, err := orgissuer.Lock(old.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		relay.publish(t, iss, holds(t, iss, old.clock()))
	}
	s.Unlock()
	_, out, _ := nw.run("", "move", "receive", "--root", root, "--from", os.DevNull)
	key := strings.Fields(out)[2]
	if code, _, errs := cp.run("", "move", "send", "--restored", "--to", key); code != 1 || !strings.Contains(errs, "an issuer may still publish") {
		t.Fatalf("send --restored over a current published CRL: exit %d: %s", code, errs)
	}
	if _, out, _ := cp.run("", "status"); strings.Contains(out, "moved to receive key") {
		t.Fatalf("a refused restore fenced the copy: %q", out)
	}
	cp.setNow(old.clock().Add(2 * time.Hour))
	if out := cp.ok("move", "send", "--restored", "--to", key); !strings.Contains(out, "took the published CRL #2") {
		t.Fatalf("send --restored: %q", out)
	}
	cp.ok("move", "send", "--restored", "--to", key) // again: the same bundle
	nw.setNow(cp.clock())
	nw.ok("move", "receive", "--root", root)
	s, err = orgissuer.Lock(nw.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	if iss, err = s.Open(); err != nil {
		t.Fatal(err)
	}
	if n, _ := iss.LastCRL(); n != 3 {
		t.Fatalf("CRL #%d on the new machine after a restore over #2, want #3", n)
	}
}

// A relay that withholds the newest CRL from the restore is outvoted by a
// member's (move send --restored --crl; relay spec/orgmove/OrgMove.tla
// OfferAny): the copy takes the member's #2 over
// the relay's #1, so the new machine goes on above the fleet's.
func TestMoveSendRestoredTakesAMembersNewerCRL(t *testing.T) {
	relay := &restoreRelay{moveRelay: &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}}
	old, cp, nw := newHarness(t), newHarness(t), newHarness(t)
	for _, h := range []*harness{old, cp, nw} {
		h.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	}
	root := old.initRoot("--groups", "web", "--recovery-out", filepath.Join(old.tmp, "rec.key"))
	if err := os.CopyFS(cp.env.dir, os.DirFS(old.env.dir)); err != nil { // the backup
		t.Fatal(err)
	}
	s, err := orgissuer.Lock(old.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	relay.publish(t, iss, holds(t, iss, old.clock())) // the relay withholds #2
	member := keepMember(t, holds(t, iss, old.clock()))
	s.Unlock()
	_, out, _ := nw.run("", "move", "receive", "--root", root, "--from", os.DevNull)
	key := strings.Fields(out)[2]
	if code, _, errs := cp.run("", "move", "send", "--crl", member, "--to", key); code != 2 || !strings.Contains(errs, "--crl is for --restored") {
		t.Fatalf("--crl without --restored: exit %d: %s", code, errs)
	}
	cp.setNow(old.clock().Add(2 * time.Hour))
	if out := cp.ok("move", "send", "--restored", "--crl", member, "--to", key); !strings.Contains(out, "took a member's CRL, newer than the relay's #1 #2") {
		t.Fatalf("send --restored --crl: %q", out)
	}
	nw.setNow(cp.clock())
	nw.ok("move", "receive", "--root", root)
	s, err = orgissuer.Lock(nw.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	if iss, err = s.Open(); err != nil {
		t.Fatal(err)
	}
	if n, _ := iss.LastCRL(); n != 3 {
		t.Fatalf("CRL #%d on the new machine after a restore over the member's #2, want #3", n)
	}
}
