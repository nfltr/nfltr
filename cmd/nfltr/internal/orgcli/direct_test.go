// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// An approval with the issuer off (relay client/orgid direct.go): alice
// approves bob's request on her machine, which signs the grant for bob's
// key and puts it in the request's drop box; bob's machine takes it
// (nfltr access grants) and its sessions to web-1/web present it in a
// certificate bob's own key signs, which web-1 admits (orgid
// AdmitClient). No issuer signs or carries it.
func TestAccessDirectGrantWithTheIssuerOff(t *testing.T) {
	ctx, stopIssuer := context.WithCancel(t.Context())
	h, relay := grantSetupIn(t, ctx)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	if code, _, errs := h.access("approvers", "web-1/web", "alice@example.com"); code != 0 {
		t.Fatalf("approvers: %d %s", code, errs)
	}
	code, out, errs := bob.access("request", "web-1/web", "--for", "4h")
	if code != 0 {
		t.Fatalf("request: %d %s", code, errs)
	}
	id := requestID.FindStringSubmatch(out)[1]
	waitFor(t, "the status lists the request", func() bool { _, out, _ := alice.access("grants"); return strings.Contains(out, id) })
	waitFor(t, "alice's machine holds the approvers entry", func() bool { // its keeper's work (nfltr up): the log from the relay
		m, err := orgid.Load(filepath.Join(alice.env.dir, "machine"))
		if err != nil {
			return false
		}
		l, cp, err := orgenrol.ReadLogCheckpoint(t.Context(), transportcli.DeclareOrg(relay, mailboxclient.ShareMember), m.OrgID(), m.Verifier().Root().PublicKey, 0)
		if err != nil {
			return false
		}
		_, _ = m.TakeSequenced(l.Lines(), cp)
		c, _ := m.Certificate()
		return m.Verifier().CheckApprover(c.Leaf, "machine:web-1", "web", "person:bob@example.com") == nil
	})
	stopIssuer()
	code, out, errs = alice.access("approve", "--yes", "--wait", "1s", id)
	if code != 0 || !strings.Contains(out, "the grant is in the requester's drop box") {
		t.Fatalf("approve with the issuer off: %d %q %s", code, out, errs)
	}
	// Run again (its issuer still off, the request still open): the grant
	// in the drop box is the one, not a second with a later end.
	first := out
	code, out, errs = alice.access("approve", "--yes", "--wait", "1s", id)
	if code != 0 || !strings.Contains(out, "the grant is in the requester's drop box") || !strings.Contains(errs, "sent already") || out != first {
		t.Fatalf("approve again with the issuer off: %d %q %s; the first said %q", code, out, errs, first)
	}
	am, err := orgid.Load(filepath.Join(alice.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	relay.mu.Lock()
	n := len(relay.boxes[orgenrol.DirectGrantMailbox(am.OrgID(), id)])
	relay.mu.Unlock()
	if n != 1 {
		t.Fatalf("request %s's drop box holds %d grants after two approves; want 1", id, n)
	}
	if _, out, _ := bob.access("grants"); !strings.Contains(out, "grant of request "+id+": this machine may use machine:web-1/web") {
		t.Fatalf("bob's grants: %q", out)
	}
	m, err := orgid.Load(filepath.Join(bob.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.ClientCertificate("web", "machine:web-1")(nil)
	if err != nil || len(c.Certificate) != 3 {
		t.Fatalf("bob's session presents %d certificates (%v)", len(c.Certificate), err)
	}
	g, err := x509.ParseCertificate(c.Certificate[2])
	if err != nil || g.CheckSignatureFrom(c.Leaf) != nil && g.CheckSignature(g.SignatureAlgorithm, g.RawTBSCertificate, g.Signature) != nil {
		t.Fatalf("the grant's carrier is not signed by bob's own key: %v", err)
	}
	// A serving machine's check (alice's machine's verifier holds what
	// web-1's does: the log, its checkpoint, the CRL): no rule, the grant.
	sv, err := orgid.Load(filepath.Join(alice.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	var certs []*x509.Certificate
	for _, der := range c.Certificate {
		x, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, x)
	}
	self := orgid.Checked{Name: "web-1", Groups: []string{"web"}}
	if _, err := orgid.AdmitClient(sv.Verifier(), &orgid.Rules{}, certs, self, []string{"web"}, time.Now()); err != nil {
		t.Fatalf("web-1 refuses bob's direct grant: %v", err)
	}
}

// A direct grant sent whose record cannot be written: the approve goes on
// and says a re-run sends another.
func TestRecordSentWarnsWhenNotRecorded(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "direct-sent"), nil, 0o600); err != nil { // a file where the records' directory goes
		t.Fatal(err)
	}
	var errs strings.Builder
	recordSent(env{dir: dir, stderr: &errs}, orgpki.GrantAct{ID: "r-1", Until: time.Now().Add(time.Hour)})
	if !strings.Contains(errs.String(), "was not recorded") || !strings.Contains(errs.String(), "a re-run of this approve sends another") {
		t.Fatalf("recordSent: %q", errs.String())
	}
}

// approve is at-least-once: run again after a run that put the direct
// grant in the drop box and stopped before the issuer recorded it, it
// signs and sends a second one (the request is still open). The second is
// harmless: both answer the same request id, so the requester's machine
// presents one carrier, of the one serial of that id (orgid DirectSerial,
// the latest ending: directGrantFor), and one revoke of the id ends both
// (orgid checkDirect keys revokes by request id).
func TestAccessApproveTwiceSendsOneGrantInEffect(t *testing.T) {
	ctx, stopIssuer := context.WithCancel(t.Context())
	h, relay, issuerDone := grantSetupDone(t, ctx)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	if code, _, errs := h.access("approvers", "web-1/web", "alice@example.com"); code != 0 {
		t.Fatalf("approvers: %d %s", code, errs)
	}
	code, out, errs := bob.access("request", "web-1/web", "--for", "4h")
	if code != 0 {
		t.Fatalf("request: %d %s", code, errs)
	}
	id := requestID.FindStringSubmatch(out)[1]
	waitFor(t, "the status lists the request", func() bool { _, out, _ := alice.access("grants"); return strings.Contains(out, id) })
	waitFor(t, "alice's machine holds the approvers entry", func() bool {
		m, err := orgid.Load(filepath.Join(alice.env.dir, "machine"))
		if err != nil {
			return false
		}
		l, cp, err := orgenrol.ReadLogCheckpoint(t.Context(), transportcli.DeclareOrg(relay, mailboxclient.ShareMember), m.OrgID(), m.Verifier().Root().PublicKey, 0)
		if err != nil {
			return false
		}
		_, _ = m.TakeSequenced(l.Lines(), cp)
		c, _ := m.Certificate()
		return m.Verifier().CheckApprover(c.Leaf, "machine:web-1", "web", "person:bob@example.com") == nil
	})
	stopIssuer() // nothing records the first answer: the re-run sends again
	<-issuerDone // a round still under way could record it
	for run := 1; run <= 2; run++ {
		if code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id); code != 0 || !strings.Contains(out, "the grant is in the requester's drop box") {
			t.Fatalf("approve run %d: %d %q %s", run, code, out, errs)
		}
		// The first run stopped after it sent the grant and before it
		// recorded it (sentDirect): its record is not there for the re-run.
		if err := os.Remove(sentDirect(alice.env.dir, id)); err != nil {
			t.Fatal(err)
		}
	}
	if _, out, _ := bob.access("grants"); !strings.Contains(out, "grant of request "+id) {
		t.Fatalf("bob's grants: %q", out)
	}
	raw, err := os.ReadFile(filepath.Join(bob.env.dir, "machine", orgid.GrantsFile))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var sa orgid.SignedAct
		var a orgid.GrantAct
		if json.Unmarshal([]byte(l), &sa) != nil || json.Unmarshal(sa.Body, &a) != nil {
			t.Fatalf("bob's grants file: %q", l)
		}
		ids = append(ids, a.ID)
	}
	if len(ids) != 2 || ids[0] != id || ids[1] != id {
		t.Fatalf("bob's machine holds grants of %q, want two of request %s (the duplicate delivered)", ids, id)
	}
	// Read again from the drop box (every nfltr access grants and every
	// dial does): the grants held are not written again.
	for range 3 {
		if _, out, _ := bob.access("grants"); !strings.Contains(out, "grant of request "+id) {
			t.Fatalf("bob's grants, read again: %q", out)
		}
	}
	if again, err := os.ReadFile(filepath.Join(bob.env.dir, "machine", orgid.GrantsFile)); err != nil || string(again) != string(raw) {
		t.Fatalf("nfltr access grants run again grew bob's grants file from %d to %d bytes (%v): it grows at every run, with no bound", len(raw), len(again), err)
	}
	m, err := orgid.Load(filepath.Join(bob.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.ClientCertificate("web", "machine:web-1")(nil)
	if err != nil || len(c.Certificate) != 3 {
		t.Fatalf("bob's session presents %d certificates (%v), want one grant carrier", len(c.Certificate), err)
	}
	g, err := x509.ParseCertificate(c.Certificate[2])
	if err != nil {
		t.Fatal(err)
	}
	if want := orgid.DirectSerial(m.OrgID(), id); g.SerialNumber.Cmp(want) != 0 {
		t.Fatalf("the carrier's serial is %s, want %s (the one serial of request %s)", g.SerialNumber, want, id)
	}
	certs := make([]*x509.Certificate, 0, len(c.Certificate))
	for _, der := range c.Certificate {
		x, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, x)
	}
	self := orgid.Checked{Name: "web-1", Groups: []string{"web"}}
	admit := func() error {
		sv, err := orgid.Load(filepath.Join(alice.env.dir, "machine"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = orgid.AdmitClient(sv.Verifier(), &orgid.Rules{}, certs, self, []string{"web"}, time.Now())
		return err
	}
	if err := admit(); err != nil {
		t.Fatalf("web-1 refuses bob's direct grant: %v", err)
	}
	// a revoke this machine cannot keep (its revokes file read-only) is
	// refused before anything is published, naming the command to run again
	rf := filepath.Join(alice.env.dir, "machine", orgid.RevokesFile)
	if err := os.WriteFile(rf, nil, 0o400); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := alice.access("revoke", "--wait", "1s", id); code == 0 || !strings.Contains(errs, "this machine kept no revoke") || !strings.Contains(errs, "run nfltr access revoke "+id+" again") {
		t.Fatalf("revoke not kept: exit %d %s", code, errs)
	}
	if err := admit(); err != nil {
		t.Fatalf("a revoke this machine did not keep ended bob's grant: %v", err)
	}
	if err := os.Chmod(rf, 0o600); err != nil {
		t.Fatal(err)
	}
	// the issuer off, revoke ends the direct grants and says the CRL waits (exit 1)
	if _, out, errs := alice.access("revoke", "--wait", "1s", id); !strings.Contains(out, "the revoke is in your revoke mailbox") {
		t.Fatalf("revoke: %q %s", out, errs)
	}
	if err := admit(); err == nil {
		t.Fatal("web-1 admits bob after one revoke of the request: the duplicate grant outlived it")
	}
}
