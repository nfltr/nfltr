// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"crypto/x509"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// holdsLog waits until m's machine holds its organisation's member log
// and checkpoint from the relay (its keeper's work: nfltr up) and check
// says it holds what it needs.
func holdsLog(t *testing.T, m *harness, relay *approveRelay, check func(*orgid.Identity) bool) {
	t.Helper()
	waitFor(t, "the machine holds its organisation's log", func() bool {
		id, err := orgid.Load(filepath.Join(m.env.dir, "machine"))
		if err != nil {
			return false
		}
		l, cp, err := orgenrol.ReadLogCheckpoint(t.Context(), transportcli.DeclareOrg(relay, mailboxclient.ShareMember), id.OrgID(), id.Verifier().Root().PublicKey, 0)
		if err != nil {
			return false
		}
		_, _ = id.TakeSequenced(l.Lines(), cp)
		return check(id)
	})
}

// A vendor's grant approved by the customer's approver with the
// customer's issuer off (relay client/orgid crossgrant.go with a key,
// spec/crossgrant/CrossGrant.tla): eng of organisation vendor asks web-1/web
// of the customer from an invite code; alice approves on her machine,
// which signs the grant for eng's key and puts it in the box of eng's
// request; eng's machine takes it (nfltr access grants) and its sessions
// present it in a certificate eng's own key signs, beside the customer's
// issuer. The customer's serving machine admits it, its audit record names
// the grant, alice and the vendor, and alice's revoke, carried machine to
// machine, ends it. No issuer signs or carries any of it.
func TestAccessVendorDirectGrantWithTheIssuerOff(t *testing.T) {
	ctx, stopIssuer := context.WithCancel(t.Context())
	h, relay := grantSetupIn(t, ctx)
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")

	hv := newHarness(t) // the vendor's organisation, on the same relay
	hv.setNow(h.clock())
	hv.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	hv.ok("init", "--groups", "web", "--recovery-out", filepath.Join(hv.tmp, "rec.key"))
	start, began := hv.clock(), time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = orgenrol.Service{Mailbox: relay, Dir: hv.env.dir, Logger: slog.New(slog.DiscardHandler),
			Now: func() time.Time { return start.Add(time.Since(began)) }, Wait: 20 * time.Millisecond}.Run(t.Context())
	}()
	t.Cleanup(func() { <-done })
	// and its CRL: a join reads it ("the relay holds none yet" on a starved
	// CI run)
	waitFor(t, "the vendor's issuer puts its root and its CRL", func() bool {
		relay.moveRelay.mu.Lock()
		defer relay.moveRelay.mu.Unlock()
		roots, crls := 0, 0
		for box, envs := range relay.boxes {
			if strings.HasSuffix(box, ".root") && len(envs) > 0 {
				roots++
			}
			if strings.HasSuffix(box, ".crl") && len(envs) > 0 {
				crls++
			}
		}
		return roots == 2 && crls == 2
	})
	eng := hv.joinPerson(t, relay, "eng-1", "eng@vendor.example")
	holdsLog(t, eng, relay, func(id *orgid.Identity) bool { return id.Gossip().Checkpoint != nil })

	code := inviteCode.FindString(h.accessOK("invite", "web-1/web", "--approver", "alice@example.com"))
	if code == "" {
		t.Fatal("no invite code")
	}
	// A customers file a crash tore: the request is refused before the
	// customer is told, naming the fix (it was recorded
	// after the send, a torn file read as no customers).
	inv, err := parseInvite(code, h.clock())
	if err != nil {
		t.Fatal(err)
	}
	torn := filepath.Join(eng.env.dir, "machine", transportcli.CustomersFile)
	if err := os.WriteFile(torn, []byte("o-cut"), 0o600); err != nil {
		t.Fatal(err)
	}
	sent := relay.orders(inv.Org)
	if c, out, errs := eng.access("request", code); c != 1 || !strings.Contains(errs, "nothing was sent") || !strings.Contains(errs, "nfltr access request --org ORG") {
		t.Fatalf("request over a torn customers file: %d %q %s", c, out, errs)
	}
	if relay.orders(inv.Org) != sent {
		t.Fatal("the customer was told of a request this machine did not record")
	}
	if c, _, errs := eng.access("grants"); c != 1 || !strings.Contains(errs, "empty or cut short") {
		t.Fatalf("grants over a torn customers file: %d %s; want a loud error", c, errs)
	}
	if err := os.Remove(torn); err != nil {
		t.Fatal(err)
	}
	out := eng.accessOK("request", code)
	id := requestID.FindStringSubmatch(out)[1]
	if got, err := transportcli.Customers(filepath.Dir(torn)); err != nil || !slices.Contains(got, inv.Org) {
		t.Fatalf("customers after the request: %q %v", got, err)
	}
	waitFor(t, "the status lists the request", func() bool { _, out, _ := alice.access("grants"); return strings.Contains(out, id) })
	// Until alice answers, eng's own list says whom the request waits on
	// and since when. A second ask waits too; a third is refused (two open
	// ones an organisation) and is never said to wait; a denial is told.
	waits := func(id string) string {
		return "request " + id + ": this machine asked organisation " + inv.Org + " for machine:web-1/web for 1h0m0s (no reason given): waiting on approver (alice@example.com of organisation " + inv.Org + ") since "
	}
	if _, out, errs := eng.access("grants"); !strings.Contains(out, waits(id)) || !strings.Contains(out, "they answer with nfltr access approve "+id) || !strings.Contains(out, "once approved, reach it with: nfltr pipe --org "+inv.Org+" web-1/web") || strings.Contains(out, "no open requests") {
		t.Fatalf("eng's grants while %s waits: %q %s", id, out, errs)
	}
	second := requestID.FindStringSubmatch(eng.accessOK("request", code))[1]
	if c, out, errs := eng.access("request", code); c == 0 {
		t.Fatalf("a third open request was taken: %q %s", out, errs)
	}
	if _, out, _ := eng.access("grants"); !strings.Contains(out, waits(second)) || strings.Count(out, "waiting on approver") != 2 {
		t.Fatalf("eng's grants after a second ask and a refused third: %q, want the two that wait", out)
	}
	approversLines(t, eng, id, second)
	waitFor(t, "the status lists the second request", func() bool { _, out, _ := alice.access("grants"); return strings.Contains(out, second) })
	alice.accessOK("deny", second)
	if _, out, _ := eng.access("grants"); !strings.Contains(out, "the approver of organisation "+inv.Org+" denied request "+second+"; run nfltr access request web-1/web --org "+inv.Org) || strings.Contains(out, waits(second)) || !strings.Contains(out, waits(id)) {
		t.Fatalf("eng's grants after the denial: %q", out)
	}
	holdsLog(t, alice, relay, func(m *orgid.Identity) bool {
		c, _ := m.Certificate()
		return m.Verifier().CheckApprover(c.Leaf, "machine:web-1", "web", "person:eng@vendor.example") == nil
	})
	// bob, an admin the root named no approver of web-1/web: his machine
	// refuses before it signs, naming the command, with no issuer to
	// catch it (before: "approved", and a grant in the vendor's box every
	// serving machine refuses).
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	bm, err := orgid.Load(filepath.Join(bob.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	bc, err := bm.Certificate()
	if err != nil {
		t.Fatal(err)
	}
	h.rootDelegates(t, bc.Leaf, "bob@example.com", "bob-mac")
	holdsLog(t, bob, relay, func(m *orgid.Identity) bool {
		c, _ := m.Certificate()
		return m.Verifier().CheckApprover(c.Leaf, "machine:web-1", "web", "person:eng@vendor.example") == nil
	})
	stopIssuer()
	if code, out, errs := bob.access("approve", "--yes", "--wait", "1s", id); code != 1 || !regexp.MustCompile(`on the root's machine run nfltr access approvers web-1/web bob@example\.com, then approve again; nothing was signed`).MatchString(errs) {
		t.Fatalf("an admin who is no approver approves with the issuer off: %d %q %s", code, out, errs)
	}
	relay.moveRelay.mu.Lock()
	for box, envs := range relay.boxes {
		if strings.Contains(box, "."+id) && strings.Contains(box, ".answers.") && len(envs) > 0 {
			t.Errorf("bob's refused approval put %d messages in %s", len(envs), box)
		}
	}
	relay.moveRelay.mu.Unlock()
	if code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id); code != 0 || !strings.Contains(out, "the grant is in the requester's drop box") {
		t.Fatalf("approve with the issuer off: %d %q %s", code, out, errs)
	}
	// Run again: the vendor's box keeps the one grant, not a second with a
	// later end.
	if code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id); code != 0 || !strings.Contains(out, "the grant is in the requester's drop box") || !strings.Contains(errs, "sent already") {
		t.Fatalf("approve again with the issuer off: %d %q %s", code, out, errs)
	}
	relay.moveRelay.mu.Lock()
	boxes := 0
	for box, envs := range relay.boxes {
		if strings.Contains(box, ".answers.") && strings.HasSuffix(box, "."+id) { // orgpki.VendorGrantMailbox
			boxes++
			if len(envs) != 1 {
				t.Errorf("%s holds %d grants after two approves; want 1", box, len(envs))
			}
		}
	}
	relay.moveRelay.mu.Unlock()
	if boxes != 1 {
		t.Fatalf("%d vendor grant boxes of request %s; want 1", boxes, id)
	}
	svDir := filepath.Join(t.TempDir(), "web-1") // web-1's check: a copy of alice's machine, which holds what web-1 does
	if err := os.CopyFS(svDir, os.DirFS(filepath.Join(alice.env.dir, "machine"))); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(svDir, func(p string, d fs.DirEntry, err error) error { // CopyFS keeps no mode
		if err != nil || d.IsDir() {
			return err
		}
		return os.Chmod(p, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	sv, err := orgid.Load(svDir)
	if err != nil {
		t.Fatal(err)
	}
	cid := sv.OrgID()
	if _, out, errs := eng.access("grants"); !strings.Contains(out, "grant of request "+id+": this machine may use machine:web-1/web of organisation "+cid) || strings.Contains(out, "waiting on approver") {
		t.Fatalf("eng's grants: %q %s", out, errs)
	}
	// Once it ended, the list says when, and how to ask again.
	asked := transportcli.CrossAsks(filepath.Join(eng.env.dir, "machine"))
	i := slices.IndexFunc(asked, func(a transportcli.CrossAsk) bool { return a.ID == id })
	if i < 0 || asked[i].Until.IsZero() {
		t.Fatalf("eng's record of %s keeps no end: %+v", id, asked)
	}
	ev := memberView{dir: filepath.Join(eng.env.dir, "machine")}
	late := asked[i].Until.Add(time.Minute)
	rows := ev.asked(late)
	if len(rows) != 2 || rows[0].ID != id || !strings.HasSuffix(rows[0].line(late), "): grant ended "+asked[i].Until.Format(time.RFC3339)+"; run nfltr access request web-1/web --org "+cid+" --reason WHY to ask again") {
		t.Fatalf("eng's list after the grant's end: %+v", rows)
	}
	if rows := ev.asked(late.Add(askedFor)); len(rows) != 0 {
		t.Fatalf("a day after its end the list still holds %+v", rows)
	}

	// eng's session (nfltr up takes the customer as access grants did).
	m, err := orgid.Load(filepath.Join(eng.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transportcli.TakeCustomer(t.Context(), m, transportcli.DeclareOrg(relay, mailboxclient.ShareMember), cid, filepath.Join(eng.env.dir, "machine")); err != nil {
		t.Fatal(err)
	}
	if held := m.CrossHeld(time.Now()); len(held) != 1 || held[0].Org != cid || held[0].Where != "web-1" || held[0].Service != "web" {
		t.Fatalf("eng holds %+v, want web-1/web of organisation %s", held, cid)
	}
	c, err := m.CrossClientTLS(cid, "web-1", "web", nil).GetClientCertificate(nil)
	if err != nil || len(c.Certificate) != 4 {
		t.Fatalf("eng's session presents %d certificates (%v)", len(c.Certificate), err)
	}
	var certs []*x509.Certificate
	for _, der := range c.Certificate {
		x, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, x)
	}
	if certs[2].CheckSignatureFrom(certs[0]) != nil && certs[2].CheckSignature(certs[2].SignatureAlgorithm, certs[2].RawTBSCertificate, certs[2].Signature) != nil {
		t.Fatal("the grant's carrier is not signed by eng's own key")
	}

	self := orgid.Checked{Name: "web-1", Groups: []string{"web"}}
	admit := func() error {
		_, err := orgid.AdmitClient(sv.Verifier(), &orgid.Rules{}, certs, self, []string{"web"}, time.Now())
		return err
	}
	if err := admit(); !errors.Is(err, orggossip.ErrVendorUnheld) {
		t.Fatalf("before the vendor's head exchange: %v", err)
	}
	g := m.Gossip()
	if err := sv.Verifier().TakeVendor(g.Org, g, m.VendorProof(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := admit(); err != nil {
		t.Fatalf("web-1 refuses eng's direct grant: %v", err)
	}
	vid, _ := orgid.OrgIDOfRoot(m.Verifier().Root())
	if by := orgid.AdmittedBy(sv.Verifier(), &orgid.Rules{}, certs, self, []string{"web"}, time.Now()); by != "grant "+id+" by alice@example.com for "+g.Org+" ("+vid+")" {
		t.Fatalf("the session's record says admitted by %q", by)
	}

	// alice's revoke with the issuer off: her machine puts it in her
	// revoke mailbox on the relay, which web-1 follows since it checked a
	// grant she signed (relay spec/crossgrant DeliverM); no session from
	// alice's machine carries it. The command says the issuer did not
	// take it and names the command that lists it on the CRL too.
	if code, out, errs := alice.access("revoke", "--wait", "1s", id); code == 0 || !strings.Contains(out, "the revoke is in your revoke mailbox on the relay") || !strings.Contains(errs, "run nfltr access revoke "+id+" again once the issuer runs") {
		t.Fatalf("revoke with the issuer off: %d %q %s", code, out, errs)
	}
	fctx, stopFollow := context.WithCancel(t.Context())
	followed := make(chan struct{})
	go func() { defer close(followed); orgid.Follow(fctx, relay, sv, slog.New(slog.DiscardHandler)) }()
	defer func() { stopFollow(); <-followed }()
	waitFor(t, "web-1 takes alice's revoke from her mailbox", func() bool { return admit() != nil })
	if err := admit(); !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("after alice's revoke: %v", err)
	}
	if _, err := os.Stat(filepath.Join(svDir, orgid.RevokesFile)); err != nil {
		t.Fatalf("web-1 did not keep the revoke for its restart: %v", err)
	}

	// The issuer back, alice revokes again as told: the customer's CRL
	// lists the grant, and eng's machine, which reads that CRL, says who
	// revoked it, when, and how to ask again, never that it may use it.
	back, backAt := h.clock(), time.Now()
	ictx, stopAgain := context.WithCancel(t.Context())
	{
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = orgenrol.Service{Mailbox: relay, Dir: h.env.dir, Logger: slog.New(slog.DiscardHandler),
				Now: func() time.Time { return back.Add(time.Since(backAt)) }, Wait: 20 * time.Millisecond}.Run(ictx)
		}()
		t.Cleanup(func() { stopAgain(); <-done })
	}
	alice.accessOK("revoke", id)
	revoked := regexp.MustCompile(`(?m)^grant of request ` + id + `: organisation ` + cid + ` revoked it at \d{4}-\d\d-\d\dT\S+Z: this machine may no longer use machine:web-1/web; to ask again: nfltr access request web-1/web --org ` + cid + ` --reason WHY$`)
	waitFor(t, "eng's grants say the customer revoked it", func() bool {
		_, out, _ = eng.access("grants")
		return revoked.MatchString(out)
	})
	if strings.Contains(out, "may use") {
		t.Fatalf("eng's grants still list the revoked grant as usable: %q", out)
	}
}

// rootDelegates makes the machine of cert, person's, an admin: the
// root's delegation in the member log (nfltr people set PERSON admin).
func (h *harness) rootDelegates(t *testing.T, cert *x509.Certificate, person, machine string) {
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
	key, err := orglog.EncodeKey(cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	org, prev, n, err := head(iss.MemberLog())
	if err != nil {
		t.Fatal(err)
	}
	line, err := orgpki.SignLogEntry(h.keys.keys[iss.RootLabel()], org, prev, n, orglog.OpDelegate, orglog.Delegate{Key: key, Person: person, Machine: machine}, h.clock())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.AppendLog(line, h.clock()); err != nil {
		t.Fatal(err)
	}
}

// stampedRelay is the relay as a machine of another relay account uses
// it: its appends to box, a customer's request drop box, carry the
// relay's stamp of its account's organisation (orgpki.OrgSenderPrefix).
type stampedRelay struct {
	*approveRelay
	box, stamp string
}

func (r *stampedRelay) Append(ctx context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	if box != r.box {
		return r.approveRelay.Append(ctx, box, p, o)
	}
	return r.appendFrom(ctx, r.stamp, box, p, o)
}

// A vendor's request made while the customer's issuer is off, so the
// status never lists it: the approver's machine reads it in the
// customer's request drop box (relay orgenrol CrossRequests, the relay's
// approver read), nfltr access grants shows it as not yet in the status,
// and approve signs the direct grant the vendor's machine takes. A
// request the relay stamped with another organisation than the one it
// names is refused before anything is signed.
func TestAccessVendorRequestReadInTheBoxWithTheIssuerOff(t *testing.T) {
	ctx, stopIssuer := context.WithCancel(t.Context())
	h, relay, issuerDone := grantSetupDone(t, ctx)
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")

	hv := newHarness(t) // the vendor's organisation, on the same relay
	hv.setNow(h.clock())
	hv.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	hv.ok("init", "--groups", "web", "--recovery-out", filepath.Join(hv.tmp, "rec.key"))
	start, began := hv.clock(), time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = orgenrol.Service{Mailbox: relay, Dir: hv.env.dir, Logger: slog.New(slog.DiscardHandler),
			Now: func() time.Time { return start.Add(time.Since(began)) }, Wait: 20 * time.Millisecond}.Run(t.Context())
	}()
	t.Cleanup(func() { <-done })
	// and its CRL: a join reads it ("the relay holds none yet" on a starved
	// CI run)
	waitFor(t, "the vendor's issuer puts its root and its CRL", func() bool {
		relay.moveRelay.mu.Lock()
		defer relay.moveRelay.mu.Unlock()
		roots, crls := 0, 0
		for box, envs := range relay.boxes {
			if strings.HasSuffix(box, ".root") && len(envs) > 0 {
				roots++
			}
			if strings.HasSuffix(box, ".crl") && len(envs) > 0 {
				crls++
			}
		}
		return roots == 2 && crls == 2
	})
	eng := hv.joinPerson(t, relay, "eng-1", "eng@vendor.example")
	holdsLog(t, eng, relay, func(id *orgid.Identity) bool { return id.Gossip().Checkpoint != nil })
	m, err := orgid.Load(filepath.Join(eng.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	vid, _ := orgid.OrgIDOfRoot(m.Verifier().Root())
	sv, err := orgid.Load(filepath.Join(alice.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	cid := sv.OrgID()
	stamped := &stampedRelay{approveRelay: relay, box: orgpki.EnrolMailbox(cid), stamp: orgpki.OrgSenderPrefix + vid}
	eng.env.mailbox = func() (orgenrol.Mailbox, error) { return stamped, nil }

	code := inviteCode.FindString(h.accessOK("invite", "web-1/web", "--approver", "alice@example.com"))
	if code == "" {
		t.Fatal("no invite code")
	}
	holdsLog(t, alice, relay, func(m *orgid.Identity) bool {
		c, _ := m.Certificate()
		return m.Verifier().CheckApprover(c.Leaf, "machine:web-1", "web", "person:eng@vendor.example") == nil
	})
	stopIssuer()
	<-issuerDone

	out := eng.accessOK("request", "--wait", "500ms", code)
	id := requestID.FindStringSubmatch(out)[1]
	if next := "next: ask an approver of organisation " + cid + " to run nfltr access approve " + id + ", then run nfltr access grants here"; !strings.Contains(out, next) {
		t.Fatalf("the vendor's request names no next step %q:\n%s", next, out)
	}
	if _, out, errs := alice.access("grants"); !strings.Contains(out, "request "+id+": organisation "+vid+", which this machine has no name for (claims: \"person:eng@vendor.example\") asks for") || !strings.Contains(out, "not yet in the status") || !strings.Contains(out, "; an approver answers with nfltr access approve "+id+" or nfltr access deny "+id+"\n") {
		t.Fatalf("alice's grants do not show the request in the box: %q %s", out, errs)
	}
	if code, out, errs := alice.access("approve", "--yes", "--wait", "1s", "--vendor-name", "Acme support", id); code != 0 || !strings.Contains(out, "the grant is in the requester's drop box") ||
		!strings.Contains(errs, "approve: Acme support (the name you are giving organisation "+vid+"; claims: \"person:eng@vendor.example\") uses") ||
		!strings.Contains(out, "approved: Acme support (your name for organisation "+vid+"; claims: \"person:eng@vendor.example\") may use") {
		t.Fatalf("approve of a request only the box holds: %d %q %s", code, out, errs)
	}
	if _, out, errs := eng.access("grants"); !strings.Contains(out, "grant of request "+id+": this machine may use machine:web-1/web of organisation "+cid) {
		t.Fatalf("eng's grants: %q %s", out, errs)
	}
	relay.mu.Lock()
	raw := relay.byOrg[cid]
	relay.mu.Unlock()
	if st, err := checkStatus(raw, orgpki.Pins{OrgID: cid, Root: sv.Verifier().Root()}); err != nil {
		t.Fatal(err)
	} else if slices.ContainsFunc(st.Requests, func(r orgpki.StatusGrantRequest) bool { return r.ID == id }) {
		t.Fatal("the status lists the request: the issuer took it, and the box was not what approve read")
	}

	// eng gives the access back, the issuer still off: its machine
	// presents the grant no more and says what stays to do. A request it
	// gives back is no longer the approver's to answer.
	if c, out, errs := eng.access("revoke", "--wait", "500ms", id); c != 0 || !strings.Contains(out, "is given back here") || !strings.Contains(out, "until then an approver there ends it with nfltr access revoke "+id) {
		t.Fatalf("eng gives its grant back: %d %q %s", c, out, errs)
	}
	if _, out, errs := eng.access("grants"); strings.Contains(out, "may use") || !strings.Contains(out, "this machine gave request "+id+" back at ") {
		t.Fatalf("eng's grants after it gave %s back: %q %s", id, out, errs)
	}
	if _, err := transportcli.TakeCustomer(t.Context(), m, transportcli.DeclareOrg(relay, mailboxclient.ShareMember), cid, filepath.Join(eng.env.dir, "machine")); err != nil {
		t.Fatal(err)
	}
	if held := m.CrossHeld(time.Now()); len(held) != 0 {
		t.Fatalf("eng still holds %+v", held)
	}
	mistake := requestID.FindStringSubmatch(eng.accessOK("request", "--wait", "500ms", code))[1]
	if _, out, _ := alice.access("grants"); !strings.Contains(out, mistake) {
		t.Fatalf("alice's grants do not show %s: %q", mistake, out)
	}
	eng.accessOK("revoke", "--wait", "500ms", mistake)
	if _, out, _ := alice.access("grants"); strings.Contains(out, mistake) {
		t.Fatalf("alice's grants still offer the request eng gave back: %q", out)
	}
	if c, _, errs := alice.access("approve", "--yes", "--wait", "1s", mistake); c == 0 || !strings.Contains(errs, "gave it back: there is nothing to answer; nothing was signed") {
		t.Fatalf("alice approves a request eng gave back: %d %s", c, errs)
	}

	// The relay stamps the request with another organisation than the
	// one it names: refused, nothing signed.
	stamped.stamp = orgpki.OrgSenderPrefix + "o-other"
	out = eng.accessOK("request", "--wait", "500ms", code)
	id2 := requestID.FindStringSubmatch(out)[1]
	if code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id2); code == 0 || !strings.Contains(errs, "the relay received it from the account of organisation o-other; nothing was signed") {
		t.Fatalf("approve of a request stamped with another organisation: %d %q %s", code, out, errs)
	}
	relay.moveRelay.mu.Lock()
	defer relay.moveRelay.mu.Unlock()
	for box, envs := range relay.boxes {
		if strings.Contains(box, "."+id2) && len(envs) > 0 {
			t.Errorf("the refused approval put %d messages in %s", len(envs), box)
		}
	}
}
