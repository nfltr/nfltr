// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// The issuer's part of a join code's scope (spec/codescope/CodeScope.tla):
// the leaf carries the powers of the machine's log entry, a join run
// again is answered and spends no use, the uses are the log's over a
// restart, and a restore voids the codes the log held.

// scoped is a root-signed code for the owner's person with the scope
// edit sets (any name, group db, no power, one machine, a day), signed on
// iss's head at at.
func (o *logOrg) scoped(t *testing.T, iss *Issuer, at time.Time, edit func(*orglog.Code)) ed25519.PrivateKey {
	t.Helper()
	ck := newKey(t)
	c := orglog.Code{Key: encKey(t, ck.Public()), Person: o.owner, Names: []string{"*"}, Groups: []string{"db"}, Expires: at.Add(24 * time.Hour).Format(time.RFC3339)}
	if edit != nil {
		edit(&c)
	}
	if _, err := iss.AppendLog(signOn(t, iss, o.id, o.root, orglog.OpCode, c, at), at); err != nil {
		t.Fatal(err)
	}
	return ck
}

// signOn signs op on the head of iss's member log.
func signOn(t *testing.T, iss *Issuer, org string, s crypto.Signer, op string, body any, at time.Time) []byte {
	t.Helper()
	h := iss.LogHead()
	line, err := SignLogEntry(s, org, h.Head, h.N, op, body, at)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// join asks iss to enrol the key k as name by a redeem the code ck signs
// on the head.
func (o *logOrg) join(t *testing.T, iss *Issuer, ck, k ed25519.PrivateKey, name string, at time.Time) (*x509.Certificate, LogAnswer, error) {
	t.Helper()
	entry := signOn(t, iss, o.id, ck, orglog.OpRedeem, orglog.Redeem{Key: encKey(t, k.Public()), Machine: name}, at)
	der, a, err := iss.EnrolByLog(EnrolRequest{CSR: csr(t, k, name), Entry: entry}, at)
	if err != nil {
		return nil, a, err
	}
	return parse(t, der), a, nil
}

// TestCodeLeafNamesTheEntrysPowers: the leaf carries the powers the
// machine's log entry names, none for the owner's own code that named
// none, and a serving machine refuses a leaf that names a power the entry
// does not (CodeScope.tla ScopeOnly, codescope.pv query 1; mutants
// may-follows-person, leaf-vouches).
func TestCodeLeafNamesTheEntrysPowers(t *testing.T) {
	t.Parallel()
	leafNamesTheEntrysPowers(t)
}

// TestCodeScopeLeafModelBindings: the issuer's row of
// spec/proverif/codescope.pv (BIND:cs.leaf; the member log's rows are
// client/orglog's). `make spec-bindings`.
func TestCodeScopeLeafModelBindings(t *testing.T) {
	t.Parallel()
	rows := map[string]func(*testing.T){"cs.leaf": leafNamesTheEntrysPowers}
	src, err := os.ReadFile("../../spec/proverif/codescope.pv")
	if err != nil {
		t.Fatal(err)
	}
	for id, row := range rows {
		if !strings.Contains(string(src), "BIND:"+id+" ") {
			t.Fatalf("codescope.pv declares no BIND:%s", id)
		}
		t.Run(id, row)
	}
}

func leafNamesTheEntrysPowers(t *testing.T) {
	o := newLogOrg(t)
	srvKey := newKey(t)
	srv, _, err := o.join(t, o.iss, o.scoped(t, o.iss, t0, nil), srvKey, "db-1", t0)
	if err != nil {
		t.Fatal(err)
	}
	if may := orgid.MayOf(srv); len(may) != 0 || orgid.PersonOf(srv) != o.owner {
		t.Fatalf("the owner's code named no power: its machine's leaf says %v for %q, want none for the owner", may, orgid.PersonOf(srv))
	}
	if err := o.admitted(t, srv, t0); err != nil {
		t.Fatalf("the verifier holding the log: %v", err)
	}
	adm, _, err := o.join(t, o.iss, o.scoped(t, o.iss, t0, func(c *orglog.Code) { c.May = []string{orglog.MayAdmin} }), newKey(t), "ops-1", t0)
	if err != nil {
		t.Fatal(err)
	}
	if may := orgid.MayOf(adm); !slices.Equal(may, []string{orglog.MayAdmin}) {
		t.Fatalf("a code that named admin: the leaf says %v", may)
	}
	// A renewal carries the entry's powers again, not more.
	der, err := o.iss.Renew(NewRenewRequest(srv.Raw, srvKey, csr(t, srvKey, "db-1")), t0.Add(time.Hour))
	if err != nil || len(orgid.MayOf(parse(t, der))) != 0 {
		t.Fatalf("the renewal: %v, powers %v, want none", err, orgid.MayOf(parse(t, der)))
	}
	// The issuer's key signs db-1 a leaf that says admin: the log's entry
	// names none, so no serving machine takes it.
	tmpl, err := machineTemplate(o.iss.OrgID(), "db-1", []string{"db"}, "", Device{Person: o.owner}, o.iss.Cert(), t0)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.URIs = append(tmpl.URIs, &url.URL{Scheme: "nfltr", Host: orgid.Domain(o.iss.OrgID()), Path: "/may/admin"})
	forged, err := x509.CreateCertificate(rand.Reader, tmpl, o.iss.Cert(), srvKey.Public(), o.iss.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.admitted(t, parse(t, forged), t0); !errors.Is(err, orgid.ErrLogDisagrees) {
		t.Fatalf("a leaf that names a power its log entry does not: %v, want ErrLogDisagrees", err)
	}
}

// TestAnImportedMachineHoldsNoPower: a machine from before the member log,
// whose key the root then wrote into it with a machine-add that says nothing
// of powers (an import). Its certificates name no power, with the log and
// without; the issuer sequences no code it signs, of any scope, and no
// removal of a sibling, and its log stays as it was; one whose machine-add
// names the powers does both (CodeScope.tla NamedOnly, ActsWithinCode,
// RemovesWithinCode; mutant absent-is-all).
func TestAnImportedMachineHoldsNoPower(t *testing.T) {
	t.Parallel()
	og := newOrg(t)
	vm, vmKey := og.enrol(t, "vm", "db")
	mac, macKey := og.enrol(t, "mac", "db")
	if may := orgid.MayOf(vm); len(may) != 0 {
		t.Errorf("a leaf of an issuer with no member log names %v: no entry does", may)
	}
	o := logOrgOf(t, og)
	add := func(c *x509.Certificate, may ...string) {
		t.Helper()
		o.must(t, o.root, orglog.OpMachineAdd, orglog.MachineAdd{Key: encKey(t, c.PublicKey), Machine: c.Subject.CommonName, Person: o.owner, Groups: []string{"db"}, May: may})
	}
	add(vm)
	add(mac, orglog.Powers()...)
	at := t0.Add(time.Minute)
	for _, m := range []struct {
		cert *x509.Certificate
		key  ed25519.PrivateKey
		may  []string
	}{{vm, vmKey, nil}, {mac, macKey, orglog.Powers()}} {
		der, err := o.iss.Renew(NewRenewRequest(m.cert.Raw, m.key, csr(t, m.key, m.cert.Subject.CommonName)), at)
		if err != nil {
			t.Fatal(err)
		}
		if may := orgid.MayOf(parse(t, der)); !slices.Equal(may, m.may) {
			t.Errorf("%s, whose entry names %v: its renewed leaf names %v", m.cert.Subject.CommonName, m.may, may)
		}
	}
	code := func(may ...string) orglog.Code {
		return orglog.Code{Key: encKey(t, newKey(t).Public()), Person: o.owner, Names: []string{"evil-1"}, Groups: []string{"db"}, May: may, Expires: t0.Add(time.Hour).Format(time.RFC3339)}
	}
	macID, vmID := keyID(t, macKey.Public()), keyID(t, vmKey.Public())
	head, n := o.head()
	for name, e := range map[string]struct {
		op   string
		body any
	}{
		"a code of no power":     {orglog.OpCode, code()},
		"a code for an admin":    {orglog.OpCode, code(orglog.MayAdmin)},
		"a removal of the mac's": {orglog.OpMachineRemove, orglog.MachineRemove{Key: macID}},
	} {
		if a, err := o.iss.AppendLog(o.sign(t, vmKey, e.op, e.body), at); !errors.Is(err, ErrRefused) || !errors.Is(err, orglog.ErrAuthority) || a.Appended {
			t.Errorf("the issuer on %s signed by vm: %v (appended %v), want a refusal for its authority", name, err, a.Appended)
		}
	}
	if h, m := o.head(); h != head || m != n {
		t.Fatalf("the refused entries moved the log's head from %d to %d", n, m)
	}
	o.must(t, macKey, orglog.OpCode, code(orglog.MayAdmin))
	o.must(t, macKey, orglog.OpMachineRemove, orglog.MachineRemove{Key: vmID})
}

// TestCodeRetryIsFree: a join whose answer was lost, run again by the
// same key on a code with no use left, is answered again; nothing is
// appended and no use is spent, and another key is still refused
// (CodeScope.tla RetryIsFree, Retry; mutant count-requests).
func TestCodeRetryIsFree(t *testing.T) {
	t.Parallel()
	o := newLogOrg(t)
	ck, k := o.scoped(t, o.iss, t0, nil), newKey(t)
	first, _, err := o.join(t, o.iss, ck, k, "db-1", t0)
	if err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"}) // the log moved on since
	head, n := o.head()
	again, a, err := o.join(t, o.iss, ck, k, "db-1", t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("the join run again on a code with no use left: %v", err)
	}
	if !a.Appended || a.Head != head || a.N != n || again.Subject.CommonName != first.Subject.CommonName {
		t.Fatalf("the answer %+v for %s, want the head unchanged at %d", a, again.Subject.CommonName, n)
	}
	if c, _ := o.iss.MemberLogState().Code(keyID(t, ck.Public())); c.Spent != 1 {
		t.Fatalf("the code spent %d uses, want 1", c.Spent)
	}
	var ce *orglog.CodeError
	if _, _, err := o.join(t, o.iss, ck, newKey(t), "db-2", t0); !errors.As(err, &ce) || ce.Why != orglog.CodeSpent {
		t.Fatalf("another key on the spent code: %v", err)
	}
	if _, _, err := o.join(t, o.iss, ck, k, "db-9", t0); !errors.Is(err, ErrRefused) {
		t.Fatalf("the same key under another name: %v", err)
	}
}

// reopen opens the issuer again from the lines its sinks kept.
func (o *logOrg) reopen(t *testing.T, lines, kept *[][]byte) *Issuer {
	t.Helper()
	n, err := Open(slices.Clone(*lines), o.iss.key, func(b []byte) error { *lines = append(*lines, slices.Clone(b)); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := n.TakeMemberLog(slices.Clone(*kept), func(b []byte) error { *kept = append(*kept, slices.Clone(b)); return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestCodeUseBoundOverARestart: the count plus one is refused, and again
// after the issuer opens its directory again: the uses spent are the
// redeems of the log (CodeScope.tla UseBound; mutants count-ignored,
// uses-in-memory).
func TestCodeUseBoundOverARestart(t *testing.T) {
	t.Parallel()
	o := newLogOrg(t)
	ck := o.scoped(t, o.iss, t0, func(c *orglog.Code) { c.Uses = 2 })
	for _, name := range []string{"db-1", "db-2"} {
		if _, _, err := o.join(t, o.iss, ck, newKey(t), name, t0); err != nil {
			t.Fatal(err)
		}
	}
	var ce *orglog.CodeError
	if _, _, err := o.join(t, o.iss, ck, newKey(t), "db-3", t0); !errors.As(err, &ce) || ce.Why != orglog.CodeSpent {
		t.Fatalf("the third machine of a code for two: %v", err)
	}
	iss := o.reopen(t, &o.lines, &o.kept)
	if _, _, err := o.join(t, iss, ck, newKey(t), "db-3", t0); !errors.As(err, &ce) || ce.Why != orglog.CodeSpent {
		t.Fatalf("the third machine after the issuer started again: %v", err)
	}
}

// TestRestoreVoidsTheLogsCodes: an issuer restored from a backup takes no
// redeem by a code its log held then, whatever uses the copy shows left
// (the lost issuer may have spent or cancelled it), also after it starts
// again; a code made after the restore enrols (CodeScope.tla UseBound,
// NoUseAfterStop, Restore; mutants restore-keeps-codes, void-in-memory).
func TestRestoreVoidsTheLogsCodes(t *testing.T) {
	t.Parallel()
	o := newLogOrg(t)
	ck := o.scoped(t, o.iss, t0, func(c *orglog.Code) { c.Uses = 2 })
	lines, kept := slices.Clone(o.lines), slices.Clone(o.kept)                // the backup
	if _, _, err := o.join(t, o.iss, ck, newKey(t), "db-1", t0); err != nil { // the lost issuer took this one after it
		t.Fatal(err)
	}
	later := o.scoped(t, o.iss, t0, nil) // and this code
	crl := o.published(t, t0)
	at := t0.Add(2 * time.Hour)
	n := o.reopen(t, &lines, &kept)
	pub := o.holds(t, crl)
	pub.Log = o.iss.MemberLog()
	if _, err := n.Restore(pub, at); err != nil {
		t.Fatal(err)
	}
	void := func(iss *Issuer, when string) {
		t.Helper()
		for _, c := range []ed25519.PrivateKey{ck, later} {
			_, _, err := o.join(t, iss, c, newKey(t), "db-2", at)
			if !errors.Is(err, ErrRefused) || !errors.Is(err, ErrCodeVoid) || !strings.Contains(err.Error(), "nfltr machines add NAME") {
				t.Fatalf("%s, a redeem by a code the log held at the restore: %v, want ErrCodeVoid naming the next command", when, err)
			}
		}
	}
	void(n, "after the restore")
	n = o.reopen(t, &lines, &kept)
	void(n, "after the restored issuer started again")
	if _, _, err := o.join(t, n, o.scoped(t, n, at, nil), newKey(t), "db-2", at); err != nil {
		t.Fatalf("a code made after the restore: %v", err)
	}
}

// TestAnOldCodeEnrolsNoMachine: an issuer whose log begins with codes from
// before codes named names opens it, renews the machine such a code
// enrolled, and enrols none by the code nobody had used: the refusal names
// the next command, the log stays as it is, and a code of today enrols
// after it (CodeScope.tla NoOldUse; mutant old-code-enrols).
func TestAnOldCodeEnrolsNoMachine(t *testing.T) {
	t.Parallel()
	o := oldLogOrg(t)
	l := orglog.New(o.id)
	if err := l.Merge(o.kept...); err != nil {
		t.Fatal(err)
	}
	old := func(s crypto.Signer, op string, body any) {
		t.Helper()
		h, n := l.Head()
		line, err := SignLogEntry(s, o.id, h, n, op, body, t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Merge(line); err != nil {
			t.Fatal(err)
		}
		if now, _ := l.Head(); now == h {
			t.Fatalf("the log takes no old %s", op)
		}
		o.kept = append(o.kept, line)
	}
	oldCode := func() ed25519.PrivateKey {
		ck := newKey(t)
		old(o.root, orglog.OpCode, struct {
			Key     string   `json:"key"`
			Person  string   `json:"person"`
			Groups  []string `json:"groups"`
			Expires string   `json:"expires"`
		}{encKey(t, ck.Public()), o.owner, []string{"db"}, t0.Add(24 * time.Hour).Format(time.RFC3339)})
		return ck
	}
	member := newKey(t)
	used, unused := oldCode(), oldCode()
	old(used, orglog.OpRedeem, orglog.Redeem{Key: encKey(t, member.Public()), Machine: "db-1"})

	iss := o.reopen(t, &o.lines, &o.kept)
	head := iss.LogHead().Head
	var ce *orglog.CodeError
	_, _, err := o.join(t, iss, unused, newKey(t), "db-2", t0)
	if !errors.Is(err, ErrRefused) || !errors.As(err, &ce) || ce.Why != orglog.CodeOld || !strings.Contains(err.Error(), "run nfltr machines add NAME") {
		t.Fatalf("a join by an old code: %v, want a refusal naming the next command", err)
	}
	if now := iss.LogHead().Head; now != head {
		t.Fatalf("the refusal moved the log from %s to %s", head, now)
	}
	if leaf, a, err := o.join(t, iss, used, member, "db-1", t0); err != nil || a.Head != head || leaf.Subject.CommonName != "db-1" || len(orgid.MayOf(leaf)) != 0 {
		t.Fatalf("the machine an old code enrolled asks again: %v %+v, want its certificate of no power", err, a)
	}
	if _, _, err := o.join(t, iss, o.scoped(t, iss, t0, nil), newKey(t), "db-2", t0); err != nil {
		t.Fatalf("a join by a code of today: %v", err)
	}
}

// TestInviteLeafNamesTheInvitesPowers: an invited person's machine holds
// what the invite names, in no group the invite does not name: nothing by
// an invite of before, which names no power.
func TestInviteLeafNamesTheInvitesPowers(t *testing.T) {
	t.Parallel()
	s := newSignInOrg(t, "alice@example.com")
	o := logOrgOf(t, s.org)
	for name, may := range map[string][]string{"ana": nil, "bo": orglog.Powers()} {
		email := name + "@example.com"
		inv := s.ownerInvite(t, email, RoleMember)
		ik, err := InviteKey(inv)
		if err != nil {
			t.Fatal(err)
		}
		o.must(t, o.root, orglog.OpInvite, orglog.Invite{Key: encKey(t, ik.Public()), Email: email, Expires: t0.Add(time.Hour).Format(time.RFC3339), May: may})
		d := newDevice(t)
		req := s.request(t, d, s.token(t, d, func(c map[string]any) { c["email"], c["sub"] = email, "sub-"+email }))
		if err := req.ProveInvite(inv); err != nil {
			t.Fatal(err)
		}
		req.Entry = o.sign(t, ik, orglog.OpJoin, orglog.Join{Key: encKey(t, d.ko.Public()), Machine: name + "-1"})
		der, _, err := s.iss.EnrolSignIn(context.Background(), req, s.now)
		if err != nil {
			t.Fatal(err)
		}
		if c := parse(t, der); !slices.Equal(orgid.MayOf(c), may) || orgid.PersonOf(c) != email {
			t.Fatalf("the leaf of a machine whose invite names %v: %v for %q", may, orgid.MayOf(c), orgid.PersonOf(c))
		}
	}
}
