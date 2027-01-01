// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// keysOrg is an organisation whose issuer sequences its member log, both
// recovery keys at hand.
func keysOrg(t *testing.T) (*org, crypto.Signer, *[][]byte) {
	t.Helper()
	o := newOrg(t)
	second := newKey(t)
	g, err := MemberLogGenesis(o.root, o.iss.OrgID(), "org", [2]crypto.PublicKey{o.rec.Public(), second.Public()}, t0)
	if err != nil {
		t.Fatal(err)
	}
	var lines [][]byte
	if err := o.iss.TakeMemberLog([][]byte{g}, func(b []byte) error { lines = append(lines, b); return nil }); err != nil {
		t.Fatal(err)
	}
	return o, second, &lines
}

// rotateTo is the rotate entry both recovery keys sign for the root whose
// certificate is c.
func rotateTo(t *testing.T, c *x509.Certificate) *orglog.RotateBoth {
	t.Helper()
	return &orglog.RotateBoth{Crit: true, Root: encKey(t, c.PublicKey), Cert: base64.StdEncoding.EncodeToString(c.Raw)}
}

// both appends op by s and co to the issuer's member log.
func (o *org) both(t *testing.T, s, co crypto.Signer, op string, body any) error {
	t.Helper()
	ch := o.iss.MemberLog()
	g, _ := orglog.Parse(ch[0])
	last, _ := orglog.Parse(ch[len(ch)-1])
	line, err := SignBothLogEntry(s, co, g.ID(), last.ID(), last.N, op, body, t0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = o.iss.AppendLog(line, t0)
	return err
}

// The issuer's own log takes a root that a replaced first recovery key's
// successor certified, and says who that key is: read again from the start
// it checks, and without the member log's entry in it it does not.
func TestAuditFollowsAReplacedRecoveryKey(t *testing.T) {
	t.Parallel()
	o, second, _ := keysOrg(t)
	next := newKey(t)
	cert, err := NewRecovery(next, o.iss.OrgID(), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.both(t, o.root, second, orglog.OpRecoveryKeys, &orglog.RecoveryKeys{Crit: true,
		Recovery: []string{encKey(t, next.Public()), encKey(t, second.Public())}, Cert: base64.StdEncoding.EncodeToString(cert.Raw)}); err != nil {
		t.Fatal(err)
	}
	if !o.iss.Recovery().Equal(cert) {
		t.Fatal("the issuer's recovery certificate is not the new one")
	}
	old, first := o.iss.Root(), o.iss.recovery
	nk := newP256(t)
	at := t0.Add(time.Hour)
	stolen, err := CrossSign(first, o.rec, nk.Public(), old, at)
	if err == nil {
		if err := o.iss.CheckRotate(stolen); err == nil {
			t.Fatal("a root the replaced recovery key certified")
		}
	}
	cross, err := CrossSign(cert, next, nk.Public(), old, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.iss.CheckRotate(cross); err != nil {
		t.Fatal(err)
	}
	if err := o.both(t, next, second, orglog.OpRotate, rotateTo(t, cross)); err != nil {
		t.Fatal(err)
	}
	if err := o.iss.Rotate(cross, "org-2", "", nk, newKey(t), o.groups, at); err != nil {
		t.Fatal(err)
	}
	lines := o.lines
	all, _, err := VerifyLog(lines)
	if err != nil {
		t.Fatalf("the issuer's log read again: %v", err)
	}
	i := slices.IndexFunc(all, func(e Entry) bool { return e.Act == ActRotated })
	e := all[i]
	if e.Recovery == nil || e.RecoveryKeys == nil {
		t.Fatal("the rotated line does not say who the recovery key is")
	}
	oldRoot, newRec := old.PublicKey, mustCert(t, e.Recovery)
	if err := checkRecoveryEntry(e.RecoveryKeys, oldRoot, newRec); err != nil {
		t.Fatal(err)
	}
	if err := checkRecoveryEntry(e.RecoveryKeys, nk.Public(), newRec); err == nil {
		t.Fatal("the entry checks under a root that did not sign it")
	}
	if err := checkRecoveryEntry(e.RecoveryKeys, oldRoot, first); err == nil {
		t.Fatal("the entry checks for another certificate than the one it carries")
	}
	// A line that names a stranger as the recovery key, which certified the
	// stranger's root: refused, whether it brings the entry or not.
	stranger := newKey(t)
	theirs, err := NewRecovery(stranger, o.iss.OrgID(), t0)
	if err != nil {
		t.Fatal(err)
	}
	root, err := CrossSign(theirs, stranger, newP256(t).Public(), old, at)
	if err != nil {
		t.Fatal(err)
	}
	var line map[string]any
	if err := json.Unmarshal(lines[i], &line); err != nil {
		t.Fatal(err)
	}
	line["cert"], line["recovery"] = root.Raw, theirs.Raw
	forged, err := json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyLog(append(slices.Clone(lines[:i]), forged)); err == nil || !strings.Contains(err.Error(), "not the entry that carries this recovery certificate") {
		t.Fatalf("a stranger's recovery key in the issuer's log: %v", err)
	}
}

// Two copies of the member log that part at a change of a key restore no
// issuer: the longer one is not the owner's for being longer
// (spec/rootheld/RecoveryKeys.tla RestoreIssuer).
func TestRestoreRefusesTwoLogsThatPartAtAKey(t *testing.T) {
	t.Parallel()
	o, second, _ := keysOrg(t)
	held := o.iss.MemberLog()
	g, _ := orglog.Parse(held[0])
	branch := func(n int) [][]byte {
		l, err := PinMemberLog(o.root.Public(), held)
		if err != nil {
			t.Fatal(err)
		}
		for range n {
			h, at := l.Head()
			cross, err := CrossSign(o.iss.Recovery(), o.rec, newP256(t).Public(), o.iss.Root(), t0)
			if err != nil {
				t.Fatal(err)
			}
			line, err := SignBothLogEntry(o.rec, second, g.ID(), h, at, orglog.OpRotate, rotateTo(t, cross), t0)
			if err != nil {
				t.Fatal(err)
			}
			if err := l.Append(line, t0); err != nil {
				t.Fatal(err)
			}
		}
		return l.Chain()
	}
	a, b := branch(1), branch(2)
	o.iss.mu.Lock()
	defer o.iss.mu.Unlock()
	for name, from := range map[string][]Published{"the longer one last": {{Log: a}, {Log: b}}, "the longer one first": {{Log: b}, {Log: a}}} {
		if tail, err := o.iss.logTail(from); !errors.Is(err, ErrKeysApart) || !errors.Is(err, ErrIncomplete) || tail != nil {
			t.Errorf("%s: %d entries, %v, want ErrKeysApart", name, len(tail), err)
		} else if !strings.Contains(err.Error(), "nfltr org status") {
			t.Errorf("%s: the refusal names no next step: %v", name, err)
		}
	}
	if tail, err := o.iss.logTail([]Published{{Log: held}, {Log: b}}); err != nil || len(tail) != 2 {
		t.Errorf("one copy behind the other: %d entries, %v", len(tail), err)
	}
}

func mustCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The issuer's log takes a new first recovery key only from an entry the key
// that stays signed too, and only when the member log it is given has that
// very entry.
func TestAuditChecksBothSignersOfARecoveryKey(t *testing.T) {
	t.Parallel()
	o, second, _ := keysOrg(t)
	next := newKey(t)
	cert, err := NewRecovery(next, o.iss.OrgID(), t0)
	if err != nil {
		t.Fatal(err)
	}
	cross, err := CrossSign(cert, next, newP256(t).Public(), o.iss.Root(), t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	g, _ := orglog.Parse(o.iss.MemberLog()[0])
	_, head, err := VerifyLog(o.lines)
	if err != nil {
		t.Fatal(err)
	}
	entry := func(co crypto.Signer, org, prev string, at time.Time) []byte {
		t.Helper()
		line, err := SignBothLogEntry(o.root, co, org, prev, 1, orglog.OpRecoveryKeys, &orglog.RecoveryKeys{Crit: true,
			Recovery: []string{encKey(t, next.Public()), encKey(t, second.Public())}, Cert: base64.StdEncoding.EncodeToString(cert.Raw)}, at)
		if err != nil {
			t.Fatal(err)
		}
		return line
	}
	verify := func(line []byte) error {
		t.Helper()
		b, err := json.Marshal(Entry{Time: t0.Add(time.Hour), Prev: head, Act: ActRotated, Cert: cross.Raw, Recovery: cert.Raw, RecoveryKeys: line})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = VerifyLog(append(slices.Clone(o.lines), b))
		return err
	}
	if verify(entry(newKey(t), g.ID(), g.ID(), t0)) == nil {
		t.Error("a recovery key the root replaced with a stranger")
	}
	own := entry(second, g.ID(), g.ID(), t0)
	if err := verify(own); err != nil {
		t.Fatal(err)
	}
	l := orglog.New(g.ID())
	if err := l.Merge(o.iss.MemberLog()[0]); err != nil {
		t.Fatal(err)
	}
	holds := func(line []byte) bool {
		return (&Issuer{recoveryLines: [][]byte{line}}).checkRecoveryEntries(l) == nil
	}
	if !holds(own) {
		t.Error("a member log that ends before the entry, an old copy, is refused")
	}
	if err := l.Merge(own); err != nil {
		t.Fatal(err)
	}
	if !holds(own) {
		t.Error("its own entry is refused")
	}
	if holds(entry(second, orglog.ZeroID, orglog.ZeroID, t0)) {
		t.Error("an entry of another organisation's member log")
	}
	if holds(entry(second, g.ID(), g.ID(), t0.Add(time.Second))) {
		t.Error("another entry than the one the member log has in its place")
	}
}
