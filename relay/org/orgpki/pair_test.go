// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// TestEnrolByPair: a computer paired by ana's phone (relay-core
// spec/PairQr.tla Append, Confirm's redeem) enrols with a CSR for the pair
// act's key only, as ana, in no group (OwnGroupOnly); the phone removed as
// lost ends it: its name is revoked (RevokeEnds).
func TestEnrolByPair(t *testing.T) {
	o := newLogOrg(t)
	o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@example.com"})
	phone, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpApproverKey, orglog.ApproverKey{Key: encKey(t, phone.Public()), Person: "ana@example.com", Scope: []string{"machine:x/web"}})
	k, other := newKey(t), newKey(t)
	act := orglog.PairAct{Org: o.id, Person: "ana@example.com", Key: encKey(t, k.Public()), Sid: "AAAAAAAAAAAAAAAAAAAAAA", Exp: t0.Add(orglog.PairLife).Format(time.RFC3339)}
	sig, err := orglog.SignPairAct(phone, act)
	if err != nil {
		t.Fatal(err)
	}
	entry := o.sign(t, o.root, orglog.OpPair, orglog.Pair{Act: act, Machine: "ana-mac", Approver: keyID(t, phone.Public()), Sig: sig})
	if a, err := o.iss.AppendLog(entry, t0); err != nil || !a.Appended { // the phone's member connection
		t.Fatalf("the pair entry: %v %+v", err, a)
	}
	if _, _, err := o.iss.EnrolByLog(EnrolRequest{CSR: csr(t, other, "ana-mac"), Entry: entry}, t0); !errors.Is(err, ErrRefused) {
		t.Fatalf("another key's CSR: %v", err)
	}
	der, _, err := o.iss.EnrolByLog(EnrolRequest{CSR: csr(t, k, "ana-mac"), Entry: entry}, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	c := parse(t, der)
	if c.Subject.CommonName != "ana-mac" || orgid.PersonOf(c) != "ana@example.com" || len(c.Subject.OrganizationalUnit) != 0 {
		t.Fatalf("leaf %s person %q groups %v", c.Subject.CommonName, orgid.PersonOf(c), c.Subject.OrganizationalUnit)
	}
	if err := o.admitted(t, c, t0.Add(time.Minute)); err != nil {
		t.Fatalf("the paired computer: %v", err)
	}
	o.must(t, o.root, orglog.OpApproverKeyRemove, orglog.ApproverKeyRemove{Key: keyID(t, phone.Public()), How: orglog.RemoveLost})
	if err := o.admitted(t, c, t0.Add(2*time.Minute)); err == nil {
		t.Fatal("the computer of a lost phone is still admitted")
	}
}
