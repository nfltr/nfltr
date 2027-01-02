// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// Pairing a computer by a QR (relay-core spec/PairQr.tla): a phone app's approver key signs a pair act
// (PairActPrefix), an entry carries it (OpPair); another phone of the person
// re-signs it (OpPairResign); a phone key is removed as lost (the machines
// only it vouches for end) or replaced (refused while one has no other live
// sponsor). Each test names the PairQr invariant it checks; the Go mutants
// of the same names are in testdata/mutants.txt.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

var (
	kPhoneA, kPhoneA2, kPhoneB = p256(50), p256(51), p256(52) // ana's two phones, bob's
	kPasskeyA                  = p256(53)                     // ana's WebAuthn passkey: no app key
	kComp, kComp2, kComp3      = key(54), key(55), key(56)    // computers to pair
	kStray                     = p256(57)                     // a key no log binds (kx)
)

const sid1, sid2, sid3 = "AAAAAAAAAAAAAAAAAAAAAA", "AQEBAQEBAQEBAQEBAQEBAQ", "AgICAgICAgICAgICAgICAg"

// pairOrg is newOrg with ana's two phone app keys, bob's, and ana's passkey.
func pairOrg(t *testing.T) *fx {
	f := newOrg(t)
	app := func(k crypto.Signer, p string) ApproverKey {
		return ApproverKey{Key: enc(t, k), Person: p, Scope: []string{"machine:ana-1/web"}}
	}
	f.must(kRoot, OpApproverKey, app(kPhoneA, "ana@example.com"))
	f.must(kRoot, OpApproverKey, app(kPhoneA2, "ana@example.com"))
	f.must(kRoot, OpApproverKey, app(kPhoneB, "bob@example.com"))
	f.must(kRoot, OpApproverKey, ApproverKey{Key: enc(t, kPasskeyA), Person: "ana@example.com", RPID: "approve.example.com", Origin: "https://approve.example.com"})
	return f
}

func act(f *fx, comp crypto.Signer, person, sid string) PairAct {
	return PairAct{Org: f.log.org, Person: person, Key: enc(f.t, comp), Sid: sid, Exp: t0.Add(PairLife).Format(time.RFC3339)}
}

// pairBody is the entry body for a signed by phone.
func pairBody(t *testing.T, phone crypto.Signer, a PairAct, name string) Pair {
	t.Helper()
	sig, err := SignPairAct(phone, a)
	if err != nil {
		t.Fatal(err)
	}
	return Pair{Act: a, Machine: name, Approver: kid(t, phone), Sig: sig}
}

func resignBody(t *testing.T, phone crypto.Signer, a PairAct) PairResign {
	t.Helper()
	sig, err := SignPairAct(phone, a)
	if err != nil {
		t.Fatal(err)
	}
	return PairResign{Key: kid(t, kComp), Approver: kid(t, phone), Sig: sig}
}

// paired is pairOrg with kComp paired to ana by her first phone, the entry
// carried by her machine ana-1.
func paired(t *testing.T) (*fx, PairAct) {
	f := pairOrg(t)
	a := act(f, kComp, "ana@example.com", sid1)
	f.must(kAna, OpPair, pairBody(t, kPhoneA, a, "ana-mac"))
	if !admits(f, kComp) {
		t.Fatal("the paired computer is not admitted")
	}
	return f, a
}

func TestPairAdmitsOwnGroupOnly(t *testing.T) {
	// OwnGroupOnly (mutant default-groups): ana-1, which carries the
	// entry, is in ops and web; the paired machine is in no group of the
	// log (its person's own "my machines" only).
	f, _ := paired(t)
	m, _ := f.log.State().Admits(kid(t, kComp))
	if m.Person != "ana@example.com" || m.Machine != "ana-mac" || len(m.Groups) != 0 {
		t.Fatalf("the paired machine: %+v", m)
	}
	if len(m.Sponsors) != 1 || m.Sponsors[0] != kid(t, kPhoneA) {
		t.Fatalf("sponsors %v, want ana's phone", m.Sponsors)
	}
}

func TestPairGrantBindsOwner(t *testing.T) {
	// GrantBindsOwner (mutants any-key, person-from-act): only an app
	// approver key the log binds to the act's person signs a pair act.
	f := pairOrg(t)
	for _, tc := range []struct {
		name  string
		phone crypto.Signer
		a     PairAct
	}{
		{"any-key: a key no log binds", kStray, act(f, kComp, "ana@example.com", sid1)},
		{"person-from-act: bob's phone, ana's act", kPhoneB, act(f, kComp, "ana@example.com", sid1)},
		{"ana's passkey (no app key)", kPasskeyA, act(f, kComp, "ana@example.com", sid1)},
		{"another organisation's act", kPhoneA, func() PairAct { a := act(f, kComp, "ana@example.com", sid1); a.Org = strings.Repeat("e", 64); return a }()},
	} {
		if err := f.log.Append(f.sign(kAna, OpPair, pairBody(t, tc.phone, tc.a, "ana-mac")), t0); !errors.Is(err, ErrAuthority) {
			t.Errorf("%s: %v, want ErrAuthority", tc.name, err)
		}
	}
	// The carrier: the root, an admin or a machine of the act's person.
	f.refused(kBob, OpPair, pairBody(t, kPhoneA, act(f, kComp, "ana@example.com", sid1), "ana-mac"))
	f.refused(kPhoneA, OpPair, pairBody(t, kPhoneA, act(f, kComp, "ana@example.com", sid1), "ana-mac"))
	f.must(kAdmin, OpPair, pairBody(t, kPhoneA, act(f, kComp, "ana@example.com", sid1), "ana-mac"))
}

func TestPairApprovedOnly(t *testing.T) {
	// ApprovedOnly (mutant claim-admits): no entry without the phone's
	// signature over this act, under the pair prefix.
	f := pairOrg(t)
	a := act(f, kComp, "ana@example.com", sid1)
	b := pairBody(t, kPhoneA, a, "ana-mac")
	unsigned := b
	unsigned.Sig = ""
	other := pairBody(t, kPhoneA, act(f, kComp2, "ana@example.com", sid1), "ana-mac")
	other.Act = a // a signature over another act
	grantPrefixed := b
	msg, _ := a.encode()
	sum := sha256.Sum256(append([]byte("nfltr-org-grant-v1\x00"), msg...))
	sig, err := ecdsa.SignASN1(rand.Reader, kPhoneA.(*ecdsa.PrivateKey), sum[:])
	if err != nil {
		t.Fatal(err)
	}
	grantPrefixed.Sig = base64.StdEncoding.EncodeToString(sig)
	for name, body := range map[string]Pair{"no signature": unsigned, "another act's signature": other, "a grant act's prefix": grantPrefixed} {
		if err := f.log.Append(f.sign(kAna, OpPair, body), t0); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestPairSingleUse(t *testing.T) {
	// SingleUse (mutant replay): one entry per QR session.
	f, _ := paired(t)
	f.refused(kAna, OpPair, pairBody(t, kPhoneA, act(f, kComp2, "ana@example.com", sid1), "ana-mac2"))
}

func TestPairKeyOnce(t *testing.T) {
	// KeyOnce (mutant rejoin): a machine key the log holds never pairs
	// again, nor does any key it has seen.
	f, _ := paired(t)
	f.refused(kAna, OpPair, pairBody(t, kPhoneA, act(f, kComp, "ana@example.com", sid2), "ana-mac2"))
	f.refused(kAna, OpPair, pairBody(t, kPhoneA, act(f, kBob, "ana@example.com", sid2), "ana-mac2"))
}

func TestPairExpiredNeverEnrols(t *testing.T) {
	// ExpiredNeverEnrols (mutant no-expiry): the log takes the act only
	// by its exp, and an exp at most PairLife ahead.
	f := pairOrg(t)
	a := act(f, kComp, "ana@example.com", sid1)
	if err := f.log.Append(f.sign(kAna, OpPair, pairBody(t, kPhoneA, a, "ana-mac")), t0.Add(PairLife+time.Second)); !errors.Is(err, ErrExpired) {
		t.Errorf("after exp: %v, want ErrExpired", err)
	}
	far := a
	far.Exp = t0.Add(PairLife + time.Minute).Format(time.RFC3339)
	if err := f.log.Append(f.sign(kAna, OpPair, pairBody(t, kPhoneA, far, "ana-mac")), t0); !errors.Is(err, ErrExpired) {
		t.Errorf("an exp beyond PairLife: %v, want ErrExpired", err)
	}
	if err := f.log.Append(f.sign(kAna, OpPair, pairBody(t, kPhoneA, a, "ana-mac")), t0.Add(PairLife)); err != nil {
		t.Errorf("at exp: %v", err)
	}
}

func TestPairRemovedNeverEnrols(t *testing.T) {
	// RemovedNeverEnrols (mutant removed-key): a removed phone key or
	// person pairs nothing.
	f := pairOrg(t)
	f.must(kRoot, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, kPhoneA), How: RemoveLost})
	f.refused(kAna, OpPair, pairBody(t, kPhoneA, act(f, kComp, "ana@example.com", sid1), "ana-mac"))
	f.must(kRoot, OpPersonRemove, PersonRemove{Email: "bob@example.com"})
	f.refused(kRoot, OpPair, pairBody(t, kPhoneB, act(f, kComp, "bob@example.com", sid1), "bob-mac"))
}

func TestPairRevokeEnds(t *testing.T) {
	// RevokeEnds (mutant sponsor-ignored, today's OpApproverKeyRemove):
	// a phone removed as lost ends every machine only it vouches for, at
	// once, also by a removal on another branch; a machine another live
	// phone re-signed stays.
	f, _ := paired(t)
	f.must(kRoot, OpPair, pairBody(t, kPhoneA, act(f, kComp2, "ana@example.com", sid2), "ana-mac2"))
	f.must(kRoot, OpPairResign, PairResign{Key: kid(t, kComp2), Approver: kid(t, kPhoneA2), Sig: resignBody(t, kPhoneA2, act(f, kComp2, "ana@example.com", sid2)).Sig})
	f.must(kRoot, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, kPhoneA), How: RemoveLost})
	if admits(f, kComp) {
		t.Error("a machine only the lost phone vouched for is still admitted")
	}
	if !admits(f, kComp2) {
		t.Error("a machine the other phone re-signed lost access")
	}
	if got := f.log.State().OnlySponsor(kid(t, kPhoneA2)); len(got) != 1 || got[0].Machine != "ana-mac2" {
		t.Errorf("OnlySponsor(phone 2) = %v, want ana-mac2", got)
	}
	// A machine that is not admitted signs no entry.
	f.refused(kComp, OpCode, Code{Key: enc(t, kCode), Person: "ana@example.com", Names: []string{"*"}, Expires: exp})
	f.refused(kComp, OpMachineRemove, MachineRemove{Key: kid(t, kComp2)}) // a machine of its own person
	f.refused(kComp, OpMachineRemove, MachineRemove{Key: kid(t, kComp)})  // itself, which needs no power

	// The same removal on another branch (beside a root entry): it ends
	// the machine whichever branch the chain takes.
	g, _ := paired(t)
	gh, gn := g.log.Head()
	g.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	if err := g.log.Merge(g.on(gh, gn, kRoot, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, kPhoneA), How: RemoveLost})); err != nil {
		t.Fatal(err)
	}
	if admits(g, kComp) {
		t.Error("a lost removal on another branch did not end the machine")
	}
}

func TestPairResignLive(t *testing.T) {
	// ResignLive (mutant resign-removed): only a live app key of the
	// machine's person re-signs, over the pair entry's own act.
	f, a := paired(t)
	f.must(kRoot, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, kPhoneA2), How: RemoveLost})
	f.refused(kAna, OpPairResign, resignBody(t, kPhoneA2, a))
	f.refused(kAna, OpPairResign, resignBody(t, kPhoneB, a))
	f.refused(kAna, OpPairResign, resignBody(t, kPhoneA, a)) // a sponsor already
	f.refused(kAna, OpPairResign, resignBody(t, kStray, a))
	f.refused(kBob, OpPairResign, resignBody(t, kPhoneA, a))
	other := a
	other.Sid = sid3
	f.refused(kAna, OpPairResign, resignBody(t, kPhoneA, other))
}

func TestPairReplaceNoOutage(t *testing.T) {
	// ReplaceNoOutage (mutant replace-early): a replaced phone goes only
	// once each machine it vouches for has another live sponsor; the
	// refusal names the machines and the step.
	f, a := paired(t)
	err := f.log.Append(f.sign(kRoot, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, kPhoneA), How: RemoveReplaced}), t0)
	if !errors.Is(err, ErrAuthority) || !strings.Contains(err.Error(), "ana-mac") || !strings.Contains(err.Error(), "re-sign them from your new phone first (Settings > Phones > Take over), then run this again") {
		t.Fatalf("replace before the re-sign: %v", err)
	}
	f.refused(kRoot, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, kPhoneA), How: "stolen"})
	f.must(kAna, OpPairResign, resignBody(t, kPhoneA2, a))
	f.must(kRoot, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, kPhoneA), How: RemoveReplaced})
	if !admits(f, kComp) {
		t.Error("the replaced phone's machine lost access")
	}
}

func TestPairReapproveAfterLoss(t *testing.T) {
	// WitnessReapproved: after a loss, another phone of the person
	// re-signs the machine and it is admitted again, with no new QR.
	f, a := paired(t)
	f.must(kRoot, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, kPhoneA), How: RemoveLost})
	if admits(f, kComp) {
		t.Fatal("not ended by the loss")
	}
	f.must(kAna, OpPairResign, resignBody(t, kPhoneA2, a))
	if !admits(f, kComp) {
		t.Error("the re-approved machine is not admitted")
	}
}
