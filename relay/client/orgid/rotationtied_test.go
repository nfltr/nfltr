// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// A rotation reaches a verifier twice, apart: the new root's certificate
// and the log's rotate entry. A verifier that took the certificate and is
// kept from the entry admits no one: its chain is still the old root's to
// sign, and the old root's key (the stolen one the rotation answers)
// signs an approver in and a checkpoint, which then count for nothing.
// The owner's log and the new root's checkpoint, once they arrive, put
// the verifier on the owner's chain, without the thief's entries (relay
// spec/rootheld RotationTied; mutant rotation-untied).
func TestOldRootSignsNothingOnceTheNewRootIsTrusted(t *testing.T) {
	t.Parallel()
	o, l, _ := cpOrg(t)
	bob, bobKey := o.person(t, "bob-1", "bob@acme.com", "ci")
	l.add(bob)
	_, err := o.ver.TakeLog(l.lines())
	check(t, err)
	if took, err := o.ver.TakeCheckpoint(l.checkpointAt(t0), t0); err != nil || !took {
		t.Fatalf("the checkpoint before the rotation: %v %v", took, err)
	}
	if _, err := o.ver.Check(bob, o.iss, Peer{}, t0.Add(time.Minute)); err != nil {
		t.Fatalf("bob-1 before the rotation: %v", err)
	}
	oldKey := o.rootKey
	thief := orglog.New(l.log.Org()) // the log as it was before the rotation
	check(t, thief.Merge(l.lines()...))

	at := t0.Add(time.Hour)
	cross := o.rotate(t, at) // the owner's log takes the rotate entry; the verifier is kept from it
	check(t, o.ver.TakeRotation(cross.Raw))
	o.takeCRL(t, at)
	tmpl := leafTemplate(t, o.orgID, "bob-1", []string{"ci"}, at)
	tmpl.EmailAddresses = []string{"bob@acme.com"}
	renewed := mint(t, tmpl, o.iss, bobKey.Public(), o.issKey)
	if _, err := o.ver.Check(renewed, o.iss, Peer{}, at); err == nil {
		t.Fatal("the new root trusted and no rotate entry held: bob-1 is admitted from a chain the old root still signs")
	}

	sign := func(op string, body any) []byte {
		b, err := orglog.Body(body)
		check(t, err)
		h, n := thief.Head()
		line, err := orglog.Sign(oldKey, orglog.Entry{V: 1, Org: thief.Org(), N: n + 1, Prev: h, Op: op, At: at.Add(time.Minute).Format(time.RFC3339), Body: b})
		check(t, err)
		check(t, thief.Append(line, at.Add(time.Minute)))
		return line
	}
	place := orglog.Place{Service: "pg", Place: "machine:bob-1"}
	evil := [][]byte{
		sign(orglog.OpPersonAdd, orglog.PersonAdd{Email: "thief@acme.com"}),
		sign(orglog.OpApprovers, orglog.Approvers{Service: place.Service, Place: place.Place, Persons: []string{"thief@acme.com"}}),
	}
	cp, err := orglog.SignCheckpoint(oldKey, orglog.NewCheckpoint(thief, nil, orglog.Numbers{}, at.Add(time.Minute)))
	check(t, err)
	_, _ = o.ver.TakeLog(evil)
	if took, err := o.ver.TakeCheckpoint(cp, at.Add(time.Minute)); took || err == nil {
		t.Fatalf("the old root's checkpoint after the rotation was taken: took %v, %v", took, err)
	}
	if st := o.ver.log.State(); len(st.Approvers) != 0 || len(st.Persons) != 0 || len(st.Machines) != 0 {
		t.Fatalf("the verifier uses a chain the old root signs: approvers %v, %d persons, %d machines", st.Approvers, len(st.Persons), len(st.Machines))
	}
	if _, err := o.ver.Check(renewed, o.iss, Peer{}, at.Add(time.Minute)); err == nil {
		t.Fatal("bob-1 is admitted from the old root's chain")
	}

	// The owner's log and the new root's checkpoint arrive.
	_, _ = o.ver.TakeLog(l.lines()) // the rotate entry is a second entry on its parent here: the checkpoint names it
	if took, err := o.ver.TakeCheckpoint(l.checkpointAt(at.Add(2*time.Minute)), at.Add(2*time.Minute)); err != nil || !took {
		t.Fatalf("the new root's checkpoint: %v %v", took, err)
	}
	if _, err := o.ver.Check(renewed, o.iss, Peer{}, at.Add(2*time.Minute)); err != nil {
		t.Fatalf("bob-1 once the rotate entry and the new root's checkpoint are held: %v", err)
	}
	st := o.ver.log.State()
	if _, ok := st.Persons["thief@acme.com"]; ok || len(st.Approvers[place]) != 0 {
		t.Fatalf("the old root's entries count after the rotation: approvers %v", st.Approvers)
	}
}

// A verifier that starts after the rotation (the new root pinned from its
// file, the log read with its rotate entry) is tied to the new root too.
// An admin delegated before the rotation, whose key the thief also holds,
// signs a checkpoint of the head before the rotate entry: taken, it would
// move the verifier to a chain the old root still signs. It is refused
// (mutant pin-untied).
func TestVerifierPinnedAfterTheRotationStaysOnTheRotatedChain(t *testing.T) {
	t.Parallel()
	o, l, _ := cpOrg(t)
	adm, admKey := o.person(t, "adm-1", "adm@acme.com", "ci")
	l.add(adm)
	key, err := orglog.EncodeKey(adm.PublicKey)
	check(t, err)
	l.sign(o.rootKey, orglog.OpDelegate, orglog.Delegate{Key: key, Person: "adm@acme.com", Machine: "adm-1"})
	before := orglog.New(l.log.Org()) // the log as it was before the rotation
	check(t, before.Merge(l.lines()...))

	at := t0.Add(time.Hour)
	o.rotate(t, at)
	v, err := NewVerifier(o.root, o.rec, Fingerprint(o.root), Fingerprint(o.rec))
	check(t, err)
	_, err = v.TakeLog(l.lines())
	check(t, err)
	if took, err := v.TakeCheckpoint(l.checkpointAt(at), at); err != nil || !took {
		t.Fatalf("the new root's checkpoint: %v %v", took, err)
	}
	old, err := orglog.SignCheckpoint(admKey, orglog.NewCheckpoint(before, nil, orglog.Numbers{}, at.Add(time.Minute)))
	check(t, err)
	if took, err := v.TakeCheckpoint(old, at.Add(time.Minute)); took || err == nil {
		t.Fatalf("an admin's checkpoint of the head before the rotate: took %v, %v", took, err)
	}
	want, err := orglog.KeyID(o.rootKey.Public())
	check(t, err)
	if got := v.log.State().Root; got != want {
		t.Fatalf("the verifier's chain has root %.12s, want the new root %.12s", got, want)
	}
}
