// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// signedTwice is an organisation whose root removed maker-1 on a head that had
// moved, and again: stale is the first copy. In between maker-1 made a code,
// and the root removed lost-1. junk is what another member signed before that and
// that counts for nothing.
func signedTwice(t *testing.T) (o *testOrg, l *memberLog, lost, stays *x509.Certificate, stale []byte, junk [][]byte) {
	t.Helper()
	o = newTestOrg(t, t0)
	lost, _ = o.person(t, "lost-1", "ana@acme.com", "ci")
	stays, _ = o.person(t, "stays-1", "ana@acme.com", "ci")
	eve, eveKey := o.person(t, "eve-1", "eve@acme.com", "ci")
	maker, makerKey := o.person(t, "maker-1", "ana@acme.com", "ci")
	l = o.memberLog(t)
	l.add(lost)
	l.add(stays)
	l.add(eve)
	for i := range 2 * orggossip.MaxGossipEntries {
		junk = append(junk, l.on(eveKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: fmt.Sprintf("j%d@acme.com", i)}))
	}
	l.add(maker)
	_, err := o.ver.TakeLog(l.lines())
	check(t, err)
	_, err = o.ver.TakeCheckpoint(l.checkpointAt(t0), t0)
	check(t, err)
	stale = l.on(o.rootKey, orglog.OpMachineRemove, orglog.MachineRemove{Key: must(orglog.KeyID(maker.PublicKey))})
	l.sign(makerKey, orglog.OpCode, orglog.Code{Key: must(orglog.EncodeKey(newKey(t).Public())), Person: "ana@acme.com", Names: []string{"*"}, Uses: 1, Expires: t0.Add(time.Hour).Format(time.RFC3339)})
	l.remove(lost)
	l.remove(maker)
	return o, l, lost, stays, stale, junk
}

// A machine that a relay handed the first copy of a removal signed twice
// refuses at once what was removed after it, takes the next checkpoints, and
// so goes on admitting the others when the one it held lapses. Before, it
// admitted the removed machine for those 7 days and then nobody, for good.
func TestAMachineGoesOnPastARefusedEntry(t *testing.T) {
	t.Parallel()
	o, l, lost, stays, stale, _ := signedTwice(t)
	_, err := o.ver.TakeLog([][]byte{stale})
	check(t, err)
	for day := range 10 {
		now := t0.Add(time.Duration(day) * 24 * time.Hour)
		o.takeCRL(t, now)
		_, err := o.ver.TakeLog(l.lines())
		check(t, err)
		if _, _, err := o.ver.logAdmits(lost); err == nil {
			t.Fatalf("day %d: the removed machine is admitted", day)
		}
		if day%3 == 0 {
			if took, err := o.ver.TakeCheckpoint(l.checkpointAt(now), now); err != nil || took != (day > 0) {
				t.Fatalf("day %d: the checkpoint taken %v: %v", day, took, err)
			}
		}
		if err := o.ver.CheckpointFault(now); err != nil {
			t.Fatalf("day %d: %v", day, err)
		}
		if _, _, err := o.ver.logAdmits(stays); err != nil {
			t.Fatalf("day %d: a machine nobody removed is refused: %v", day, err)
		}
	}
}

// A removal goes to a peer in the first exchange with the refused entry it
// follows, before what counts for nothing.
func TestARefusedEntryGoesWithTheRemovalAfterIt(t *testing.T) {
	t.Parallel()
	o, l, lost, _, stale, junk := signedTwice(t)
	peer, err := NewVerifier(o.root, o.rec, Fingerprint(o.root), Fingerprint(o.rec))
	check(t, err)
	chain := l.log.Chain()
	before := chain[:len(chain)-3] // up to the first copy
	_, err = peer.TakeLog(before)
	check(t, err)
	at := must(orglog.Parse(before[len(before)-1]))
	// This end heard all of it from peers too, and is itself on the first copy.
	_, err = o.ver.TakeLog([][]byte{stale})
	check(t, err)
	_, err = o.ver.HoldLog(slices.Concat(junk, l.lines()))
	check(t, err)
	sent := o.ver.GossipLines(at.ID(), at.N)
	if len(sent) != orggossip.MaxGossipEntries {
		t.Fatalf("%d entries sent, want a full frame", len(sent))
	}
	for _, want := range append(slices.Clone(chain[len(chain)-3:]), stale) {
		if !slices.ContainsFunc(sent, func(s []byte) bool { return bytes.Equal(s, want) }) {
			t.Errorf("not in the first exchange: %s", want)
		}
	}
	_, err = peer.HoldLog(sent)
	check(t, err)
	if _, _, err := peer.logAdmits(lost); err == nil {
		t.Error("the peer admits the removed machine after the first exchange")
	}
}

// An admin's machine that took a stolen admin key's checkpoint of a fork is
// back on the sequencer's chain once the root has taken that key back: the
// checkpoint it signs next names that chain, for everybody.
func TestAnAdminDoesNotRenewARevokedAdminsFork(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t, t0)
	adm, admKey := o.person(t, "adm-1", "ana@acme.com", "ci")
	thief, thiefKey := o.person(t, "thief-1", "ana@acme.com", "ci")
	victim, _ := o.person(t, "victim-1", "ana@acme.com", "ci")
	later, _ := o.person(t, "later-1", "ana@acme.com", "ci")
	l := o.memberLog(t)
	l.add(adm)
	l.add(thief)
	l.add(victim)
	for _, c := range []*x509.Certificate{adm, thief} {
		l.sign(o.rootKey, orglog.OpDelegate, orglog.Delegate{Key: must(orglog.EncodeKey(c.PublicKey)), Person: "ana@acme.com", Machine: c.Subject.CommonName})
	}
	_, err := o.ver.TakeLog(l.lines())
	check(t, err)
	_, err = o.ver.TakeCheckpoint(l.checkpointAt(t0), t0)
	check(t, err)
	fork := l.on(thiefKey, orglog.OpMachineRemove, orglog.MachineRemove{Key: must(orglog.KeyID(victim.PublicKey))})
	forked := orglog.New(l.log.Org())
	check(t, forked.Merge(append(l.lines(), fork)...))
	now := t0.Add(time.Hour)
	_, err = o.ver.HoldLog([][]byte{fork})
	check(t, err)
	took, err := o.ver.TakeCheckpoint(must(orglog.SignCheckpoint(thiefKey, orglog.NewCheckpoint(forked, nil, orglog.Numbers{}, now))), now)
	check(t, err)
	if !took {
		t.Fatal("setup: the stolen key's checkpoint is not taken")
	}
	l.sign(o.rootKey, orglog.OpUndelegate, orglog.Undelegate{Key: must(orglog.KeyID(thief.PublicKey))})
	l.add(later)
	_, err = o.ver.TakeLog(l.lines())
	check(t, err)
	for _, c := range []*x509.Certificate{victim, later} {
		if _, _, err := o.ver.logAdmits(c); err != nil {
			t.Error(err)
		}
	}
	line, err := o.ver.SignCheckpoint(admKey, now.Add(time.Hour))
	check(t, err)
	head, _ := l.log.Head()
	if c := must(orglog.ParseCheckpoint(line)); c.Head != head {
		t.Error("the admin's next checkpoint names the revoked admin's fork")
	}
}

// Another organisation's log, as a serving machine takes it from a client's
// proof, holds a refused entry with the removal after it: the removed machine is
// out, and the next checkpoint is taken.
func TestAPartnersRemovalAfterARefusedEntryCounts(t *testing.T) {
	t.Parallel()
	for _, together := range []bool{true, false} {
		o, l, lost, stays, stale, junk := signedTwice(t)
		serving := newTestOrg(t, t0)
		_, err := serving.ver.TakeLog(serving.memberLog(t).lines())
		check(t, err)
		chain, org := l.log.Chain(), l.log.Org()
		proofs := [][][]byte{append(slices.Clone(chain), stale, junk[0])}
		if !together {
			proofs = [][][]byte{append(slices.Clone(chain[:len(chain)-3]), stale), chain}
		}
		var vd *Verifier
		for _, p := range proofs {
			vd, err = serving.ver.pinnedVendor(org, o.root, o.rec, p)
			check(t, err)
		}
		if slices.ContainsFunc(vd.LogLines(), func(s []byte) bool { return bytes.Equal(s, junk[0]) }) {
			t.Error("an entry that nothing after it needs is kept")
		}
		if _, _, err := vd.logAdmits(lost); err == nil {
			t.Errorf("in one proof %v: the removed machine is admitted", together)
		}
		if _, err := vd.TakeCheckpoint(l.checkpointAt(t0), t0); err != nil {
			t.Errorf("in one proof %v: %v", together, err)
		}
		if _, _, err := vd.logAdmits(stays); err != nil {
			t.Errorf("in one proof %v: a machine nobody removed: %v", together, err)
		}
	}
}

// A revoked admin's endless refused entries, with one that counts at their end,
// go after a removal.
func TestARemovalGoesBeforeRefusedEntriesThatLeadOn(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t, t0)
	lost, _ := o.person(t, "lost-1", "ana@acme.com", "ci")
	maker, makerKey := o.person(t, "maker-1", "ana@acme.com", "ci")
	l := o.memberLog(t)
	l.add(lost)
	l.add(maker)
	l.sign(o.rootKey, orglog.OpDelegate, orglog.Delegate{Key: must(orglog.EncodeKey(maker.PublicKey)), Person: "ana@acme.com", Machine: "maker-1"})
	code := newKey(t)
	l.sign(makerKey, orglog.OpCode, orglog.Code{Key: must(orglog.EncodeKey(code.Public())), Person: "ana@acme.com", Names: []string{"*"}, Uses: 1, Expires: t0.Add(time.Hour).Format(time.RFC3339)})
	h, n := l.log.Head()
	prev, at := h, n
	on := func(key crypto.Signer, op string, body any) []byte {
		line := must(orglog.Sign(key, orglog.Entry{V: 1, Org: l.log.Org(), N: at + 1, Prev: prev, Op: op, At: t0.UTC().Format(time.RFC3339), Body: must(orglog.Body(body))}))
		prev, at = must(orglog.Parse(line)).ID(), at+1
		return line
	}
	var flood [][]byte
	for i := range 40 {
		flood = append(flood, on(makerKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: fmt.Sprintf("x%d@acme.com", i)}))
	}
	flood = append(flood, on(code, orglog.OpRedeem, orglog.Redeem{Key: must(orglog.EncodeKey(newKey(t).Public())), Machine: "zz-1"}))
	undelegate := orglog.Undelegate{Key: must(orglog.KeyID(maker.PublicKey))}
	revoked := l.on(o.rootKey, orglog.OpUndelegate, undelegate)
	l.sign(makerKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: "cy@acme.com"})
	l.sign(o.rootKey, orglog.OpUndelegate, undelegate)
	for i := range 50 {
		l.sign(o.rootKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: fmt.Sprintf("y%d@acme.com", i)})
	}
	l.remove(lost)
	_, err := o.ver.TakeLog(l.lines())
	check(t, err)
	_, err = o.ver.HoldLog(append(flood, revoked))
	check(t, err)
	if !o.ver.log.Valid(prev) {
		t.Fatal("setup: the flood leads to no entry that counts")
	}
	last, sent := l.lines()[len(l.lines())-1], o.ver.GossipLines(h, n)
	place := func(line []byte) int {
		return slices.IndexFunc(sent, func(s []byte) bool { return bytes.Equal(s, line) })
	}
	if r, f := place(last), place(flood[0]); r < 0 || r > f {
		t.Errorf("the removal is entry %d of the exchange, the refused ones start at %d", r, f)
	}
}
