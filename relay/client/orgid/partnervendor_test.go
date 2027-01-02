// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// restart is db-1's process started again: it holds no vendor in memory
// and reads dir's PartnersFile.
func (x *xgOrg) restart(t *testing.T, dir string) {
	t.Helper()
	x.c.ver.mu.Lock()
	x.c.ver.vendors = nil
	x.c.ver.mu.Unlock()
	x.c.ver.UsePartners(partners(t, dir))
}

// reissue is c's key and names certified by o's issuer of now: a renewal
// into the issuer of a new root.
func (o *testOrg) reissue(t *testing.T, c *x509.Certificate) *x509.Certificate {
	t.Helper()
	tmpl := leafTemplate(t, o.orgID, c.Subject.CommonName, c.Subject.OrganizationalUnit, t0)
	tmpl.EmailAddresses = c.EmailAddresses
	n := mint(t, tmpl, o.iss, c.PublicKey, o.issKey)
	if k, ok := leafKeys.Load(string(c.Raw)); ok {
		leafKeys.Store(string(n.Raw), k)
	}
	return n
}

// heldXG is db-1 with its PartnersFile in a directory, the vendor not yet
// taken, and the approval that names it.
func heldXG(t *testing.T) (*xgOrg, string, []byte) {
	t.Helper()
	x, dir := newXGOrg(t), t.TempDir()
	delete(x.c.ver.vendors, x.vorg)
	x.c.ver.UsePartners(partners(t, dir))
	sa := signed(t, x.act(nil), x.ana, x.anaKey)
	_ = x.admit(t, sa) // the grant names the vendor: it is wanted
	return x, dir, sa
}

// A vendor's rotation that a serving machine took is kept across its
// restart: the proof from before the rotation, with the old root, its
// issuer and the log before the rotate entry, is refused by the new
// process, and the engineer's old certificate admits nothing
// (PartnerRoot.tla NoRollback, Kept; mutant epoch-memory-only).
func TestAVendorsRotationIsKeptAcrossARestart(t *testing.T) {
	t.Parallel()
	x, dir, sa := heldXG(t)
	oldPeer, oldProof := x.vendorProof(t)
	oldIss := x.v.iss
	check(t, x.c.ver.TakeVendor(x.vorg, oldPeer, oldProof, x.at))
	if err := x.admit(t, sa); err != nil {
		t.Fatalf("before the rotation: %v", err)
	}
	x.v.rotate(t, t0.Add(time.Second))
	peer, proof := x.vendorProof(t)
	check(t, x.c.ver.TakeVendor(x.vorg, peer, proof, x.at))
	x.restart(t, dir)
	_ = x.admit(t, sa)
	err := x.c.ver.TakeVendor(x.vorg, oldPeer, oldProof, x.at)
	if !errors.Is(err, ErrPartnerReplay) {
		t.Fatalf("the restarted machine, shown the proof from before the rotation: %v, want ErrPartnerReplay", err)
	}
	if !strings.Contains(err.Error(), "nfltr daemon") {
		t.Errorf("the refusal names no command: %v", err)
	}
	if _, _, err := x.admitAs(t, x.eng, oldIss, sa, x.at); err == nil {
		t.Fatal("the restarted machine admits the engineer under the vendor's old root")
	}
	check(t, x.c.ver.TakeVendor(x.vorg, peer, proof, x.at))
	if _, _, err := x.admitAs(t, x.v.reissue(t, x.eng), x.v.iss, sa, x.at); err != nil {
		t.Fatalf("the engineer, renewed under the vendor's new root: %v", err)
	}
}

// Taking a vendor's rotation moves the machine's one root for it: the
// take says so (the sessions held are checked again), the engineer's
// certificate under the old root is refused from then, and its CRL and
// checkpoint went with it (PartnerRoot.tla OneRoot, mutant
// keep-old-sessions).
func TestAVendorsRotationEndsWhatTheOldRootAdmitted(t *testing.T) {
	t.Parallel()
	x, _, sa := heldXG(t)
	peer, proof := x.vendorProof(t)
	oldIss := x.v.iss
	moved, err := x.c.ver.KeepVendor(x.vorg, peer, proof, x.at)
	if err != nil || !moved {
		t.Fatalf("the first proof: moved %v, %v", moved, err)
	}
	if moved, err := x.c.ver.KeepVendor(x.vorg, peer, proof, x.at); err != nil || moved {
		t.Fatalf("the same proof again: moved %v, %v; want no move", moved, err)
	}
	if _, _, err := x.admitAs(t, x.eng, oldIss, sa, x.at); err != nil {
		t.Fatalf("before the rotation: %v", err)
	}
	x.v.rotate(t, t0.Add(time.Second))
	peer, proof = x.vendorProof(t)
	if moved, err := x.c.ver.KeepVendor(x.vorg, peer, proof, x.at); err != nil || !moved {
		t.Fatalf("the rotation's proof: moved %v, %v; want a move", moved, err)
	}
	if _, _, err := x.admitAs(t, x.eng, oldIss, sa, x.at); err == nil {
		t.Fatal("the engineer's certificate under the old root is admitted after the rotation was taken")
	}
	vd := x.c.ver.vendors[x.vorg]
	if next, _, _ := vd.heldFor(x.eng, oldIss); next != 0 {
		t.Fatal("the old issuer's CRL is still held after the rotation")
	}
}

// A rotation another process of the machine took (or a person imported)
// reaches this one at its reload: the verifier under the old root is
// dropped, and the reload reports the change.
func TestAVendorsRotationTakenByAnotherProcess(t *testing.T) {
	t.Parallel()
	x, dir, sa := heldXG(t)
	peer, proof := x.vendorProof(t)
	oldIss := x.v.iss
	check(t, x.c.ver.TakeVendor(x.vorg, peer, proof, x.at))
	if changed, err := x.c.ver.ReloadPartners(); err != nil || changed {
		t.Fatalf("a reload with nothing new: changed %v, %v", changed, err)
	}
	x.v.rotate(t, t0.Add(time.Second))
	other := partners(t, dir)
	rec, _ := x.v.ml.log.Record()
	if _, moved, err := other.Take(Pin{Genesis: x.vorg, Hand: true}, rec, x.at); err != nil || !moved {
		t.Fatalf("the other process's take: moved %v, %v", moved, err)
	}
	if changed, err := x.c.ver.ReloadPartners(); err != nil || !changed {
		t.Fatalf("the reload after another process took the rotation: changed %v, %v", changed, err)
	}
	if _, _, err := x.admitAs(t, x.eng, oldIss, sa, x.at); !errors.Is(err, orggossip.ErrVendorUnheld) {
		t.Fatalf("the engineer under the old root after the reload: %v, want ErrVendorUnheld (the exchange brings the new root)", err)
	}
}

// Only the recovery key of the grant's genesis moves a vendor's root: a
// rotate entry the root held signed, a root certificate the old root
// signed, and a whole second genesis under the first root key are each
// refused and move nothing (PartnerRoot.tla VouchedOnly, PinnedNeverBroken;
// mutants old-root-vouches, pinned-breaks).
func TestAVendorsRootMovesOnlyByItsRecoveryKey(t *testing.T) {
	t.Parallel()
	x, _, sa := heldXG(t)
	peer, proof := x.vendorProof(t)
	check(t, x.c.ver.TakeVendor(x.vorg, peer, proof, x.at))
	held := x.c.ver.vendors[x.vorg].Root()
	thief := newKey(t) // the thief holds the vendor's root key and names its own successor
	k, err := orglog.EncodeKey(thief.Public())
	check(t, err)
	byRoot := x.v.ml.on(x.v.rootKey, orglog.OpRotate, orglog.Rotate{Root: k})
	next := rootCert(t, x.v.orgID, thief.Public(), x.v.root, x.v.rootKey, t0.Add(time.Second))
	bad := proof
	bad.Root, bad.Entries = next.Raw, append(append([][]byte{}, proof.Entries...), byRoot)
	if moved, err := x.c.ver.KeepVendor(x.vorg, peer, bad, x.at); err == nil || moved {
		t.Fatalf("a successor the old root named: moved %v, %v", moved, err)
	}
	second := (&partnerOrg{testOrg: x.v}).secondGenesis(t)
	bad = proof
	bad.Entries = [][]byte{second.Genesis}
	if moved, err := x.c.ver.KeepVendor(x.vorg, peer, bad, x.at); err == nil || moved {
		t.Fatalf("a second genesis under the first root key: moved %v, %v", moved, err)
	}
	if got := x.c.ver.vendors[x.vorg].Root(); !got.Equal(held) {
		t.Fatal("the vendor's root moved")
	}
	if err := x.admit(t, sa); err != nil {
		t.Fatalf("the engineer after the refused proofs: %v", err)
	}
	// The vendor rotates; a client still under the old root shows the new
	// log with its old root certificate: not the root this machine keeps.
	oldRoot, oldIss := x.v.root, x.v.iss
	x.v.rotate(t, t0.Add(time.Second))
	peer, proof = x.vendorProof(t)
	bad = proof
	bad.Root, bad.Issuer = oldRoot.Raw, oldIss.Raw
	if _, err := x.c.ver.KeepVendor(x.vorg, peer, bad, x.at); !errors.Is(err, ErrPartnerRoot) || !strings.Contains(err.Error(), "nfltr daemon") {
		t.Fatalf("the old root's certificate beside the rotated log: %v, want ErrPartnerRoot naming nfltr daemon", err)
	}
}

// A member the vendor removed stays out across the vendor's rotation: the
// log is one log, and the new root's proof carries the removal
// (PartnerRoot.tla RemovedStaysOut, mutant rotation-forgets-removals).
func TestAVendorsRemovalHoldsAcrossItsRotation(t *testing.T) {
	t.Parallel()
	x, dir, sa := heldXG(t)
	peer, proof := x.vendorProof(t)
	check(t, x.c.ver.TakeVendor(x.vorg, peer, proof, x.at))
	x.v.ml.remove(x.eng)
	x.v.rotate(t, t0.Add(time.Second))
	eng := x.v.reissue(t, x.eng) // the removed key, certified again by the new issuer (a thief's, or a slip)
	peer, proof = x.vendorProof(t)
	for _, who := range []string{"the process", "a restart"} {
		check(t, x.c.ver.TakeVendor(x.vorg, peer, proof, x.at))
		if _, _, err := x.admitAs(t, eng, x.v.iss, sa, x.at); err == nil {
			t.Fatalf("%s admits the removed engineer under the vendor's new root", who)
		}
		x.restart(t, dir)
		_ = x.admit(t, sa)
	}
}

// closed reports whether ch is closed.
func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// A machine's identity signals Changed when a vendor's root moves, so
// the sessions it holds are checked again and the ones under the old
// root are cut, and it reads the kept root back when its process starts
// again: the proof from before the rotation is refused by the new
// process (PartnerRoot.tla OneRoot, Restart; mutants keep-old-sessions,
// epoch-memory-only).
func TestIdentitySignalsAVendorsRotationAndKeepsIt(t *testing.T) {
	t.Parallel()
	c, v := newTestOrg(t, t0), newTestOrg(t, t0)
	vl := v.memberLog(t)
	eng, _ := v.person(t, "eng-1", "eng@vendor.example", "ci")
	vl.add(eng)
	vorg := vl.log.Org()
	dir := t.TempDir()
	now := time.Now()
	c.enrolDir(t, dir, "db-1", now, "db")
	m := load(t, dir)
	want := func(m *Identity) { // a grant this machine's root signed names the vendor
		m.ver.mu.Lock()
		m.ver.want(vorg, now.Add(time.Hour))
		m.ver.mu.Unlock()
	}
	want(m)
	proof := func() (orggossip.Gossip, orggossip.VendorProof) {
		return orggossip.Gossip{Org: vorg, Checkpoint: vl.checkpoint()},
			orggossip.VendorProof{Root: v.root.Raw, Recovery: v.rec.Raw, Issuer: v.iss.Raw, CRL: v.crl(t, now), Entries: vl.lines()}
	}
	oldPeer, oldProof := proof()
	ch := m.Changed()
	check(t, m.TakeVendor(vorg, oldPeer, oldProof))
	if !closed(ch) {
		t.Fatal("the first take of a vendor did not signal Changed")
	}
	ch = m.Changed()
	check(t, m.TakeVendor(vorg, oldPeer, oldProof))
	if closed(ch) {
		t.Fatal("the same proof again signalled Changed")
	}
	v.rotate(t, now.Add(time.Second))
	peer, pr := proof()
	check(t, m.TakeVendor(vorg, peer, pr))
	if !closed(ch) {
		t.Fatal("a vendor's rotation did not signal Changed: sessions under the old root stay open")
	}
	if err := m.TakeVendor(vorg, oldPeer, oldProof); !errors.Is(err, ErrPartnerReplay) {
		t.Fatalf("the proof from before the rotation: %v, want ErrPartnerReplay", err)
	}
	again := load(t, dir)
	want(again)
	if err := again.TakeVendor(vorg, oldPeer, oldProof); !errors.Is(err, ErrPartnerReplay) {
		t.Fatalf("the process started again, shown the proof from before the rotation: %v, want ErrPartnerReplay", err)
	}
	check(t, again.TakeVendor(vorg, peer, pr))
	if h, ok := again.Partners().HeldGenesis(vorg); !ok || h.N == 0 || !h.Pinned {
		t.Fatalf("the process started again holds %+v", h)
	}
}

// A client's proof carries the rotation's record first, so a serving
// machine can follow the root of a vendor whose log is longer than one
// exchange carries (PartnerRoot.tla Deliver by a session's head
// exchange).
func TestVendorProofCarriesTheRecordOfALongLog(t *testing.T) {
	t.Parallel()
	v := newTestOrg(t, t0)
	dir := t.TempDir()
	v.enrolDir(t, dir, "eng-1", time.Now(), "ci")
	for i := range orggossip.MaxGossipEntries + 20 {
		v.ml.sign(v.rootKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: fmt.Sprintf("p%d@vendor.example", i)})
	}
	if load(t, dir).RootBehind() {
		t.Fatal("a machine at its organisation's root says it is behind it")
	}
	v.rotate(t, time.Now().Add(time.Second))
	v.ml.write(dir)
	m := load(t, dir)
	if !m.RootBehind() { // its log names the new root, its certificate is the old root's
		t.Fatal("a machine that has not renewed into the rotated root does not say so")
	}
	p := m.VendorProof()
	if len(p.Entries) > orggossip.MaxGossipEntries {
		t.Fatalf("the proof has %d entries, the most is %d", len(p.Entries), orggossip.MaxGossipEntries)
	}
	_, root, ok := orglog.RecordOf(v.ml.log.Org(), p.Entries)
	want, err := orglog.KeyID(v.rootKey.Public())
	check(t, err)
	if !ok || root.Key != want {
		t.Fatalf("the proof of a long log names root %s (found %v), want the rotated root", idHead(root.Key), ok)
	}
}

// A grant the customer's root, or an approver under it, signed before the
// customer rotated its root is refused after the rotation, and the
// refusal names the command that asks again; a grant the new root signs
// admits the same engineer (PartnerRoot.tla GrantsEnd; mutant
// old-grant-kept).
func TestCrossGrantEndsAtTheCustomersRotation(t *testing.T) {
	t.Parallel()
	x := newXGOrg(t)
	old := map[string][]byte{
		"the old root's":           signed(t, x.act(nil), nil, x.c.rootKey),
		"an old root's approver's": signed(t, x.act(nil), x.ana, x.anaKey),
	}
	for name, sa := range old {
		if err := x.admit(t, sa); err != nil {
			t.Fatalf("%s grant before the rotation: %v", name, err)
		}
	}
	root := x.c.rotate(t, t0.Add(time.Second))
	check(t, x.c.ver.TakeRotation(root.Raw))
	_, err := x.c.ml.take(x.c.ver)
	check(t, err)
	x.c.takeCRL(t, t0.Add(time.Second))
	for name, sa := range old {
		err := x.admit(t, sa)
		if err == nil {
			t.Fatalf("%s grant admits after the customer's rotation", name)
		}
		if !strings.Contains(err.Error(), "nfltr access request") {
			t.Errorf("%s grant's refusal names no command: %v", name, err)
		}
	}
	if err := x.admit(t, signed(t, x.act(nil), nil, x.c.rootKey)); err != nil {
		t.Fatalf("a grant the new root signed: %v", err)
	}
}

// What a client's head exchange tells of the vendor beyond its root is news
// too, each by itself: a machine the vendor removed, a list, a checkpoint.
// The sessions held are checked again then, not at their own end; the same
// proof again is none.
func TestAVendorsRemovalIsNews(t *testing.T) {
	t.Parallel()
	x, _, sa := heldXG(t)
	peer, proof := x.vendorProof(t)
	peer.Checkpoint = x.v.ml.checkpointAt(t0) // the proofs are taken at x.at, not by the wall clock
	take := func(what string, want bool) {
		t.Helper()
		for _, w := range []bool{want, false} {
			if news, err := x.c.ver.KeepVendor(x.vorg, peer, proof, x.at); err != nil || news != w {
				t.Fatalf("%s: news %v, %v; want %v", what, news, err, w)
			}
		}
	}
	take("the first proof", true)
	if err := x.admit(t, sa); err != nil {
		t.Fatalf("before the removal: %v", err)
	}
	proof.CRL = x.v.crl(t, t0.Add(time.Second))
	take("a newer list", true)
	x.v.ml.remove(x.eng)
	proof.Entries = x.v.ml.lines()
	take("a removal", true)
	peer.Checkpoint = x.v.ml.checkpointAt(x.at.Add(-time.Second))
	take("a checkpoint over it", true)
	if err := x.admit(t, sa); err == nil {
		t.Fatal("the engineer the vendor removed is admitted")
	}
}
