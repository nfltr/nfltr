// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"fmt"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// vendorProof is x's vendor's honest proof and Gossip.
func (x *xgOrg) vendorProof(t *testing.T) (orggossip.Gossip, orggossip.VendorProof) {
	t.Helper()
	return orggossip.Gossip{Org: x.vorg, Checkpoint: x.v.ml.checkpoint()},
		orggossip.VendorProof{Root: x.v.root.Raw, Recovery: x.v.rec.Raw, Issuer: x.v.iss.Raw, CRL: x.v.crl(t, t0), Entries: x.v.ml.lines()}
}

// A vendor's root or recovery certificate that the vendor's own keys did
// not sign, taken first, is refused and nothing of it is kept: the honest
// proof after it admits the vendor's engineer.
func TestAForgedVendorCertificateDeniesNoGrant(t *testing.T) {
	t.Parallel()
	forge := func(t *testing.T, name string, pub any) []byte {
		tmpl := caTemplate(t, name, t0, 30*time.Second)
		return mint(t, tmpl, tmpl, pub, newKey(t)).Raw
	}
	for name, edit := range map[string]func(*testing.T, *xgOrg, *orggossip.VendorProof){
		"the root's key, another's signature": func(t *testing.T, x *xgOrg, p *orggossip.VendorProof) {
			p.Root = forge(t, x.v.root.Subject.CommonName, x.v.rootKey.Public())
		},
		"a recovery of another key, which signs the root's key": func(t *testing.T, x *xgOrg, p *orggossip.VendorProof) {
			k := newKey(t)
			tmpl := caTemplate(t, x.v.rec.Subject.CommonName, t0, time.Hour)
			rec := mint(t, tmpl, tmpl, k.Public(), k)
			rt := caTemplate(t, x.v.root.Subject.CommonName, t0, time.Hour)
			p.Recovery, p.Root = rec.Raw, mint(t, rt, rec, x.v.rootKey.Public(), k).Raw
		},
		"no genesis entry": func(_ *testing.T, _ *xgOrg, p *orggossip.VendorProof) { p.Entries = p.Entries[1:] },
		"more entries than one exchange carries": func(_ *testing.T, _ *xgOrg, p *orggossip.VendorProof) {
			for len(p.Entries) <= orggossip.MaxGossipEntries {
				p.Entries = append(p.Entries, p.Entries[0])
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newXGOrg(t)
			delete(x.c.ver.vendors, x.vorg)
			sa := signed(t, x.act(nil), x.ana, x.anaKey)
			if err := x.admit(t, sa); err == nil {
				t.Fatal("admitted before the vendor is held")
			}
			peer, bad := x.vendorProof(t)
			edit(t, x, &bad)
			if err := x.c.ver.TakeVendor(x.vorg, peer, bad, x.at); err == nil || x.c.ver.vendors[x.vorg] != nil {
				t.Fatalf("the forged proof: %v, a verifier kept from it: %v", err, x.c.ver.vendors[x.vorg] != nil)
			}
			peer, proof := x.vendorProof(t)
			check(t, x.c.ver.TakeVendor(x.vorg, peer, proof, x.at))
			if err := x.admit(t, sa); err != nil {
				t.Fatalf("the engineer after the vendor's honest proof: %v", err)
			}
		})
	}
}

// Lines no key of the vendor's log signed are not kept in the vendor's
// log this machine holds, whoever's session brought them.
func TestAVendorProofsUnsignedLinesAreNotKept(t *testing.T) {
	t.Parallel()
	x := newXGOrg(t)
	delete(x.c.ver.vendors, x.vorg)
	_ = x.admit(t, signed(t, x.act(nil), x.ana, x.anaKey))
	peer, proof := x.vendorProof(t)
	honest := len(proof.Entries)
	for i := range 50 {
		proof.Entries = append(proof.Entries, x.v.ml.on(newKey(t), orglog.OpPersonAdd, orglog.PersonAdd{Email: fmt.Sprintf("j%d@x", i)}))
	}
	for range 2 { // the first proof, and one for a vendor held
		check(t, x.c.ver.TakeVendor(x.vorg, peer, proof, x.at))
		if n := len(x.c.ver.vendors[x.vorg].LogLines()); n != honest {
			t.Fatalf("%d lines of the vendor's log are held, want its %d", n, honest)
		}
	}
}

// A vendor that rotated its root is taken from its engineer's next proof,
// though a session from before the rotation (or a replay of its proof)
// came first; an older root's proof afterwards moves nothing back.
func TestAVendorsRotationIsTaken(t *testing.T) {
	t.Parallel()
	x := newXGOrg(t)
	delete(x.c.ver.vendors, x.vorg)
	sa := signed(t, x.act(nil), x.ana, x.anaKey)
	_ = x.admit(t, sa)
	oldPeer, oldProof := x.vendorProof(t)
	check(t, x.c.ver.TakeVendor(x.vorg, oldPeer, oldProof, x.at))
	x.v.rotate(t, t0.Add(time.Second))
	peer, proof := x.vendorProof(t)
	check(t, x.c.ver.TakeVendor(x.vorg, peer, proof, x.at))
	if got := x.c.ver.vendors[x.vorg].Root(); !got.Equal(x.v.root) {
		t.Fatal("the vendor's new root was not taken from its proof")
	}
	_ = x.c.ver.TakeVendor(x.vorg, oldPeer, oldProof, x.at)
	if got := x.c.ver.vendors[x.vorg].Root(); !got.Equal(x.v.root) {
		t.Fatal("a replayed proof from before the rotation moved the vendor's root back")
	}
}
