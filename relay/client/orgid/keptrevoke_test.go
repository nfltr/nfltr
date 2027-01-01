// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/ed25519"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A serving machine keeps a direct grant's revoke across the root's
// rotation and a restart, whoever signed it: the grant, signed by an
// approver key (a passkey) the member log still names, stands on under the
// new root (one a machine signed ends with that machine's certificate). The
// root's own revoke was checked against the new root and dropped
// (CrossGrant.tla RevokeKept, mutant revoke-rechecked-on-restart).
func TestAKeptRevokeOutlivesARotationAndARestart(t *testing.T) {
	t.Parallel()
	for _, by := range []string{"the approver", "the root"} {
		g := newGrantOrg(t)
		dir := t.TempDir()
		p := newSoftPasskey(t)
		p.enrol(t, g.l)
		_, err := g.l.take(g.o.ver)
		check(t, err)
		sa := withRequest(t, mustJSON(t, p.sign(t, mustJSON(t, g.directAct(t, nil)), nil)), testRequest(g.o.orgID, "", ""), g.bob)
		rev := mustJSON(t, p.sign(t, mustJSON(t, GrantAct{OrgID: g.o.orgID, Act: GrantRevokeAct, ID: "r-12345678"}), nil))
		if by == "the root" {
			rev = revokeAct(t, g.o.orgID, "r-12345678", nil, g.o.rootKey)
		}
		if changed, err := KeepRevokes(dir, g.o.ver, [][]byte{rev}); !changed || err != nil {
			t.Fatalf("%s's revoke: changed %v, %v", by, changed, err)
		}
		at := g.at.Add(time.Minute)
		g.o.rotate(t, at)
		// The restart: the new root pinned, then the files in Reload's order.
		again, err := NewVerifier(g.o.root, g.o.rec, Fingerprint(g.o.root), Fingerprint(g.o.rec))
		check(t, err)
		file, err := os.ReadFile(filepath.Join(dir, RevokesFile))
		check(t, err)
		_, err = g.l.take(again)
		check(t, err)
		again.TakeKeptRevokes(file)
		check(t, again.TakeCRL(g.o.crl(t, at), g.o.iss, at))
		// bob renewed into the new issuer with the key the grant names.
		k, _ := leafKeys.Load(string(g.bob.Raw))
		bobKey := k.(ed25519.PrivateKey)
		tmpl := leafTemplate(t, g.o.orgID, "bob-1", []string{"ci"}, t0)
		tmpl.EmailAddresses = []string{"bob@acme.com"}
		bob := mint(t, tmpl, g.o.iss, bobKey.Public(), g.o.issKey)
		dc, err := DirectCarrier(sa, bob, bobKey)
		check(t, err)
		if _, err := AdmitClient(again, &Rules{}, []*x509.Certificate{bob, g.o.iss, dc}, g.self, []string{"pg"}, at); err == nil || !strings.Contains(err.Error(), "was revoked") {
			t.Errorf("%s revoked the grant; after the rotation and a restart: %v", by, err)
		}
	}
}

// Only what this machine kept skips the root's signature: a revoke that
// arrives after the rotation, signed by the root before it, is refused,
// and a kept line of another organisation or cut short takes nothing.
func TestOnlyAKeptRevokeSkipsTheRootsSignature(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	rev := revokeAct(t, g.o.orgID, "r-12345678", nil, g.o.rootKey)
	other := revokeAct(t, "o-another", "r-12345678", nil, g.o.rootKey)
	g.o.rotate(t, g.at)
	v, err := NewVerifier(g.o.root, g.o.rec, Fingerprint(g.o.root), Fingerprint(g.o.rec))
	check(t, err)
	if err := v.TakeGrantRevoke(rev); err == nil {
		t.Error("a revoke under a root since rotated is taken from outside")
	}
	if changed, _ := KeepRevokes(t.TempDir(), v, [][]byte{rev}); changed {
		t.Error("a revoke under a root since rotated is kept from outside")
	}
	v.TakeKeptRevokes(append(append(other, '\n'), rev[:len(rev)/2]...))
	if n := heldRevokes(v); n != 0 {
		t.Errorf("%d revokes taken from another organisation's line and a torn one", n)
	}
}

// The restarted machine itself (Load reads its directory).
func TestALoadedMachineHoldsTheRootsRevokeAfterARotation(t *testing.T) {
	t.Parallel()
	now := time.Now()
	o := newTestOrg(t, now.Add(-time.Hour))
	dir := filepath.Join(t.TempDir(), "machine")
	o.enrolDir(t, dir, "web-1", now, "web")
	m := load(t, dir)
	if changed, err := m.TakeRevokes([][]byte{revokeAct(t, o.orgID, "r-1", nil, o.rootKey)}); !changed || err != nil {
		t.Fatalf("the root's revoke: changed %v, %v", changed, err)
	}
	if _, err := m.TakeRotation(o.rotate(t, now).Raw); err != nil {
		t.Fatal(err)
	}
	if n := heldRevokes(load(t, dir).ver); n != 1 {
		t.Errorf("after the rotation and a restart the machine holds %d revokes, want 1", n)
	}
}
