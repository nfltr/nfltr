// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"testing"
	"time"
)

// The relay offers the root's own CRL (its list of revoked issuers) as the
// issuer's, with the root as its issuer. Refused: taken, its number was
// the newest this machine had seen, and after a restart it refused the
// issuer's own CRLs, so every member (CrlCarriers.tla ServeRoots, mutant
// roots-list-taken).
func TestTheRootsOwnCRLIsNoIssuersCRL(t *testing.T) {
	t.Parallel()
	now := t0.Add(time.Minute)
	o := newTestOrg(t, t0)
	leaf, _ := o.enrol(t, "web-1", "web")
	o.takeCRL(t, t0)
	before := o.ver.highestCRL()
	if err := o.ver.TakeCRL(o.issuersCRL(t, 7, t0, nil), o.root, now); err == nil {
		t.Error("the root's CRL of issuers is taken as the issuer's CRL")
	}
	if hi := o.ver.highestCRL(); hi != before {
		t.Errorf("the newest CRL seen went from %d to %d, a number the issuer never signed", before, hi)
	}

	dir := t.TempDir()
	var r Rules
	check(t, KeepMarks(dir, o.ver, &r))
	again, err := NewVerifier(o.root, o.rec, Fingerprint(o.root), Fingerprint(o.rec))
	check(t, err)
	check(t, LoadMarks(dir, again, &r))
	if err := again.TakeCRL(o.crl(t, now), o.iss, now); err != nil {
		t.Errorf("after a restart the issuer's own CRL is refused: %v", err)
	}
	_, err = again.TakeLog(o.ml.lines())
	check(t, err)
	_, err = again.TakeCheckpoint(o.ml.checkpoint(), t0)
	check(t, err)
	if _, err := again.Check(leaf, o.iss, Peer{}, now); err != nil {
		t.Errorf("after a restart a member is refused: %v", err)
	}
}
