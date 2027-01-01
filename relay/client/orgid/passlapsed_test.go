// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// A member whose certificate ended, and is not renewed (a sign-in ends after
// 30 days, and the person may be gone by then), gets no further: the
// organisation's status names its key, which nobody revoked, for as long as
// nobody removes it. What it signs opens nothing, for a colleague or for a key
// of its own, whatever certificate it makes for its key and whenever it says it
// signed. Nor does a certificate it made itself while it is in place.
func TestALapsedMemberPassesNothingOn(t *testing.T) {
	t.Parallel()
	g := newPassOrg(t)
	later := t0.Add(machineLife + 10*time.Hour)
	g.o.takeCRL(t, later)
	_, err := g.o.ver.TakeCheckpoint(g.o.ml.checkpointAt(later), later)
	check(t, err)
	enc, err := orglog.EncodeKey(g.ana.cert.PublicKey)
	check(t, err)
	status := func(at, end time.Time) {
		g.takeNaming(t, 1, at, []any{map[string]any{"name": "ana-1", "key": enc, "not_after": end}}, "person:ana@acme.com")
	}
	status(later, g.ana.cert.NotAfter)
	if _, err := AdmitClient(g.o.ver, g.rules, []*x509.Certificate{g.ana.cert, g.o.iss}, g.self, []string{"pg"}, later); err == nil {
		t.Fatal("ana is let in herself, on a certificate that ended")
	}
	leaf, key := selfSigned(t, func(c *x509.Certificate) { c.NotBefore, c.NotAfter = later.Add(-time.Minute), later.Add(time.Hour) })
	run := passMan{cert: leaf, key: key, who: "key:claude"}
	run.id, err = orglog.KeyID(leaf.PublicKey)
	check(t, err)
	fake := *g.ana.cert // her key in a certificate she made herself, that ended a moment ago
	fake.SerialNumber, fake.NotAfter = serialNumber(t), later.Add(-time.Second)
	own := g.ana
	own.cert = mint(t, &fake, &fake, g.ana.key.Public().(ed25519.PublicKey), g.ana.key)
	open := func(by passMan, at time.Time) error {
		s := g.step(1, run, 0)
		s.At, s.NB, s.Until = at.UTC(), at.UTC(), later.Add(time.Hour).UTC()
		raw := chain(t, passLink{by, s})
		_, err := AdmitClient(g.o.ver, g.rules, []*x509.Certificate{leaf, passCarrierOf(t, g.o.orgID, s.ID, leaf, key, raw)}, g.self, []string{"pg"}, later)
		return err
	}
	now := later.Add(-2 * time.Second)
	for name, err := range map[string]error{
		"signed now":                           open(g.ana, now),
		"dated back to before the end":         open(g.ana, g.ana.cert.NotAfter.Add(-time.Hour)),
		"under a certificate she made herself": open(own, now),
	} {
		if !errors.Is(err, errPassMember) {
			t.Errorf("a pass %s: %v, want %v", name, err, errPassMember)
		}
	}
	status(later.Add(time.Second), later.Add(time.Hour)) // she renewed
	if err := open(g.ana, now); err != nil {
		t.Errorf("her certificate is renewed: %v", err)
	}
	if err := open(own, now); !errors.Is(err, errPassMember) {
		t.Errorf("renewed, and under a certificate she made herself: %v, want %v", err, errPassMember)
	}
}
