// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// A computer joins by a phone's pair act (JoinByPair; relay-core
// core/pair, spec/PairQr.tla Append and the redeem): the fake phone is a
// P-256 app approver key of owner@example.com; its member connection (the
// root's here, which orglog lets carry a pair act) appends the OpPair over
// the in-memory relay, and the computer redeems it by the BUNDLE's log
// position and its own QR session.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// pairFleet is a logFleet with the person's phone enrolled as an app
// approver key, and a computer's fresh machine key and QR session.
type pairFleet struct {
	*logFleet
	phone *ecdsa.PrivateKey
	key   ed25519.PrivateKey
	sid   [16]byte
}

func newPairFleet(t *testing.T) *pairFleet {
	f := &pairFleet{logFleet: newLogFleet(t)}
	var err error
	f.phone, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	_, f.key, err = ed25519.GenerateKey(rand.Reader)
	check(t, err)
	_, _ = rand.Read(f.sid[:])
	pk, err := orglog.EncodeKey(f.phone.Public())
	check(t, err)
	f.append(t, f.log, orglog.OpApproverKey, orglog.ApproverKey{Key: pk, Person: "owner@example.com", Scope: []string{"machine:x/web"}})
	return f
}

// pair is the phone's Approve: it signs the act over key and sid and its
// member connection appends it; the entry's log position (the BUNDLE's).
func (f *pairFleet) pair(t *testing.T, key ed25519.PublicKey, sid [16]byte, machine string) uint64 {
	t.Helper()
	mk, err := orglog.EncodeKey(key)
	check(t, err)
	act := orglog.PairAct{Org: orgpki.LogID(f.log), Person: "owner@example.com", Key: mk,
		Sid: base64.RawURLEncoding.EncodeToString(sid[:]), Exp: f.clk.Now().Add(orglog.PairLife).Format(time.RFC3339)}
	sig, err := orglog.SignPairAct(f.phone, act)
	check(t, err)
	approver, err := orglog.KeyID(f.phone.Public())
	check(t, err)
	f.append(t, f.log, orglog.OpPair, orglog.Pair{Act: act, Machine: machine, Approver: approver, Sig: sig})
	_, n := f.log.Head()
	return n
}

// TestJoinByPair: the computer reads its pair entry at the bundle's
// position, asks the person with the signed entry's person and name, and
// only on yes redeems: certified as the act's person, in no group
// (OwnGroupOnly), installed with the log that admits it. Run again (the
// answer lost) it is certified again.
func TestJoinByPair(t *testing.T) {
	f := newPairFleet(t)
	pos := f.pair(t, f.key.Public().(ed25519.PublicKey), f.sid, "ana-mac")
	dir := filepath.Join(t.TempDir(), "machine")
	var asked []string
	confirm := func(person, machine string) error { asked = append(asked, person, machine); return nil }
	j, err := JoinByPair(f.ctx, f.relay, dir, f.org.pins, f.org.id, f.key, f.sid, pos, confirm, hang, f.clk.Now)
	check(t, err)
	if strings.Join(asked, " ") != "owner@example.com ana-mac" {
		t.Fatalf("asked %v", asked)
	}
	c := j.Cert
	if c.Subject.CommonName != "ana-mac" || orgid.PersonOf(c) != "owner@example.com" || len(c.Subject.OrganizationalUnit) != 0 {
		t.Fatalf("leaf %s person %q groups %v", c.Subject.CommonName, orgid.PersonOf(c), c.Subject.OrganizationalUnit)
	}
	m, err := orgmachine.Open(dir)
	check(t, err)
	if !m.HoldsLog() {
		t.Fatal("the paired machine holds no log")
	}
	again, err := JoinByPair(f.ctx, f.relay, filepath.Join(t.TempDir(), "again"), f.org.pins, f.org.id, f.key, f.sid, pos, confirm, hang, f.clk.Now)
	check(t, err)
	if !again.Cert.PublicKey.(ed25519.PublicKey).Equal(f.key.Public()) {
		t.Fatal("run again: another key certified")
	}
}

// TestJoinByPairRefusals: each refusal leaves the computer not joined
// (nothing in dir), names the next step, and, but for the issuer's own
// refusal, asks nothing and sends no enrolment.
func TestJoinByPairRefusals(t *testing.T) {
	f := newPairFleet(t)
	pos := f.pair(t, f.key.Public().(ed25519.PublicKey), f.sid, "ana-mac")
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherSid := f.sid
	otherSid[0]++
	no := errors.New("the person pressed Ctrl-C")
	yes := func(string, string) error { return nil }
	for name, tc := range map[string]struct {
		key     ed25519.PrivateKey
		sid     [16]byte
		pos     uint64
		confirm func(string, string) error
		want    string
	}{
		"another key":        {other, f.sid, pos, yes, "not this computer's pair act"},
		"another session":    {f.key, otherSid, pos, yes, "not this computer's pair act"},
		"another entry":      {f.key, f.sid, pos - 1, yes, "not this computer's pair act"},
		"the person says no": {f.key, f.sid, pos, func(string, string) error { return no }, "the person pressed Ctrl-C"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "machine")
			asked := false
			confirm := func(p, m string) error { asked = true; return tc.confirm(p, m) }
			_, err := JoinByPair(f.ctx, f.relay, dir, f.org.pins, f.org.id, tc.key, tc.sid, tc.pos, confirm, hang, f.clk.Now)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.HasSuffix(err.Error(), "not joined. For a fresh QR: nfltr up") {
				t.Fatalf("JoinByPair: %v, want %q and the next step", err, tc.want)
			}
			if asked != (name == "the person says no") {
				t.Fatalf("asked %v", asked)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("dir after a refusal: %v", err)
			}
		})
	}
	t.Run("the phone lost", func(t *testing.T) {
		pk, err := orglog.KeyID(f.phone.Public())
		check(t, err)
		f.append(t, f.log, orglog.OpApproverKeyRemove, orglog.ApproverKeyRemove{Key: pk, How: orglog.RemoveLost})
		_, err = JoinByPair(f.ctx, f.relay, filepath.Join(t.TempDir(), "m"), f.org.pins, f.org.id, f.key, f.sid, pos, yes, hang, f.clk.Now)
		if err == nil || !strings.HasSuffix(err.Error(), "not joined. For a fresh QR: nfltr up") {
			t.Fatalf("a lost phone's pair: %v", err)
		}
	})
}
