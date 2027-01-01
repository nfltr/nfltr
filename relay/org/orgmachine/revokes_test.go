// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgmachine_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

var _ orggossip.RevokeTaker = (*orgmachine.Machine)(nil) // a peer's head exchange carries its revokes here too

// approver enrols ana-1 in o, whose person (the owner) the root names an
// approver, and returns what signs ana-1's revoke of request id of org.
func approver(t *testing.T, o *orgmachinetest.Org, now time.Time) func(org, id string) []byte {
	t.Helper()
	dir := t.TempDir()
	c := o.Enrol(t, dir, "ana-1", now, "ci")
	o.Approvers(t, "pg", "machine:web-1", now, orgpki.OwnerPerson(o.Issuer.OrgID()))
	b, err := os.ReadFile(filepath.Join(dir, orgmachine.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode(b)
	k, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return func(org, id string) []byte {
		body, _ := json.Marshal(orgid.GrantAct{OrgID: org, Act: orgid.GrantRevokeAct, ID: id})
		raw, _ := json.Marshal(orgid.SignedAct{Body: body, Sig: ed25519.Sign(k.(ed25519.PrivateKey), append([]byte(orgid.GrantActPrefix), body...)), Cert: c.Raw})
		return raw
	}
}

// The machine nfltr up serves with takes a direct grant's revoke (from an
// approver's revoke mailbox, or a peer's head exchange) and keeps it for
// its restart (spec/crossgrant/CrossGrant.tla RevokeKept, mutant
// revoke-lost-on-restart).
func TestMachineKeepsDirectRevokesAcrossARestart(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := t.TempDir()
	o.Enrol(t, dir, "web-1", now, "web")
	revoke := approver(t, o, now)
	m, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	rev := revoke(m.OrgID(), "r-1")
	changed := m.Changed()
	if changed, err := m.TakeRevokes([][]byte{rev}); !changed || err != nil {
		t.Fatal("the machine did not take the revoke")
	}
	select {
	case <-changed:
	default:
		t.Fatal("a revoke taken does not check the held sessions again")
	}
	if changed, _ := m.TakeRevokes([][]byte{rev}); changed {
		t.Fatal("the same revoke taken twice")
	}
	if changed, _ := m.TakeRevokes([][]byte{revoke("o-another", "r-2")}); changed {
		t.Fatal("a revoke of another organisation taken")
	}
	again, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Verifier().Gossip(nil).Revokes; len(got) != 1 {
		t.Fatalf("after a restart the machine holds %d revokes, want 1", len(got))
	}
}

// A crash cut revokes.jsonl's last line: the machine's next revoke is
// not glued onto it, so a restart holds the revoke (a torn tail).
func TestMachineKeepsARevokeAfterATornLine(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := t.TempDir()
	o.Enrol(t, dir, "web-1", now, "web")
	revoke := approver(t, o, now)
	if err := os.WriteFile(filepath.Join(dir, orgid.RevokesFile), []byte(`{"partial`), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := m.TakeRevokes([][]byte{revoke(m.OrgID(), "r-1")}); !changed || err != nil {
		t.Fatalf("the revoke: changed %v, err %v", changed, err)
	}
	again, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Verifier().Gossip(nil).Revokes; len(got) != 1 {
		t.Fatalf("after a restart the machine holds %d revokes, want 1: the revoke was glued onto the torn line", len(got))
	}
}

// A direct grant's revoke the root signed is kept across the root's
// rotation: at the restart the machine pins the new root, which did not
// sign it (CrossGrant.tla RevokeKept, mutant revoke-rechecked-on-restart).
func TestMachineKeepsTheFormerRootsRevokeAcrossARestart(t *testing.T) {
	t.Parallel()
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := t.TempDir()
	o.Enrol(t, dir, "web-1", now, "web")
	m, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	former, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(orgid.GrantAct{OrgID: m.OrgID(), Act: orgid.GrantRevokeAct, ID: "r-1"})
	sum := sha256.Sum256(append([]byte(orgid.GrantActPrefix), body...))
	sig, err := ecdsa.SignASN1(rand.Reader, former, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	line, _ := json.Marshal(orgid.SignedAct{Body: body, Sig: sig}) // no certificate: the root's
	if changed, _ := m.TakeRevokes([][]byte{line}); changed {
		t.Fatal("a revoke no root this machine pins signed is taken from outside")
	}
	if err := os.WriteFile(filepath.Join(dir, orgid.RevokesFile), append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Verifier().Gossip(nil).Revokes; len(got) != 1 {
		t.Fatalf("after a restart the machine holds %d revokes, want 1", len(got))
	}
}

// The restart reads the kept revokes after the member log: an approver
// key's is checked against it (CrossGrant.tla RevokeKept).
func TestMachineKeepsAnApproverKeysRevokeAcrossARestart(t *testing.T) {
	t.Parallel()
	now := time.Now()
	o := orgmachinetest.New(t, now)
	dir := t.TempDir()
	o.Enrol(t, dir, "web-1", now, "web")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	o.ApproverKey(t, key.Public(), now, "machine:web-1/pg")
	m, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	id, err := orglog.KeyID(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(orgid.GrantAct{OrgID: m.OrgID(), Act: orgid.GrantRevokeAct, ID: "r-1"})
	sig, err := ecdsa.SignASN1(rand.Reader, key, orgid.PasskeyChallenge(body))
	if err != nil {
		t.Fatal(err)
	}
	line, _ := json.Marshal(orgid.SignedAct{Body: body, Passkey: &orgid.PasskeyAssertion{Key: id, Sig: sig}})
	if changed, err := m.TakeRevokes([][]byte{line}); !changed || err != nil {
		t.Fatalf("the approver key's revoke: changed %v, %v", changed, err)
	}
	again, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Verifier().Gossip(nil).Revokes; len(got) != 1 {
		t.Fatalf("after a restart the machine holds %d revokes, want 1: the kept line was read before the member log", len(got))
	}
}
