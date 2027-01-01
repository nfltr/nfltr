// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/appenrol"
	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// web1 is web-1's first relay machine id (the token's is m-web-1: the
// keeper moves whenever the relay's id is not its certificate's).
const web1 = "m-aaaaaaaaaaaaaaaaaaaaaaaaaa"

// account is a relay account's machines by name, changed by a test (a
// re-enrolment gives a name a new id).
type account struct {
	mu sync.Mutex
	id map[string]string
}

func (a *account) of(_ context.Context, name string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.id[name], nil
}

func (a *account) set(name, id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.id[name] = id
}

// Enrol.tla Move: web-1 enrolled with the relay again (a
// new relay machine id, same name, the issuer's account) while it was off
// for 20 days, its organisation certificate expired: the keeper moves its
// name to the new id with no command, and renews under it.
func TestKeeperMovesTheNameAfterAReEnrolment(t *testing.T) {
	const newID = "m-nnnnnnnnnnnnnnnnnnnnnnnnnn"
	acct := &account{id: map[string]string{"web-1": web1}}
	f := newFleetWith(t, func(f *fleet) {
		f.relay.from = web1
		f.machineOf = acct.of
	})
	acct.set("web-1", newID)
	f.relay.mu.Lock()
	f.relay.from = newID
	f.relay.mu.Unlock()
	f.clk.Add(20 * 24 * time.Hour) // inside RenewGrace, the issuer's certificate (30 days) still valid
	k := f.keeper()
	k.RelayMachineID = func() string { return newID }
	keep(t, f.ctx, k)
	eventually(t, "the name moved to the new relay machine id", func() bool {
		cur, _ := f.m.Current()
		return orgid.MachineID(cur) == newID && f.clk.Now().Before(cur.NotAfter)
	})
}

// MoveOnlyOwnAccount (mutant move-any-account): an id that is not the
// issuer's account machine of that name moves nothing; the keeper keeps
// renewing under the old id.
func TestKeeperMoveRefusedKeepsTheOldID(t *testing.T) {
	const otherID = "m-oooooooooooooooooooooooooo"
	acct := &account{id: map[string]string{"web-1": web1}}
	f := newFleetWith(t, func(f *fleet) {
		f.relay.from = web1
		f.machineOf = acct.of
	})
	f.relay.mu.Lock()
	f.relay.from = otherID // another account's machine: the account still names web1
	f.relay.mu.Unlock()
	before := serial(f.m)
	f.clk.Add(17 * time.Hour) // due (half the lifetime, up to 10 % later)
	k := f.keeper()
	k.RelayMachineID = func() string { return otherID }
	keep(t, f.ctx, k)
	eventually(t, "renewed under the old id", func() bool {
		cur, _ := f.m.Current()
		return serial(f.m) != before && orgid.MachineID(cur) == "m-web-1" // the token's id
	})
}

// A person's machine whose name in the organisation is its name at the
// relay keeps the certificate its join installed: a move of its name to its
// relay machine id would retire that certificate seconds after the join, and
// the first session, begun on it, would be refused as revoked.
func TestKeeperKeepsASignInsFirstCertificate(t *testing.T) {
	t.Parallel()
	const laptop = "m-llllllllllllllllllllllllll"
	acct := &account{id: map[string]string{"alice-laptop": laptop}}
	f := newLogFleetWith(t, func(f *logFleet) {
		f.relay.from = laptop
		f.machineOf = acct.of // the issuer would take the move
	})
	idp := idptest.New("alice@example.com")
	defer idp.Close()
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		check(t, iss.AddSignInRule(orgpki.SignInRule{ID: "people", Issuer: idp.URL, ClientIDs: []string{"nfltr"}, App: "nfltr", Groups: []string{"web"}}, f.clk.Now()))
	})
	invite := f.invite(t, "alice@example.com")
	kr, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	_, ko, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	nonce, err := appenrol.Nonce(kr.Public(), ko.Public())
	check(t, err)
	pins := f.org.pins
	pins.Name = "alice-laptop"
	dir := filepath.Join(t.TempDir(), "machine")
	joined, err := JoinSignIn(f.ctx, f.relay, dir, pins, f.org.id, "people", idp.Token(idp.Claims("nfltr", nonce)), invite, ko, kr.Public(), hang, f.clk.Now)
	check(t, err)
	m, err := orgmachine.Open(dir)
	check(t, err)
	k := Keeper{Mailbox: f.relay, Machine: m, Logger: quiet(), Now: f.clk.Now, AnswerWait: hang, RetryWait: 10 * time.Millisecond, FollowEvery: 100 * time.Millisecond}
	k.RelayMachineID = func() string { return laptop }
	if id := k.moveTo(""); id != "" {
		t.Errorf("the keeper asks to move %s to %s right after its join: its first certificate is revoked", joined.Subject.CommonName, id)
	}
	keep(t, f.ctx, k)
	f.clk.Add(17 * time.Hour) // due
	eventually(t, "renewed, and no moved name", func() bool {
		cur, _ := m.Current()
		return cur.SerialNumber.Cmp(joined.SerialNumber) != 0 && orgid.MachineID(cur) == ""
	})
}
