// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

// The numbers of the root's lists an admin machine's checkpoint names
// (relay spec/rootheld/RulesFloor.tla), and what a machine does that hears
// of a newer one.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// listsRelay is the test relay with the copies of both of the root's lists:
// the issuer's status and the newest version, as given to it.
type listsRelay struct {
	*relay
	mu             sync.Mutex
	status, latest []byte
}

func (r *listsRelay) OrgStatus(context.Context, string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status, nil
}

func (r *listsRelay) OrgHostedVersion(context.Context, string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.latest, nil
}

func (r *listsRelay) OrgHostedRenew(context.Context, string, []byte) ([]byte, error) {
	return nil, errNoHosted
}

// give has the root sign rules numbered rules and version numbered version,
// the issuer take the rules, and the relay hold both.
func (r *listsRelay) give(t *testing.T, f *logFleet, rules, version int64) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	redate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		p, err := iss.Policy()
		check(t, err)
		p.Number = rules
		sp, err := orgpki.SignPolicy(f.org.rootKey, p)
		check(t, err)
		_, err = iss.TakePolicy(sp, f.clk.Now())
		check(t, err)
		iss.SetHosted(true)
		d, err := iss.HostedDelegation(version, pub, redate.Public(), f.clk.Now())
		check(t, err)
		sd, err := orgpki.SignDelegation(f.org.rootKey, d)
		check(t, err)
		_, err = iss.CRL(f.clk.Now())
		check(t, err)
		st, err := iss.SignedStatus(f.clk.Now())
		check(t, err)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.latest, err = json.Marshal(sd)
		check(t, err)
		r.status, err = json.Marshal(st)
		check(t, err)
	})
}

// signer-in-the-dark: an admin machine whose keeper only renews reads
// neither list in its rounds. Its checkpoint names the newest of both, read
// just before it signs.
func TestAnAdminsCheckpointNamesTheNewestLists(t *testing.T) {
	t.Parallel()
	f := newLogFleet(t)
	dir := filepath.Join(t.TempDir(), "adm")
	j, err := JoinByCode(f.ctx, f.relay, dir, f.org.pins, f.org.id, f.code(t, "db"), "adm-1", hang, f.clk.Now)
	check(t, err)
	m, err := orgmachine.Open(dir)
	check(t, err)
	key, err := orglog.EncodeKey(j.Cert.PublicKey)
	check(t, err)
	f.append(t, f.log, orglog.OpDelegate, orglog.Delegate{Key: key, Person: "owner@example.com", Machine: "adm-1"})
	eventually(t, "the machine takes the delegation", func() bool {
		l, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
		if err != nil || l == nil || len(l.State().Admins) == 0 {
			return false
		}
		_, err = m.TakeSequenced(l.Lines(), nil)
		return err == nil
	})
	r := &listsRelay{relay: f.relay}
	r.give(t, f, 7, 9)
	f.clk.Add(orglog.CheckpointRenew)
	r.give(t, f, 8, 10)
	if renewed, err := RenewCheckpoint(f.ctx, r, m, f.clk.Now(), hang); err != nil || !renewed {
		t.Fatalf("not renewed: %v %v", renewed, err)
	}
	c, err := orglog.ParseCheckpoint(m.Verifier().Checkpoint())
	check(t, err)
	if want := (orglog.Numbers{Rules: 8, Version: 10}); c.Numbers != want {
		t.Fatalf("the checkpoint names %+v, want %+v", c.Numbers, want)
	}
}

// waits-for-the-round: a machine told by a checkpoint of a newer version
// than it holds asks the relay for it at once, not at its next round (10
// minutes, an hour here): an honest relay's machine refuses nobody for long.
func TestANewerVersionNamedIsAskedForAtOnce(t *testing.T) {
	t.Parallel()
	f := newLogFleet(t)
	dir := filepath.Join(t.TempDir(), "web")
	_, err := JoinByCode(f.ctx, f.relay, dir, f.org.pins, f.org.id, f.code(t, "web"), "web-1", hang, f.clk.Now)
	check(t, err)
	m, err := orgmachine.Open(dir)
	check(t, err)
	r := &listsRelay{relay: f.relay}
	r.give(t, f, 2, 5)
	ctx, stop := context.WithCancel(f.ctx)
	var wg sync.WaitGroup
	wg.Go(func() { followHosted(ctx, r, m, time.Hour, quiet()) })
	defer wg.Wait()
	defer stop()
	held := func() int64 {
		sd, err := m.Verifier().HostedSigned()
		if err != nil {
			return 0
		}
		var d orghosted.Delegation
		check(t, json.Unmarshal(sd.Body, &d))
		return d.Number
	}
	eventually(t, "the machine takes the first version", func() bool { return held() == 5 })
	r.give(t, f, 3, 6)
	l, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), hang)
	check(t, err)
	_, err = m.TakeSequenced(l.Lines(), nil)
	check(t, err)
	cp, err := orglog.SignCheckpoint(f.org.rootKey, orglog.NewCheckpoint(l, nil, orglog.Numbers{Rules: 3, Version: 6}, f.clk.Now()))
	check(t, err)
	_, err = m.TakeCheckpoint(cp, f.clk.Now())
	check(t, err)
	eventually(t, "the machine asks for the version named", func() bool { return held() == 6 && !m.VersionBehind() })
}
