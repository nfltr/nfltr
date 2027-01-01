// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// gossipFleet: web serves; ana and bob are clients; each holds the log
// naming all three (log.jsonl), the issuer's CRL and a rule for group db.
type gossipFleet struct {
	o                *testOrg
	l                *memberLog
	d                string
	web, ana, bob    *Identity
	anaCert, bobCert *x509.Certificate
}

func newGossipFleet(t *testing.T) *gossipFleet {
	now := time.Now()
	f := &gossipFleet{o: newTestOrg(t, now), d: t.TempDir()}
	f.o.tokenMay = orglog.Powers()
	f.o.enrolDir(t, f.dir("web"), "web", now, "web")
	f.anaCert = f.o.enrolDir(t, f.dir("ana"), "ana", now, "db")
	f.bobCert = f.o.enrolDir(t, f.dir("bob"), "bob", now, "db")
	_, web, err := ReadPair(f.dir("web"))
	check(t, err)
	f.l = f.o.memberLog(t)
	for _, c := range []*x509.Certificate{web.Leaf, f.anaCert, f.bobCert} {
		f.l.add(c)
	}
	for _, n := range []string{"web", "ana", "bob"} {
		f.l.write(f.dir(n))
	}
	f.web, f.ana, f.bob = load(t, f.dir("web")), load(t, f.dir("ana")), load(t, f.dir("bob"))
	f.o.allow(t, f.web, "db")
	return f
}

func (f *gossipFleet) dir(n string) string { return filepath.Join(f.d, n) }

// session runs the exchange of client's session to web and returns each
// end's result.
func (f *gossipFleet) session(t *testing.T, client *Identity, cert *x509.Certificate) (cerr, serr error) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = stalltest.SetDeadline(a, 10*time.Second)
	_ = stalltest.SetDeadline(b, 10*time.Second)
	done := make(chan error, 1)
	go func() {
		_, err := orggossip.ExchangeHeads(b, f.web, true, func() error {
			_, err := f.web.CheckClient([]*x509.Certificate{cert, f.o.iss}, []string{"pg"}, time.Now())
			return err
		})
		done <- err
	}()
	_, cerr = orggossip.ExchangeHeads(a, client, false, nil)
	return cerr, <-done
}

// A removal the relay and the issuer withhold from web reaches it through
// its first session with a member that holds it (MemberLog.tla Sync): ana
// holds bob's removal; her session carries it to web, which keeps it
// (log.jsonl) and refuses bob from then.
func TestOrgHeadExchangeCarriesARemoval(t *testing.T) {
	f := newGossipFleet(t)
	bobChain := []*x509.Certificate{f.bobCert, f.o.iss}
	if _, err := f.web.CheckClient(bobChain, []string{"pg"}, time.Now()); err != nil {
		t.Fatalf("bob before his removal: %v", err)
	}
	f.l.remove(f.bobCert)
	f.l.write(f.dir("ana"))
	if _, err := f.ana.Reload(time.Now()); err != nil {
		t.Fatal(err)
	}
	changed := f.web.Changed()
	if cerr, serr := f.session(t, f.ana, f.anaCert); cerr != nil || serr != nil {
		t.Fatalf("ana's session: client %v, server %v", cerr, serr)
	}
	select {
	case <-changed:
	default:
		t.Fatal("web took the removal and signalled no change")
	}
	if _, err := f.web.CheckClient(bobChain, []string{"pg"}, time.Now()); err == nil {
		t.Fatal("web still admits bob after ana's session carried his removal")
	}
	b, err := os.ReadFile(filepath.Join(f.dir("web"), LogFile))
	check(t, err)
	// The removal is a peer's line; it is on the chain instead when ana's
	// checkpoint of it was signed a second after web's and web took it.
	if seq, peers := orglog.SplitFile(b); len(seq)+len(peers) != len(f.l.lines()) || len(peers) > 1 {
		t.Fatalf("web's log.jsonl does not hold the removal once, as a peer's line or under ana's checkpoint:\n%s", b)
	}
	restarted := load(t, f.dir("web"))
	f.o.allow(t, restarted, "db")
	if _, err := restarted.CheckClient(bobChain, []string{"pg"}, time.Now()); err == nil {
		t.Fatal("after a restart web admits bob again")
	}
	// Equal heads: one frame each way, nothing taken.
	if cerr, serr := f.session(t, f.ana, f.anaCert); cerr != nil || serr != nil {
		t.Fatalf("a session at equal heads: %v %v", cerr, serr)
	}
}

// The root's CRL of issuers revoking the issuer, which the relay withholds
// from web (moat row 19), reaches it in the session of a client that holds
// it; web then refuses that very session (orggossip.ErrGossipRefused), before its
// first byte.
func TestOrgHeadExchangeCarriesTheCRLOfIssuers(t *testing.T) {
	f := newGossipFleet(t)
	crl := f.o.issuersCRL(t, 1, time.Now(), nil, f.o.iss)
	check(t, os.WriteFile(filepath.Join(f.dir("ana"), IssuersFile), crl, 0o600))
	if _, err := f.ana.Reload(time.Now()); err != nil {
		t.Fatal(err)
	}
	cerr, serr := f.session(t, f.ana, f.anaCert)
	if !errors.Is(cerr, orggossip.ErrGossipRefused) || !errors.Is(serr, orggossip.ErrGossipRefused) {
		t.Fatalf("ana's session under the revoked issuer: client %v, server %v", cerr, serr)
	}
	if b, err := os.ReadFile(filepath.Join(f.dir("web"), IssuersFile)); err != nil || !bytes.Equal(b, crl) {
		t.Fatalf("web did not keep the CRL of issuers: %v", err)
	}
}

// A peer can add only what the root signed: an entry of another key is
// not taken, and lines a machine with no log cannot pin leave it as it was
// (a member's session never makes it fail closed).
func TestOrgHeadExchangeTakesOnlySignedEntries(t *testing.T) {
	f := newGossipFleet(t)
	forged := f.l.on(newKey(t), orglog.OpMachineRemove, orglog.MachineRemove{Key: must(orglog.KeyID(f.anaCert.PublicKey))})
	if _, err := f.web.TakeGossip([][]byte{forged}, nil, nil); err != nil {
		t.Logf("the forged entry: %v", err)
	}
	if _, err := f.web.CheckClient([]*x509.Certificate{f.anaCert, f.o.iss}, []string{"pg"}, time.Now()); err != nil {
		t.Fatalf("a forged removal denied ana: %v", err)
	}
	v, err := NewVerifier(f.o.root, f.o.rec, Fingerprint(f.o.root), Fingerprint(f.o.rec))
	check(t, err)
	if _, err := v.HoldLog([][]byte{forged}); err == nil {
		t.Fatal("lines with no genesis pinned a log")
	}
	if v.log != nil {
		t.Fatal("a peer's unpinnable lines left the machine failing closed")
	}
}

// At most orggossip.MaxGossipEntries entries in one session, lowest first.
func TestOrgGossipLinesBounded(t *testing.T) {
	o := newTestOrg(t, t0)
	l := o.memberLog(t)
	for i := range orggossip.MaxGossipEntries + 40 {
		l.sign(o.rootKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: fmt.Sprintf("p%d@acme.com", i)})
	}
	_, err := o.ver.TakeLog(l.lines())
	check(t, err)
	got := o.ver.GossipLines("", 0)
	if len(got) != orggossip.MaxGossipEntries {
		t.Fatalf("%d entries, want %d", len(got), orggossip.MaxGossipEntries)
	}
	if e, _ := orglog.Parse(got[0]); e.Op != orglog.OpGenesis {
		t.Fatalf("the first entry sent is %s, not the genesis", e.Op)
	}
	h, n := o.ver.log.Head()
	if got := o.ver.GossipLines(h, n); got != nil {
		t.Fatalf("a peer at the head is sent %d entries", len(got))
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// A member's key can sign any number of entries that count for nothing. A
// peer that holds them hands on what counts first, so a removal reaches a
// member that lacks it in the first exchange.
func TestARemovalGoesBeforeEntriesThatCountForNothing(t *testing.T) {
	t.Parallel()
	o, l, ana := cpOrg(t)
	eve, eveKey := o.person(t, "eve-1", "eve@acme.com", "ci")
	l.add(eve)
	behind, at := l.log.Head()
	var junk [][]byte
	for i := range 2 * orggossip.MaxGossipEntries {
		junk = append(junk, l.on(eveKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: fmt.Sprintf("j%d@acme.com", i)}))
	}
	bob, _ := o.person(t, "bob-1", "bob@acme.com", "ci")
	l.add(bob)
	l.remove(ana)
	_, err := o.ver.TakeLog(l.lines()[:len(l.lines())-3])
	check(t, err)
	_, err = o.ver.HoldLog(junk)
	check(t, err)
	_, err = o.ver.TakeLog(l.lines())
	check(t, err)
	chain := l.log.Chain()
	sent := o.ver.GossipLines(behind, at)
	if !slices.ContainsFunc(sent, func(s []byte) bool { return bytes.Equal(s, chain[len(chain)-1]) }) {
		t.Fatalf("%d entries sent, the removal not among them", len(sent))
	}
	if len(sent) != orggossip.MaxGossipEntries {
		t.Fatalf("%d entries sent, want a full frame: the others follow", len(sent))
	}
}
