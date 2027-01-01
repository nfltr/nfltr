// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
)

// strangersRevoke is a revoke of request id of orgID, its reason size
// bytes, signed by a key made here under a certificate of its own: no
// member log names it.
func strangersRevoke(t testing.TB, orgID, id string, size int) []byte {
	t.Helper()
	k := newKey(t)
	tmpl := leafTemplate(t, orgID, "stranger", nil, t0)
	return paddedRevoke(t, orgID, id, size, mint(t, tmpl, tmpl, k.Public(), k), k)
}

func paddedRevoke(t testing.TB, orgID, id string, size int, cert *x509.Certificate, k ed25519.PrivateKey) []byte {
	t.Helper()
	return signed(t, mustJSON(t, GrantAct{OrgID: orgID, Act: GrantRevokeAct, ID: id, Reason: strings.Repeat("x", size), NotAfter: t0.Add(time.Hour)}), cert, k)
}

// revokesFileSize is dir's RevokesFile's size, 0 with none.
func revokesFileSize(t testing.TB, dir string) int64 {
	t.Helper()
	fi, err := os.Stat(filepath.Join(dir, RevokesFile))
	if os.IsNotExist(err) {
		return 0
	}
	check(t, err)
	return fi.Size()
}

// carries reports whether v's Gossip carries revoke r.
func carries(v *Verifier, r []byte) bool {
	for _, g := range v.Gossip(nil).Revokes {
		if bytes.Equal(g, r) {
			return true
		}
	}
	return false
}

// A revoke is kept only from a key whose grants the member log could
// honour, within maxRevokeSize: a stranger's, a member's who approves
// nothing and an approver's oversized one leave nothing in memory or on
// disk, whether a session or the revoke mailbox brought them
// (CrossGrant.tla RevokeSigned). An approver's own is kept.
func TestOnlyAnApproversRevokeIsKept(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	carol, carolKey := g.o.person(t, "carol-1", "carol@acme.com", "ci")
	g.l.add(carol)
	_, err := g.l.take(g.o.ver)
	check(t, err)
	dir := t.TempDir()
	var bad [][]byte
	for i := range 40 {
		bad = append(bad, strangersRevoke(t, g.o.orgID, fmt.Sprintf("junk-%02d", i), 10))
	}
	bad = append(bad,
		revokeAct(t, g.o.orgID, "r-12345678", carol, carolKey),
		paddedRevoke(t, g.o.orgID, "r-12345678", maxRevokeSize, g.ana, g.anaKey))
	changed, err := KeepRevokes(dir, g.o.ver, bad)
	if changed || err != nil || heldRevokes(g.o.ver) != 0 || revokesFileSize(t, dir) != 0 {
		t.Fatalf("revokes no approver signed, and one over %d bytes: changed %v, %v; %d held, %d bytes of %s, want none",
			maxRevokeSize, changed, err, heldRevokes(g.o.ver), revokesFileSize(t, dir), RevokesFile)
	}
	if changed, err := KeepRevokes(dir, g.o.ver, append(bad, revokeAct(t, g.o.orgID, "r-12345678", g.ana, g.anaKey))); !changed || err != nil {
		t.Fatalf("the approver's revoke behind them: changed %v, %v", changed, err)
	}
	if _, err := g.admitDirect(t, g.direct(t, nil), g.at); err == nil {
		t.Fatal("the grant is admitted after its approver's revoke")
	}
}

// A forged copy of an approver's revoke (its certificate, another
// signature) ahead of the real one in the same message does not displace
// it.
func TestAForgedRevokeDisplacesNoRealOne(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	real := revokeAct(t, g.o.orgID, "r-12345678", g.ana, g.anaKey)
	forged := revokeAct(t, g.o.orgID, "r-12345678", g.ana, newKey(t))
	dir := t.TempDir()
	if changed, err := KeepRevokes(dir, g.o.ver, [][]byte{forged, real, real}); !changed || err != nil {
		t.Fatalf("changed %v, %v", changed, err)
	}
	if n := revokesFileSize(t, dir); n != int64(len(real)+1) {
		t.Fatalf("%s holds %d bytes, want the real revoke once (%d)", RevokesFile, n, len(real)+1)
	}
	if _, err := g.admitDirect(t, g.direct(t, nil), g.at); err == nil {
		t.Fatal("the grant is admitted after its approver's revoke")
	}
}

// One approver's key holds at most maxHeldRevokes places: its next revoke
// is refused, the ones held stay in force, and another approver's is
// still taken.
func TestHeldRevokesAreBoundedPerSigner(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	carol, carolKey := g.o.person(t, "carol-1", "carol@acme.com", "ci")
	g.l.add(carol)
	g.l.approvers("web", "machine:db-1", "carol@acme.com")
	_, err := g.l.take(g.o.ver)
	check(t, err)
	dir := t.TempDir()
	first := revokeAct(t, g.o.orgID, "r-12345678", g.ana, g.anaKey)
	many := [][]byte{first}
	for i := range maxHeldRevokes + 10 {
		many = append(many, revokeAct(t, g.o.orgID, fmt.Sprintf("n-%08d", i), g.ana, g.anaKey))
	}
	for _, part := range [][][]byte{many[:100], many[100:]} { // across messages and within one
		_, err := KeepRevokes(dir, g.o.ver, part)
		check(t, err)
	}
	if n := heldRevokes(g.o.ver); n != maxHeldRevokes {
		t.Fatalf("%d revokes of one key are held, want %d", n, maxHeldRevokes)
	}
	if n := revokesFileSize(t, dir); n > maxHeldRevokes*maxRevokeSize {
		t.Fatalf("%s holds %d bytes", RevokesFile, n)
	}
	if _, err := g.admitDirect(t, g.direct(t, nil), g.at); err == nil {
		t.Fatal("the grant ana revoked first is admitted again")
	}
	if changed, err := KeepRevokes(dir, g.o.ver, [][]byte{revokeAct(t, g.o.orgID, "r-87654321", carol, carolKey)}); !changed || err != nil {
		t.Fatalf("carol's revoke beside ana's %d: changed %v, %v", maxHeldRevokes, changed, err)
	}
}

// The bound holds for an approver key's passkey too.
func TestHeldPasskeyRevokesAreBounded(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	p := newSoftPasskey(t)
	p.enrol(t, g.l)
	_, err := g.l.take(g.o.ver)
	check(t, err)
	var many [][]byte
	for i := range maxHeldRevokes + 10 {
		many = append(many, mustJSON(t, p.sign(t, mustJSON(t, GrantAct{OrgID: g.o.orgID, Act: GrantRevokeAct, ID: fmt.Sprintf("n-%08d", i)}), nil)))
	}
	dir := t.TempDir()
	for _, part := range [][][]byte{many[:100], many[100:]} { // across messages and within one
		_, err := KeepRevokes(dir, g.o.ver, part)
		check(t, err)
	}
	if n := heldRevokes(g.o.ver); n != maxHeldRevokes {
		t.Fatalf("%d revokes of one passkey are held, want %d", n, maxHeldRevokes)
	}
}

// Every revoke held travels: the newest in the next Gossip, each older
// one in some later one, however many are held (CrossGrant.tla DeliverD).
func TestEveryHeldRevokeTravels(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	dir := t.TempDir()
	var all [][]byte
	for i := range 3 * orggossip.MaxGossipRevokes {
		all = append(all, revokeAct(t, g.o.orgID, fmt.Sprintf("r-%08d", i), g.ana, g.anaKey))
	}
	_, err := KeepRevokes(dir, g.o.ver, all)
	check(t, err)
	if !carries(g.o.ver, all[len(all)-1]) {
		t.Fatal("the newest revoke is not in the next Gossip")
	}
	sent := map[string]bool{}
	for range 500 { // each older one is in one Gossip of 5
		rs := g.o.ver.Gossip(nil).Revokes
		if len(rs) != orggossip.MaxGossipRevokes {
			t.Fatalf("a Gossip carries %d revokes, want %d", len(rs), orggossip.MaxGossipRevokes)
		}
		for _, r := range rs {
			sent[string(r)] = true
		}
	}
	if len(sent) != len(all) {
		t.Fatalf("%d of %d revokes held travelled in 500 exchanges", len(sent), len(all))
	}
}

// hostileGossiper is a member's Gossiper whose Gossip carries revokes of
// its own making.
type hostileGossiper struct {
	*Identity
	revokes [][]byte
}

func (h hostileGossiper) Gossip() orggossip.Gossip {
	g := h.Identity.Gossip()
	g.Revokes = h.revokes
	return g
}

// headExchange runs one head exchange of server with client.
func headExchange(t *testing.T, client, server orggossip.Gossiper) (cerr, serr error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan error, 1)
	go func() { _, err := orggossip.ExchangeHeads(b, server, true, nil); done <- err }()
	_, cerr = orggossip.ExchangeHeads(a, client, false, nil)
	return cerr, <-done
}

// A member's sessions, each bringing a full frame of revokes of its own
// making, leave the serving machine with none, and its next head exchange
// works, also after a restart.
func TestAMembersRevokesNeverStopTheHeadExchange(t *testing.T) {
	t.Parallel()
	f := newGossipFleet(t)
	for s := range 3 {
		var junk [][]byte
		for i := range 16 {
			junk = append(junk, strangersRevoke(t, f.o.orgID, fmt.Sprintf("!%d-%02d", s, i), 30_000))
		}
		if cerr, serr := headExchange(t, hostileGossiper{f.bob, junk}, f.web); cerr != nil || serr != nil {
			t.Fatalf("session %d: client %v, server %v", s, cerr, serr)
		}
	}
	if n := revokesFileSize(t, f.dir("web")); n != 0 {
		t.Fatalf("web's %s holds %d bytes of revokes no approver signed", RevokesFile, n)
	}
	for _, web := range []*Identity{f.web, load(t, f.dir("web"))} {
		if cerr, serr := headExchange(t, f.ana, web); cerr != nil || serr != nil {
			t.Fatalf("web's next head exchange: client %v, server %v", cerr, serr)
		}
	}
}

// A revoke handed to web with the peer's log lines that name its signer an
// approver, before web's own chain does, is kept at once, though a peer's
// word admits no grant of hers: when the issuer's log names her, with no
// revoke handed again, her revoked grant is refused, also after a restart
// (CrossGrant.tla RevokeKept, mutant unnamed-dropped).
func TestARevokeBeforeTheLogNamesItsSignerIsKept(t *testing.T) {
	t.Parallel()
	for _, restart := range []bool{false, true} {
		f, chain, carol, carolKey, carolID := carolsGrantUnnamed(t)
		if changed, err := f.ana.TakeRevokes([][]byte{revokeAct(t, f.o.orgID, "r-1", carol, carolKey)}); !changed || err != nil {
			t.Fatalf("setup: ana takes carol's revoke: %v %v", changed, err)
		}
		if cerr, serr := headExchange(t, f.ana, f.web); cerr != nil || serr != nil {
			t.Fatalf("client %v, server %v", cerr, serr)
		}
		if _, ok := f.web.ver.log.State().Admits(carolID); ok {
			t.Fatal("web admits carol on a peer's word")
		}
		if n := heldRevokes(f.web.ver); n != 1 {
			t.Fatalf("web holds %d revokes, want carol's", n)
		}
		web := f.web
		if restart {
			web = load(t, f.dir("web"))
			f.o.allow(t, web)
		}
		_, err := web.TakeSequenced(f.l.lines(), f.l.checkpoint())
		check(t, err)
		if _, ok := web.ver.log.State().Admits(carolID); !ok {
			t.Fatal("setup: web's log does not name carol")
		}
		if _, err := web.CheckClient(chain, []string{"pg"}, time.Now()); err == nil || !strings.Contains(err.Error(), "was revoked") {
			t.Fatalf("restart %v: carol's revoked grant once web's log names her: %v, want it refused as revoked", restart, err)
		}
	}
}

// Only an approver the root's own entries would name counts early: a
// machine a peer's lines add that approves nothing, and a stranger, have
// no revoke kept.
func TestAPeersEntriesMakeNoOtherSignerARevoker(t *testing.T) {
	t.Parallel()
	f := newGossipFleet(t)
	dave, daveKey := f.o.person(t, "dave-1", "dave@acme.com", "ci")
	f.l.add(dave)
	f.l.approvers("pg", "machine:web", "carol@acme.com")
	_, err := f.web.TakeGossip(f.l.lines(), nil, nil)
	check(t, err)
	changed, err := f.web.TakeRevokes([][]byte{revokeAct(t, f.o.orgID, "r-1", dave, daveKey), strangersRevoke(t, f.o.orgID, "r-1", 10)})
	if changed || err != nil || heldRevokes(f.web.ver) != 0 {
		t.Fatalf("changed %v, %v; %d held, want none", changed, err, heldRevokes(f.web.ver))
	}
}

// Between a rotation's certificate and the log's rotate entry web's log
// admits no one; an approver's revoke that comes then is kept, and refuses
// her grant once the entry came.
func TestARevokeBetweenTheRotationAndItsEntryIsKept(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	g.o.ver.log.TrustRoot(strings.Repeat("0", 64)) // the new root's certificate, no rotate entry
	if len(g.o.ver.log.State().Machines) != 0 {
		t.Fatal("setup: the log admits machines without the rotate entry")
	}
	if changed, err := KeepRevokes(t.TempDir(), g.o.ver, [][]byte{revokeAct(t, g.o.orgID, "r-12345678", g.ana, g.anaKey)}); !changed || err != nil {
		t.Fatalf("the approver's revoke: changed %v, %v", changed, err)
	}
	g.o.ver.log.TrustRoot("")
	if _, err := g.admitDirect(t, g.direct(t, nil), g.at); err == nil {
		t.Fatal("the grant is admitted after its approver's revoke")
	}
}

// The lines of one exchange fit its frame whatever the log holds: at most
// gossipLineBytes in all, the lowest first, and a line that alone is over
// it is passed over.
func TestGossipLinesFitTheFrame(t *testing.T) {
	t.Parallel()
	line := func(n int) []byte { return bytes.Repeat([]byte("x"), n) }
	var es [][]byte
	for range 100 {
		es = append(es, line(10_000))
	}
	got := frameLines(append([][]byte{line(gossipLineBytes + 1)}, es...), gossipLineBytes)
	if len(got) != gossipLineBytes/10_000 {
		t.Fatalf("%d lines of 10 kB behind one over the bound, want %d", len(got), gossipLineBytes/10_000)
	}
	b, err := json.Marshal(struct{ Entries [][]byte }{got})
	check(t, err)
	if len(b) > 1<<20 {
		t.Fatalf("a frame of %d bytes", len(b))
	}
	if n := len(frameLines(make([][]byte, 300), gossipLineBytes)); n != orggossip.MaxGossipEntries {
		t.Fatalf("%d lines, want %d", n, orggossip.MaxGossipEntries)
	}
}
