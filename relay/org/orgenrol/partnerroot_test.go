// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// shows is a relay that shows held, fixed messages for some mailboxes: a
// relay that replays or withholds (the attacker of PartnerRoot.tla).
type shows struct {
	Mailbox
	held map[string][]byte
}

func (s *shows) Pull(ctx context.Context, box string, after uint64, max int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if p, ok := s.held[box]; ok {
		if after > 0 {
			return nil, "", nil
		}
		return []mailboxmsg.Envelope{{Seq: 1, Payload: p}}, "", nil
	}
	return s.Mailbox.Pull(ctx, box, after, max, wait)
}

// partnerFleet is a customer organisation whose issuer holds a member
// log (its genesis names the recovery key that rotates it) and publishes
// the rotation's record beside its root.
type partnerFleet struct {
	*fleet
	gid string
}

func newPartnerFleet(t *testing.T) *partnerFleet {
	t.Helper()
	f := newFleet(t)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	f.org.recKey2 = other
	g, err := orgpki.MemberLogGenesis(f.org.rootKey, f.org.id, "customer", [2]crypto.PublicKey{f.org.recKey.Public(), other.Public()}, f.clk.Now())
	check(t, err)
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		_, err := iss.AppendLog(g, f.clk.Now())
		check(t, err)
	})
	e, err := orglog.Parse(g)
	check(t, err)
	p := &partnerFleet{fleet: f, gid: e.ID()}
	p.published(t, "the genesis", func(rm orgpki.RootMessage) bool { return rm.Record != nil })
	return p
}

// published waits until the relay's root message satisfies ok (and the
// CRL beside it is of an issuer of that root), and returns both messages.
func (p *partnerFleet) published(t *testing.T, what string, ok func(orgpki.RootMessage) bool) (root, crl []byte) {
	t.Helper()
	eventually(t, "the relay holds "+what, func() bool {
		p.relay.mu.Lock()
		defer p.relay.mu.Unlock()
		var rm orgpki.RootMessage
		var cm orgid.CRLMessage
		roots, crls := p.relay.boxes[orgpki.RootMailbox(p.org.id)], p.relay.boxes[orgid.CRLMailbox(p.org.id)]
		if len(roots) == 0 || len(crls) == 0 || json.Unmarshal(roots[len(roots)-1].Payload, &rm) != nil || json.Unmarshal(crls[len(crls)-1].Payload, &cm) != nil {
			return false
		}
		rc, err := x509.ParseCertificate(rm.Root)
		if err != nil {
			return false
		}
		iss, err := x509.ParseCertificate(cm.Issuer)
		if err != nil || iss.CheckSignatureFrom(rc) != nil || !ok(rm) {
			return false
		}
		root, crl = roots[len(roots)-1].Payload, crls[len(crls)-1].Payload
		return true
	})
	return root, crl
}

// rotateLogged is nfltr org rotate: the new root and issuer, and the
// recovery key's rotate entry in the issuer's member log; it returns the
// new root once the relay holds it with its record.
func (p *partnerFleet) rotateLogged(t *testing.T) *x509.Certificate {
	t.Helper()
	o := p.org
	var newRoot *x509.Certificate
	o.do(t, func(iss *orgpki.Issuer, s *orgissuer.Store) {
		nk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		check(t, err)
		now := p.clk.Now().Add(time.Second)
		cross, err := orgpki.CrossSign(iss.Recovery(), o.recKey, nk.Public(), iss.Root(), now)
		check(t, err)
		_, ikey, err := ed25519.GenerateKey(rand.Reader)
		check(t, err)
		check(t, orgissuer.WriteKey(s.Path(orgissuer.IssuerKeyFile+".new"), orgissuer.PEMIssuer, ikey, false))
		check(t, iss.Rotate(cross, "test2", "", nk, ikey, iss.Groups(), now))
		ch := iss.MemberLog()
		last, err := orglog.Parse(ch[len(ch)-1])
		check(t, err)
		k, err := orglog.EncodeKey(nk.Public())
		check(t, err)
		line, err := orgpki.SignBothLogEntry(o.recKey, o.recKey2, p.gid, last.ID(), last.N, orglog.OpRotate, &orglog.RotateBoth{Crit: true, Root: k, Cert: base64.StdEncoding.EncodeToString(cross.Raw)}, now)
		check(t, err)
		_, err = iss.AppendLog(line, now)
		check(t, err)
		check(t, os.Rename(s.Path(orgissuer.IssuerKeyFile+".new"), s.Path(orgissuer.IssuerKeyFile)))
		newRoot, o.rootKey = iss.Root(), nk
	})
	p.published(t, "the new root with its record", func(rm orgpki.RootMessage) bool {
		rot, err := orglog.Parse(recordRotate(rm))
		return bytes.Equal(rm.Root, newRoot.Raw) && err == nil && rot.N > 0 && rotatesTo(rot, newRoot)
	})
	return newRoot
}

func recordRotate(rm orgpki.RootMessage) []byte {
	if rm.Record == nil {
		return nil
	}
	return rm.Record.Rotate
}

// rotatesTo: e is a rotate entry to root's key.
func rotatesTo(e *orglog.Entry, root *x509.Certificate) bool {
	var b orglog.Rotate
	k, err := orglog.EncodeKey(root.PublicKey)
	return err == nil && json.Unmarshal(e.Body, &b) == nil && b.Root == k
}

func partnersIn(t *testing.T, dir string) *orgid.Partners {
	t.Helper()
	ps, err := orgid.LoadPartners(dir)
	check(t, err)
	return ps
}

// named: the refusal names the command that takes the record by hand.
func named(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: taken", what)
	}
	if !strings.Contains(err.Error(), "nfltr org partner FILE") {
		t.Fatalf("%s: the refusal names no command: %v", what, err)
	}
}

// A vendor's machine follows its customer's rotation by the record the
// relay carries beside the root, and keeps it: after a restart a relay
// that shows the root and CRL from before the rotation is refused, and
// the refusal names the command (PartnerRoot.tla Deliver, NoRollback,
// Kept; mutants replay-accepted, epoch-memory-only). Before, a rotated
// root was refused outright.
func TestTrustOrgFollowsARotationAndKeepsIt(t *testing.T) {
	t.Parallel()
	p := newPartnerFleet(t)
	dir := t.TempDir()
	ps := partnersIn(t, dir)
	oldRoot, oldCRL := p.published(t, "the first root", func(orgpki.RootMessage) bool { return true })
	ver, err := TrustOrg(p.ctx, p.relay, ps, p.org.id, hang, p.clk.Now)
	if err != nil {
		t.Fatalf("first use: %v", err)
	}
	first := ver.Root()
	if h, _ := ps.Held(p.org.id); h.N != 0 || h.Org != p.gid || h.Pinned {
		t.Fatalf("after first use the machine holds %+v", h)
	}
	newRoot := p.rotateLogged(t)
	ver, err = TrustOrg(p.ctx, p.relay, ps, p.org.id, hang, p.clk.Now)
	if err != nil {
		t.Fatalf("after the customer's rotation: %v", err)
	}
	if !ver.Root().Equal(newRoot) || ver.Root().Equal(first) {
		t.Fatal("the verifier is not under the customer's new root")
	}
	held, _ := ps.Held(p.org.id)
	if held.N == 0 {
		t.Fatal("the rotation's position was not taken")
	}
	replay := &shows{Mailbox: p.relay, held: map[string][]byte{orgpki.RootMailbox(p.org.id): oldRoot, orgid.CRLMailbox(p.org.id): oldCRL}}
	for who, ps := range map[string]*orgid.Partners{"the process": ps, "a restart": partnersIn(t, dir)} {
		_, err := TrustOrg(p.ctx, replay, ps, p.org.id, hang, p.clk.Now)
		named(t, who+", shown the root from before the rotation", err)
		if h, _ := ps.Held(p.org.id); h.N != held.N || h.Root != held.Root {
			t.Fatalf("%s: the replay moved the machine to position %d", who, h.N)
		}
		if _, err := TrustOrg(p.ctx, p.relay, ps, p.org.id, hang, p.clk.Now); err != nil {
			t.Fatalf("%s: the relay's current root after the replay: %v", who, err)
		}
	}
}

// Two rotations while the vendor's machine was off: the relay keeps only
// the newest record, and the machine takes it alone (PartnerRoot.tla
// Converges, mutant chain-step-only).
func TestTrustOrgTakesTheSecondRotationAlone(t *testing.T) {
	t.Parallel()
	p := newPartnerFleet(t)
	ps := partnersIn(t, t.TempDir())
	if _, err := TrustOrg(p.ctx, p.relay, ps, p.org.id, hang, p.clk.Now); err != nil {
		t.Fatalf("first use: %v", err)
	}
	p.rotateLogged(t)
	p.clk.Add(2 * time.Second)
	second := p.rotateLogged(t)
	ver, err := TrustOrg(p.ctx, p.relay, ps, p.org.id, hang, p.clk.Now)
	if err != nil || !ver.Root().Equal(second) {
		t.Fatalf("after two rotations: %v", err)
	}
}

// The relay keeps a rotation from a vendor's machine: the old root signs
// no more, so once its issuer's CRL lapses the machine refuses the
// organisation, names the root it holds and the command; the record
// carried by hand moves it with no relay's help, and the relay's old root
// is then refused (PartnerRoot.tla RotationBound, WitnessLapsedRefused,
// HandPin; mutant no-lapse).
func TestTrustOrgWithheldRotationLapsesAndIsImportedByHand(t *testing.T) {
	t.Parallel()
	p := newPartnerFleet(t)
	ps := partnersIn(t, t.TempDir())
	oldRoot, oldCRL := p.published(t, "the first root", func(orgpki.RootMessage) bool { return true })
	withheld := &shows{Mailbox: p.relay, held: map[string][]byte{orgpki.RootMailbox(p.org.id): oldRoot, orgid.CRLMailbox(p.org.id): oldCRL}}
	if _, err := TrustOrg(p.ctx, withheld, ps, p.org.id, hang, p.clk.Now); err != nil {
		t.Fatalf("first use: %v", err)
	}
	newRoot := p.rotateLogged(t)
	if _, err := TrustOrg(p.ctx, withheld, ps, p.org.id, hang, p.clk.Now); err != nil {
		t.Fatalf("the rotation withheld, the old CRL still fresh: %v (the stated limit: trusted until it lapses)", err)
	}
	later := func() time.Time { return p.clk.Now().Add(orgpki.CRLLife + time.Minute) }
	_, err := TrustOrg(p.ctx, withheld, ps, p.org.id, hang, later)
	named(t, "the rotation withheld, the old root's CRL lapsed", err)
	if !strings.Contains(err.Error(), "rotate position 0") || !strings.Contains(err.Error(), p.org.id) {
		t.Fatalf("the refusal names neither the organisation nor the root held: %v", err)
	}
	// The owner sends the record file; the person imports it.
	var rm orgpki.RootMessage
	now, _ := p.published(t, "the new root", func(orgpki.RootMessage) bool { return true })
	check(t, json.Unmarshal(now, &rm))
	if h, moved, err := ps.Take(orgid.Pin{Genesis: p.gid, Hand: true}, *rm.Record, p.clk.Now()); err != nil || !moved || !h.Pinned {
		t.Fatalf("the record by hand: %+v, moved %v, %v", h, moved, err)
	}
	_, err = TrustOrg(p.ctx, withheld, ps, p.org.id, hang, p.clk.Now)
	named(t, "the relay's old root after the import", err)
	ver, err := TrustOrg(p.ctx, p.relay, ps, p.org.id, hang, p.clk.Now)
	if err != nil || !ver.Root().Equal(newRoot) {
		t.Fatalf("the relay's new root after the import: %v", err)
	}
}

// A root the relay shows is taken only with a record that ties it to the
// organisation's id: no record, a rotate entry the old root signed, a
// root certificate of the held key that the recovery key did not sign,
// and another organisation's record are each refused (PartnerRoot.tla
// VouchedOnly, mutant old-root-vouches; partnerroot.pv mutants
// rotate-by-root, genesis-unsigned).
func TestTrustOrgTakesNoRootWithoutItsRecord(t *testing.T) {
	t.Parallel()
	p := newPartnerFleet(t)
	msg, crl := p.published(t, "the first root", func(orgpki.RootMessage) bool { return true })
	var rm orgpki.RootMessage
	check(t, json.Unmarshal(msg, &rm))
	show := func(edit func(*orgpki.RootMessage)) Mailbox {
		m := rm
		rec := *rm.Record
		m.Record = &rec
		edit(&m)
		b, err := json.Marshal(m)
		check(t, err)
		return &shows{Mailbox: p.relay, held: map[string][]byte{orgpki.RootMailbox(p.org.id): b, orgid.CRLMailbox(p.org.id): crl}}
	}
	fresh := orgid.MemoryPartners()
	if _, err := TrustOrg(p.ctx, show(func(m *orgpki.RootMessage) { m.Record = nil }), fresh, p.org.id, hang, p.clk.Now); err == nil || !strings.Contains(err.Error(), "nfltr org status") {
		t.Fatalf("a root with no record, on first use: %v, want a refusal naming nfltr org status", err)
	}
	other := newPartnerFleet(t)
	omsg, _ := other.published(t, "another organisation's root", func(orgpki.RootMessage) bool { return true })
	var orm orgpki.RootMessage
	check(t, json.Unmarshal(omsg, &orm))
	if _, err := TrustOrg(p.ctx, show(func(m *orgpki.RootMessage) { *m = orm }), fresh, p.org.id, hang, p.clk.Now); err == nil {
		t.Fatal("another organisation's root and record were taken for this id")
	}
	if _, ok := fresh.Held(p.org.id); ok {
		t.Fatal("a refused record left the machine holding the organisation")
	}
	ps := orgid.MemoryPartners()
	if _, err := TrustOrg(p.ctx, p.relay, ps, p.org.id, hang, p.clk.Now); err != nil {
		t.Fatalf("first use: %v", err)
	}
	// The thief holds the first root key: it names its own successor.
	thief, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	k, err := orglog.EncodeKey(thief.Public())
	check(t, err)
	g, err := orglog.Parse(rm.Record.Genesis)
	check(t, err)
	byRoot, err := orgpki.SignLogEntry(p.org.rootKey, p.gid, g.ID(), g.N, orglog.OpRotate, orglog.Rotate{Root: k}, p.clk.Now())
	check(t, err)
	next, err := orgpki.NewRoot(thief, p.org.id, p.clk.Now().Add(time.Second))
	check(t, err)
	_, err = TrustOrg(p.ctx, show(func(m *orgpki.RootMessage) { m.Root, m.Record.Rotate = next.Raw, byRoot }), ps, p.org.id, hang, p.clk.Now)
	named(t, "a successor the old root named", err)
	if h, _ := ps.Held(p.org.id); h.N != 0 {
		t.Fatalf("the old root's word moved the machine to position %d", h.N)
	}
	if errors.Is(err, orgid.ErrTwoGenesis) {
		t.Fatalf("a forged rotate entry made the machine refuse the organisation: %v", err)
	}
}

// A vendor's machine that follows a customer by its id alone and is
// shown a second member log under that id refuses the organisation, the
// honest relay's too, until a person imports the record by hand
// (PartnerRoot.tla ConflictRefuses, WitnessConflict, WitnessHand; mutant
// conflict-ignored).
func TestTrustOrgTwoMemberLogsRefusedUntilImported(t *testing.T) {
	t.Parallel()
	p := newPartnerFleet(t)
	dir := t.TempDir()
	ps := partnersIn(t, dir)
	msg, crl := p.published(t, "the first root", func(orgpki.RootMessage) bool { return true })
	var rm orgpki.RootMessage
	check(t, json.Unmarshal(msg, &rm))
	if _, err := TrustOrg(p.ctx, p.relay, ps, p.org.id, hang, p.clk.Now); err != nil {
		t.Fatalf("first use: %v", err)
	}
	r1, _, _ := ed25519.GenerateKey(rand.Reader)
	r2, _, _ := ed25519.GenerateKey(rand.Reader)
	second, err := orgpki.MemberLogGenesis(p.org.rootKey, p.org.id, "customer", [2]crypto.PublicKey{r1, r2}, p.clk.Now())
	check(t, err)
	m := rm
	m.Record = &orglog.Record{Genesis: second}
	b, err := json.Marshal(m)
	check(t, err)
	thief := &shows{Mailbox: p.relay, held: map[string][]byte{orgpki.RootMailbox(p.org.id): b, orgid.CRLMailbox(p.org.id): crl}}
	_, err = TrustOrg(p.ctx, thief, ps, p.org.id, hang, p.clk.Now)
	named(t, "a second member log under the id", err)
	if !errors.Is(err, orgid.ErrTwoGenesis) {
		t.Fatalf("the second member log: %v, want ErrTwoGenesis", err)
	}
	for who, ps := range map[string]*orgid.Partners{"the process": ps, "a restart": partnersIn(t, dir)} {
		_, err := TrustOrg(p.ctx, p.relay, ps, p.org.id, hang, p.clk.Now)
		named(t, who+", the honest relay after two member logs", err)
	}
	if _, _, err := ps.Take(orgid.Pin{Genesis: p.gid, Hand: true}, *rm.Record, p.clk.Now()); err != nil {
		t.Fatalf("the import by hand: %v", err)
	}
	if _, err := TrustOrg(p.ctx, p.relay, partnersIn(t, dir), p.org.id, hang, p.clk.Now); err != nil {
		t.Fatalf("after the import by hand: %v", err)
	}
	// Pinned by hand, the thief's member log changes nothing more.
	_, err = TrustOrg(p.ctx, thief, ps, p.org.id, hang, p.clk.Now)
	if err != nil {
		t.Fatalf("a pinned machine, the thief's member log beside the owner's root: %v", err)
	}
	if err := ps.Refused(p.org.id); err != nil {
		t.Fatalf("a pinned machine refuses the organisation after the thief's member log: %v", err)
	}
}

// A machine that serves nothing (a renew-only keeper: it follows nothing)
// learns of its organisation's rotation from the member log its sessions
// keep: the keeper then reads the root once, takes the rotation and
// renews into the new root at once, not at its certificate's half life.
// Until the log says so it stays silent (PartnerRoot.tla: a member of the
// rotated organisation is admitted by a partner only under the new root).
func TestRenewOnlyKeeperRenewsIntoARotationItsLogNames(t *testing.T) {
	t.Parallel()
	f := newFleet(t)
	before := serial(f.m)
	mb := &countingMailbox{Mailbox: f.mailbox()}
	k := f.keeper()
	k.Mailbox, k.WakeEvery, k.RenewOnly = mb, 10*time.Millisecond, true
	keep(t, f.ctx, k)
	time.Sleep(300 * time.Millisecond) //realclock: the keeper's wakes are real timers of 10 ms; its silence is watched over 30 of them
	if n := mb.calls.Load(); n != 0 || f.m.RootBehind() {
		t.Fatalf("at its organisation's root the renew-only keeper used the mailbox %d times (behind %v)", n, f.m.RootBehind())
	}
	root := f.rotate(t) // and the machine's log holds the rotate entry, as after a session of its own
	eventually(t, "the renew-only keeper renews into the new root", func() bool {
		return f.m.Verifier().Root().Equal(root) && serial(f.m) != before && !f.m.RootBehind()
	})
}
