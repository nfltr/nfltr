// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// jointOrg is an organisation made since v2.1.146, its member log taken.
func jointOrg(t *testing.T) (*testOrg, *memberLog) {
	t.Helper()
	o := newTestOrg(t, t0)
	o.joint = true
	l := o.memberLog(t)
	_, err := o.ver.TakeLog(l.lines())
	check(t, err)
	return o, l
}

func encoded(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	s, err := orglog.EncodeKey(pub)
	check(t, err)
	return s
}

func rootKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	return k
}

// recoveryCertOf is k's certificate as orgpki.NewRecovery makes it.
func (o *testOrg) recoveryCertOf(t *testing.T, k ed25519.PrivateKey, at time.Time) *x509.Certificate {
	t.Helper()
	rt := caTemplate(t, rootCNPrefix+o.orgID+recoverySuffix, at, 10*365*24*time.Hour)
	rt.KeyUsage = x509.KeyUsageCertSign
	return mint(t, rt, rt, k.Public(), k)
}

// newRecovery has the root and the second recovery key put another key in
// the first one's place.
func (o *testOrg) newRecovery(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	k := newKey(t)
	c := o.recoveryCertOf(t, k, t0)
	check(t, o.ml.log.Append(o.ml.both(o.rootKey, o.ml.rec2, orglog.OpRecoveryKeys, &orglog.RecoveryKeys{Crit: true,
		Recovery: []string{encoded(t, k.Public()), encoded(t, o.ml.rec2.Public())}, Cert: base64.StdEncoding.EncodeToString(c.Raw)}), t0))
	o.recKey, o.rec, o.ml.rec = k, c, k
	return k
}

// Whoever has the first recovery key alone certifies any root, as before
// v2.1.146; a machine of an organisation two keys decide takes the one its
// member log names and no other, also when it starts again.
func TestNewRootOnlyAsTheMemberLogNamesIt(t *testing.T) {
	t.Parallel()
	o, l := jointOrg(t)
	old := o.root
	at := t0.Add(time.Hour)
	thief := rootKey(t)
	stolen := rootCert(t, o.orgID, thief.Public(), o.rec, o.recKey, at)
	refused := func(what string, c *x509.Certificate, v *Verifier) {
		t.Helper()
		if err := v.TakeRotation(c.Raw); !errors.Is(err, ErrRootNotLogged) {
			t.Fatalf("%s: %v, want ErrRootNotLogged", what, err)
		}
		if !v.Root().Equal(old) && what != "the thief's root after the owner's" {
			t.Fatalf("%s moved the root", what)
		}
	}
	refused("a root one stolen recovery key certifies", stolen, o.ver)
	if err := l.log.Append(l.on(o.recKey, orglog.OpRotate, orglog.Rotate{Root: encoded(t, thief.Public())}), t0); err == nil {
		t.Fatal("the log takes one key's rotation")
	}
	nk := rootKey(t)
	mine := rootCert(t, o.orgID, nk.Public(), o.rec, o.recKey, at)
	refused("the owner's root before its entry is here", mine, o.ver)
	check(t, l.log.Append(l.both(o.recKey, l.rec2, orglog.OpRotate, rotateTo(t, mine)), t0))
	_, err := l.take(o.ver)
	if err == nil && !o.ver.RootBehind() {
		t.Fatal("the log names a new root and the machine does not say it is behind")
	}
	check(t, o.ver.TakeRotation(mine.Raw))
	if !o.ver.Root().Equal(mine) {
		t.Fatal("the owner's root is not the root")
	}
	refused("the thief's root after the owner's", stolen, o.ver)
	// Certified by a stranger, the logged root's own key does not make it.
	stranger := newKey(t)
	c := o.recoveryCertOf(t, stranger, t0)
	v, err := NewVerifier(old, o.rec, Fingerprint(old), Fingerprint(o.rec))
	check(t, err)
	_, _ = v.TakeLog(l.lines())
	if err := v.TakeRotation(rootCert(t, o.orgID, nk.Public(), c, stranger, at).Raw); err == nil {
		t.Fatal("the logged root's key under a stranger's certificate was taken")
	}
	check(t, v.TakeRotation(mine.Raw))
}

// Once the first recovery key was replaced, the next root is the new one's
// to certify: a certificate the old one signed for a logged root is none.
func TestNewRootAfterARecoveryKeyWasReplaced(t *testing.T) {
	t.Parallel()
	o, l := jointOrg(t)
	oldKey, oldCert, first := o.recKey, o.rec, o.rec
	k := o.newRecovery(t)
	_, err := o.ver.TakeLog(l.lines())
	check(t, err)
	if !o.ver.Recovery().Equal(o.rec) || o.ver.Recovery().Equal(first) {
		t.Fatal("the verifier's recovery certificate is not the one the log carries")
	}
	nk := rootKey(t)
	at := t0.Add(time.Hour)
	mine := rootCert(t, o.orgID, nk.Public(), o.rec, k, at)
	check(t, l.log.Append(l.both(k, l.rec2, orglog.OpRotate, rotateTo(t, mine)), t0))
	_, _ = l.take(o.ver)
	if err := o.ver.TakeRotation(rootCert(t, o.orgID, nk.Public(), oldCert, oldKey, at).Raw); err == nil {
		t.Fatal("the replaced recovery key certifies a root")
	}
	check(t, o.ver.TakeRotation(mine.Raw))
	// A machine that starts again reads recovery.pem as it was: its log says
	// the rest.
	v, err := NewVerifier(o.ver.Root(), first, Fingerprint(o.ver.Root()), Fingerprint(first))
	check(t, err)
	_, _ = v.TakeLog(l.lines())
	if !v.Recovery().Equal(o.rec) {
		t.Fatal("a restart forgets the new recovery key")
	}
}

// A thief of one recovery key certifies a root of their own and begins a
// member log under it, naming recovery keys of their own. A machine that
// joins by a code that pins the first root and that recovery key does not
// take the log: the organisation's id is its first root's.
func TestJoinTakesNoLogBegunUnderALaterRoot(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t, t0)
	thief := rootKey(t)
	c := rootCert(t, o.orgID, thief.Public(), o.rec, o.recKey, t0.Add(time.Hour))
	body, err := orglog.Body(orglog.GenesisBoth{Crit: true, Genesis: orglog.Genesis{Name: "acme", Root: encoded(t, thief.Public()),
		Recovery: []string{encoded(t, o.recKey.Public()), encoded(t, newKey(t).Public())}, Domains: []string{Domain(o.orgID)}}, Need: 2})
	check(t, err)
	g, err := orglog.Sign(thief, orglog.Entry{V: 2, N: 1, Prev: orglog.ZeroID, Op: orglog.OpGenesis, At: t0.Format(time.RFC3339), Body: body})
	check(t, err)
	v, err := NewVerifier(c, o.rec, Fingerprint(c), Fingerprint(o.rec))
	check(t, err)
	v.FromFirstRoot()
	if _, err := v.TakeLog([][]byte{g}); err == nil {
		t.Fatal("a join took a member log begun under a root one stolen key made")
	}
	// The organisation's own, whose first entry its first root signed.
	o.joint = true
	l := o.memberLog(t)
	if _, err := v.TakeLog(l.lines()); err != nil {
		t.Fatalf("the organisation's own log: %v", err)
	}
}

// What another organisation's machine took first stands: a record that
// leaves out a change of a key it holds is refused, whatever its position,
// also after a restart, until a person takes it by hand.
func TestPartnerKeepsTheKeyChangeItTookFirst(t *testing.T) {
	t.Parallel()
	o, l := jointOrg(t)
	dir := t.TempDir()
	p := partners(t, dir)
	pin := Pin{ID: o.orgID}
	rec := func(log *orglog.Log) orglog.Record { r, _ := log.Record(); return r }
	fork := orglog.New(l.log.Org())
	check(t, fork.Merge(l.lines()...))
	h, n := fork.Head()
	next := func(prev string, n uint64) (string, uint64) { // the other change: both keys, another root
		line, err := orglog.SignBoth(o.recKey, l.rec2, orglog.Entry{Org: fork.Org(), N: n + 1, Prev: prev, Op: orglog.OpRotate, At: t0.Format(time.RFC3339)},
			rotateTo(t, rootCert(t, o.orgID, rootKey(t).Public(), o.rec, o.recKey, t0)))
		check(t, err)
		check(t, fork.Append(line, t0))
		return fork.Head()
	}
	h, n = next(h, n)
	_, _ = next(h, n) // two of them: at a higher position than the owner's
	_, _, err := p.Take(pin, rec(l.log), t0)
	check(t, err)
	o.newRecovery(t)
	if held, moved, err := p.Take(pin, rec(l.log), t0); err != nil || !moved || held.N != 2 {
		t.Fatalf("the replacement: %+v %v %v", held, moved, err)
	}
	for name, p := range map[string]*Partners{"running": p, "started again": partners(t, dir)} {
		if held, moved, err := p.Take(pin, rec(fork), t0); !errors.Is(err, ErrPartnerFork) || moved || held.N != 2 {
			t.Fatalf("%s: a record beside it at position 3: %+v %v %v, want ErrPartnerFork", name, held, moved, err)
		}
	}
	if _, moved, err := p.Take(Pin{Genesis: fork.Org(), Hand: true}, rec(fork), t0); err != nil || !moved {
		t.Fatalf("by hand: %v %v", moved, err)
	}
	want, err := orglog.CheckRecord(rec(fork))
	check(t, err)
	if h, ok := partners(t, dir).Held(o.orgID); !ok || h.Root != want.Key {
		t.Fatalf("a restart holds %+v, want root %s", h, want.Key)
	}
	// Taken back by hand: the owner's is at a lower position.
	if _, moved, err := p.Take(Pin{Genesis: fork.Org(), Hand: true}, rec(l.log), t0); err != nil || !moved {
		t.Fatalf("back by hand: %v %v", moved, err)
	}
	if h, ok := partners(t, dir).Held(o.orgID); !ok || h.N != 2 {
		t.Fatalf("a restart forgets what a person took back: %+v", h)
	}
}

// A release that knew no entry of two keys took the new root's certificate,
// one recovery key's, and not the entries that name it. Updated, the machine
// starts: its log, behind its root, admits no one, and takes the entries the
// sequencer hands it. Another organisation's log is refused as before, and
// so is a log behind the root that is not the machine's own.
func TestOwnLogBehindTheRootStartsAndCatchesUp(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t, t0)
	l := o.memberLog(t)
	was := orglog.New(l.log.Org())
	check(t, was.Merge(l.lines()...))
	file := was.File()
	k := o.newRecovery(t)
	nk := rootKey(t)
	next := rootCert(t, o.orgID, nk.Public(), o.rec, k, t0.Add(time.Hour))
	check(t, l.log.Append(l.both(k, l.rec2, orglog.OpRotate, rotateTo(t, next)), t0))
	start := func() *Verifier {
		v, err := NewVerifier(next, o.rec, Fingerprint(next), Fingerprint(o.rec))
		check(t, err)
		return v
	}
	v := start()
	if _, err := TakeLogFile(v, file, nil); err != nil {
		t.Fatalf("the machine does not start: %v", err)
	}
	if n := len(v.log.State().Machines); n != 0 {
		t.Fatalf("a log behind the root admits %d machines", n)
	}
	if _, err := v.TakeLog(l.lines()); err != nil {
		t.Fatalf("the entries it missed: %v", err)
	}
	if !v.log.Rooted(v.Keys().Root) || v.log.State().Root == "" || !v.Keys().Joint {
		t.Fatalf("caught up it holds %+v", v.Keys())
	}
	if _, err := start().TakeLog(l.lines()[:1]); err == nil {
		t.Fatal("a log behind the root from the channel was taken as the first")
	}
	other := newTestOrg(t, t0)
	if _, err := TakeLogFile(start(), other.memberLog(t).log.File(), nil); err == nil {
		t.Fatal("another organisation's log was taken")
	}
}

// The verifier names the entries of a later release it passed over, and the
// one it stops at.
func TestVerifierNamesWhatItDoesNotKnow(t *testing.T) {
	t.Parallel()
	o, l := jointOrg(t)
	add := func(op, body string) {
		h, n := l.log.Head()
		line, err := orglog.Sign(o.rootKey, orglog.Entry{V: 2, Org: l.log.Org(), N: n + 1, Prev: h, Op: op, At: t0.Format(time.RFC3339), Body: []byte(body)})
		check(t, err)
		_ = l.log.Merge(line)
		_, _ = o.ver.TakeLog([][]byte{line})
	}
	if over, stop := o.ver.Passed(); len(over) != 0 || stop != nil {
		t.Fatalf("passed %v, stopped %v", over, stop)
	}
	add("note", `{"crit":false,"text":"x"}`)
	add("must", `{"crit":true,"x":1}`)
	if over, stop := o.ver.Passed(); len(over) != 1 || over[0].Op != "note" || stop == nil || stop.Op != "must" {
		t.Fatalf("passed %v, stopped %v", over, stop)
	}
}

// Another organisation's machine takes a vendor's root as the vendor's own
// machines do: the one its member log names, that a key which signed that
// entry certified; and the recovery certificate it is shown is the one of
// today.
func TestVendorOfTwoKeys(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t, t0)
	o.joint = true
	dir := t.TempDir()
	o.enrolDir(t, dir, "eng-1", time.Now(), "ci")
	org := o.ml.log.Org()
	pinned := func(what string, root *x509.Certificate, ok bool) {
		t.Helper()
		if err := vendorPinned(org, root, o.rec, o.ml.lines()); (err == nil) != ok {
			t.Errorf("%s: %v, want taken %v", what, err, ok)
		}
	}
	pinned("the first root", o.root, true)
	pinned("a root one recovery key certifies", rootCert(t, o.orgID, rootKey(t).Public(), o.rec, o.recKey, t0), false)
	o.newRecovery(t)
	pinned("the first root, a recovery key replaced", o.root, true)
	o.ml.write(dir)
	if p := load(t, dir).VendorProof(); string(p.Recovery) != string(o.rec.Raw) {
		t.Error("the proof carries the recovery certificate that was replaced")
	}
	o.rotate(t, t0.Add(time.Hour))
	pinned("the root both recovery keys made", o.root, true)
	pinned("another root one recovery key certifies", rootCert(t, o.orgID, rootKey(t).Public(), o.rec, o.recKey, t0), false)
	pinned("the logged root under another certificate one recovery key signed", rootCert(t, o.orgID, o.rootKey.Public(), o.rec, o.recKey, t0), false)
	r, _ := o.ml.log.Record()
	p := partners(t, t.TempDir())
	_, _, err := p.Take(Pin{ID: o.orgID}, r, t0)
	check(t, err)
	check(t, p.CheckCerts(o.orgID, o.root, o.rec))
	if err := p.CheckCerts(o.orgID, rootCert(t, o.orgID, o.rootKey.Public(), o.rec, o.recKey, t0), o.rec); !errors.Is(err, ErrPartnerRoot) {
		t.Errorf("a partner's root under another certificate one recovery key signed: %v, want ErrPartnerRoot", err)
	}
	stranger := newKey(t)
	pinned("the logged root under a stranger's certificate", rootCert(t, o.orgID, o.rootKey.Public(), o.recoveryCertOf(t, stranger, t0), stranger, t0), false)
}

// The certificate of a root the member log names is the one the entry
// carries. Another one of the same key, which one of the two signers made
// alone and which ends at once, would lock every machine out that took it
// first.
func TestLoggedRootsCertificateIsTheOneTheLogCarries(t *testing.T) {
	t.Parallel()
	o, l := jointOrg(t)
	oldRec, oldKey := o.rec, o.recKey
	nk := rootKey(t)
	mine := rootCert(t, o.orgID, nk.Public(), o.rec, o.recKey, t0.Add(time.Hour))
	check(t, l.log.Append(l.both(o.recKey, l.rec2, orglog.OpRotate, rotateTo(t, mine)), t0))
	o.rootKey = nk
	o.newRecovery(t)
	_, _ = l.take(o.ver)
	bad := mint(t, caTemplate(t, rootCNPrefix+o.orgID, t0.Add(-48*time.Hour), time.Hour), oldRec, nk.Public(), oldKey)
	for name, c := range map[string]*x509.Certificate{"ended": bad, "good for longer": rootCert(t, o.orgID, nk.Public(), oldRec, oldKey, t0.Add(48*time.Hour))} {
		if err := o.ver.TakeRotation(c.Raw); err == nil {
			t.Errorf("a certificate of the root's key one replaced recovery key signed, %s, was taken", name)
		}
	}
	check(t, o.ver.TakeRotation(mine.Raw))
}

// A root one key made before the organisation's first entry signed by two:
// its entry carries no certificate, so that key may have signed several. One
// that ends later takes the place of the one held, and no other does.
func TestRootOneKeyMadeTakesALongerCertificate(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t, t0)
	l := o.memberLog(t)
	oldRec, oldKey := o.rec, o.recKey
	nk := rootKey(t)
	l.sign(o.recKey, orglog.OpRotate, orglog.Rotate{Root: encoded(t, nk.Public())})
	o.rootKey = nk
	o.newRecovery(t)
	_, err := o.ver.TakeLog(l.lines())
	if err == nil && !o.ver.Keys().Joint {
		t.Fatal("the log is not one two keys decide")
	}
	ended := mint(t, caTemplate(t, rootCNPrefix+o.orgID, t0.Add(-48*time.Hour), time.Hour), oldRec, nk.Public(), oldKey)
	mine := rootCert(t, o.orgID, nk.Public(), oldRec, oldKey, t0.Add(time.Hour))
	check(t, o.ver.TakeRotation(ended.Raw))
	check(t, o.ver.TakeRotation(mine.Raw))
	if o.ver.TakeRotation(ended.Raw) == nil || o.ver.TakeRotation(mine.Raw) == nil || !o.ver.Root().Equal(mine) {
		t.Fatal("the certificate that ends sooner took the place of the owner's")
	}
	stranger := newKey(t)
	if o.ver.TakeRotation(rootCert(t, o.orgID, nk.Public(), o.recoveryCertOf(t, stranger, t0), stranger, t0.Add(48*time.Hour)).Raw) == nil {
		t.Fatal("a stranger's certificate of the root's key was taken")
	}
	// Another organisation's machine takes that key's certificate of this
	// root, and of no other.
	check(t, vendorPinned(l.log.Org(), mine, o.rec, l.lines()))
	if vendorPinned(l.log.Org(), rootCert(t, o.orgID, rootKey(t).Public(), oldRec, oldKey, t0), o.rec, l.lines()) == nil {
		t.Fatal("a vendor's root one replaced recovery key certified")
	}
}

// The first recovery key is stolen and replaced. Neither an entry of a
// member that came first, nor what the thief signed before and hands over in
// two parts around the replacement, gives the root back to that key.
func TestReplacedRecoveryKeyMakesNoRootAgain(t *testing.T) {
	t.Parallel()
	t.Run("a member's entry before it", func(t *testing.T) {
		t.Parallel()
		o := newTestOrg(t, t0)
		c, k := o.enrol(t, "bob-1", "web")
		l := o.ml
		id, err := orglog.KeyID(c.PublicKey)
		check(t, err)
		_, err = o.ver.TakeLog([][]byte{l.on(k, orglog.OpMachineRemove, orglog.MachineRemove{Key: id})})
		check(t, err)
		oldRec, oldKey := o.rec, o.recKey
		o.newRecovery(t)
		_, err = o.ver.TakeLog(l.lines())
		check(t, err)
		if err := o.ver.TakeRotation(rootCert(t, o.orgID, rootKey(t).Public(), oldRec, oldKey, t0.Add(time.Hour)).Raw); !errors.Is(err, ErrRootNotLogged) {
			t.Errorf("a root the replaced key certifies: %v, want ErrRootNotLogged", err)
		}
		if _, err := o.ver.TakeCheckpoint(l.checkpoint(), t0); err != nil {
			t.Errorf("the owner's checkpoint: %v", err)
		}
	})
	t.Run("signed before and shown in two parts", func(t *testing.T) {
		t.Parallel()
		o := newTestOrg(t, t0)
		o.enrol(t, "bob-1", "web")
		l := o.ml
		oldRec, oldKey := o.rec, o.recKey
		fork := orglog.New(l.log.Org())
		check(t, fork.Merge(l.lines()...))
		rotate := func(to crypto.PublicKey) []byte {
			h, n := fork.Head()
			b, err := orglog.Body(orglog.Rotate{Root: encoded(t, to)})
			check(t, err)
			line, err := orglog.Sign(oldKey, orglog.Entry{V: 1, Org: fork.Org(), N: n + 1, Prev: h, Op: orglog.OpRotate, At: t0.Format(time.RFC3339), Body: b})
			check(t, err)
			check(t, fork.Append(line, t0))
			return line
		}
		theirs := rootKey(t)
		first, second := rotate(rootKey(t).Public()), rotate(theirs.Public())
		_, err := o.ver.TakeLog([][]byte{second})
		check(t, err)
		o.newRecovery(t)
		_, err = o.ver.TakeLog(l.lines())
		check(t, err)
		_, err = o.ver.TakeLog([][]byte{first})
		check(t, err)
		if err := o.ver.TakeRotation(rootCert(t, o.orgID, theirs.Public(), oldRec, oldKey, t0.Add(time.Hour)).Raw); !errors.Is(err, ErrRootNotLogged) {
			t.Errorf("the thief's root: %v, want ErrRootNotLogged", err)
		}
		cp, err := orglog.SignCheckpoint(theirs, orglog.NewCheckpoint(fork, nil, orglog.Numbers{}, t0))
		check(t, err)
		if _, err := o.ver.TakeCheckpoint(cp, t0); err == nil {
			t.Error("the thief's checkpoint was taken")
		}
	})
}

// A carrier strips or cuts an organisation's record. Another organisation's
// machine that is shown such a one is moved by no single recovery key, not
// even at a later position, and takes the owner's records after it.
func TestPartnerShownARecordCutShort(t *testing.T) {
	t.Parallel()
	rotate := func(t *testing.T, o *testOrg, l *memberLog) {
		nk := rootKey(t)
		c := rootCert(t, o.orgID, nk.Public(), o.rec, o.recKey, t0)
		check(t, l.log.Append(l.both(o.recKey, l.rec2, orglog.OpRotate, rotateTo(t, c)), t0))
		o.rootKey, o.root = nk, c
	}
	t.Run("without its list", func(t *testing.T) {
		t.Parallel()
		o := newTestOrg(t, t0)
		l := o.memberLog(t)
		stolen, pin := o.recKey, Pin{Genesis: l.log.Org()}
		rotate(t, o, l)
		full, _ := l.log.Record()
		stripped := full
		stripped.Steps = nil
		dir := t.TempDir()
		p := partners(t, dir)
		if _, _, err := p.Take(pin, stripped, t0); err == nil {
			t.Error("a rotation by two keys without the list of changes was taken")
		}
		_, _, err := p.Take(pin, full, t0)
		check(t, err)
		b, err := orglog.Body(orglog.Rotate{Root: encoded(t, rootKey(t).Public())})
		check(t, err)
		line, err := orglog.Sign(stolen, orglog.Entry{V: 1, Org: l.log.Org(), N: 1000, Prev: orglog.ZeroID, Op: orglog.OpRotate, At: t0.Format(time.RFC3339), Body: b})
		check(t, err)
		if _, _, err := p.Take(pin, orglog.Record{Genesis: full.Genesis, Rotate: line}, t0); !errors.Is(err, ErrPartnerFork) {
			t.Errorf("one key's rotation at position 1000: %v, want ErrPartnerFork", err)
		}
		want, _ := orglog.KeyID(o.rootKey.Public())
		if h, _ := partners(t, dir).Held(o.orgID); h.Root != want {
			t.Error("the partner's root is not the owner's")
		}
	})
	t.Run("without its first change", func(t *testing.T) {
		t.Parallel()
		o, l := jointOrg(t)
		rotate(t, o, l)
		rotate(t, o, l)
		cut, _ := l.log.Record()
		cut.Steps = cut.Steps[1:]
		p := partners(t, t.TempDir())
		_, _, _ = p.Take(Pin{Genesis: l.log.Org()}, cut, t0)
		rotate(t, o, l)
		next, _ := l.log.Record()
		if _, moved, err := p.Take(Pin{Genesis: l.log.Org()}, next, t0); err != nil || !moved {
			t.Errorf("the owner's next rotation: moved %v, %v", moved, err)
		}
	})
}

// One line of a member, by the head exchange, and one of the relay, signed by
// a key only the first binds: the machine starts again.
func TestMachineStartsWithALineOnlyAPeersLineBinds(t *testing.T) {
	t.Parallel()
	now := time.Now()
	o := newTestOrg(t, now)
	dir := filepath.Join(t.TempDir(), "web")
	o.enrolDir(t, dir, "web", now, "web")
	_, p, err := ReadPair(dir)
	check(t, err)
	l := o.memberLog(t)
	l.add(p.Leaf)
	bob, bobKey := o.person(t, "bob-1", "bob@example.com", "db")
	l.addAs(bob, "bob-1", "bob@example.com", []string{"db"})
	l.write(dir)
	m := load(t, dir)
	k := newKey(t)
	bound := l.on(bobKey, orglog.OpMachineAdd, orglog.MachineAdd{Key: encoded(t, k.Public()), Machine: "x", Person: "bob@example.com"})
	line := l.on(k, orglog.OpPersonAdd, orglog.PersonAdd{Email: "q@example.com"})
	_, err = m.TakeGossip([][]byte{bound}, nil, nil)
	check(t, err)
	_, err = m.TakeSequenced([][]byte{line}, nil)
	check(t, err)
	if _, err := Load(dir); err != nil {
		t.Fatalf("the machine does not start again: %v", err)
	}
}
