// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

var kNewA, kNewB, kRoot3, kThief = key(21), key(22), key(23), key(24)

// certOf is a self-signed certificate of s, base64.
func certOf(t testing.TB, s crypto.Signer) string {
	t.Helper()
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "recovery"}, NotBefore: t0, NotAfter: t0.Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, s.Public(), s)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// rootCertBy is a certificate the recovery key s signs for the root key root
// (EncodeKey), good for life after t0.
func rootCertBy(t testing.TB, root string, s crypto.Signer, life time.Duration) string {
	t.Helper()
	pub, _, err := decodeKey(root)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "root"}, NotBefore: t0.Add(-2 * time.Hour), NotAfter: t0.Add(life), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, &x509.Certificate{Subject: pkix.Name{CommonName: "recovery"}}, pub, s)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// bothOn is an entry two keys sign, on prev at n.
func (f *fx) bothOn(prev string, n uint64, s, co crypto.Signer, op string, body any) []byte {
	f.t.Helper()
	if r, ok := body.(*RotateBoth); ok && r.Cert == "" {
		r.Cert = rootCertBy(f.t, r.Root, s, time.Hour)
	}
	line, err := SignBoth(s, co, Entry{Org: f.log.org, N: n + 1, Prev: prev, Op: op, At: at}, body)
	if err != nil {
		f.t.Fatal(err)
	}
	return line
}

func (f *fx) both(s, co crypto.Signer, op string, body any) []byte {
	f.t.Helper()
	h, n := f.log.Head()
	return f.bothOn(h, n, s, co, op, body)
}

// take appends line, which must be taken.
func (f *fx) take(line []byte) []byte {
	f.t.Helper()
	if err := f.log.Append(line, t0); err != nil {
		f.t.Fatal(err)
	}
	return line
}

func (f *fx) rotated(to crypto.Signer) *RotateBoth {
	return &RotateBoth{Crit: true, Root: enc(f.t, to)}
}

// keysTo is a recovery-keys body naming a and b, with a's certificate when
// withCert.
func (f *fx) keysTo(a, b crypto.Signer, withCert bool) *RecoveryKeys {
	k := &RecoveryKeys{Crit: true, Recovery: []string{enc(f.t, a), enc(f.t, b)}}
	if withCert {
		k.Cert = certOf(f.t, a)
	}
	return k
}

// jointOrg is newOrg's log with a genesis that says two keys replace the
// root.
func jointOrg(t testing.TB) *fx {
	t.Helper()
	body, err := Body(GenesisBoth{Crit: true, Genesis: Genesis{Name: "example", Root: enc(t, kRoot), Recovery: []string{enc(t, kRec1), enc(t, kRec2)}, Domains: []string{"example.com"}}, Need: 2})
	if err != nil {
		t.Fatal(err)
	}
	g, err := Sign(kRoot, Entry{V: 2, N: 1, Prev: ZeroID, Op: OpGenesis, At: at, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	f := &fx{t: t, log: New(id(t, g))}
	f.take(g)
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "ad@example.com"})
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "ana@example.com"})
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAdmin), Machine: "ad-1", Person: "ad@example.com", Groups: []string{"ops"}, May: Powers()})
	f.must(kRoot, OpDelegate, Delegate{Key: enc(t, kAdmin), Person: "ad@example.com", Machine: "ad-1"})
	return f
}

// TestTwoKeysChangeTheThird: in an organisation made with the rule and in
// one made before it, each signer set beside the two that count is refused.
func TestTwoKeysChangeTheThird(t *testing.T) {
	t.Parallel()
	for name, org := range map[string]func(testing.TB) *fx{"made with the rule": jointOrg, "made before it": newOrg} {
		f := org(t)
		for what, line := range map[string][]byte{
			"the recovery key that goes signs":             f.both(kRoot, kRec1, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)),
			"the root twice":                               f.both(kRoot, kRoot, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)),
			"both recovery keys":                           f.both(kRec1, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)),
			"an admin and a recovery key":                  f.both(kAdmin, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)),
			"both change":                                  f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kNewB, true)),
			"none changes":                                 f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kRec1, kRec2, false)),
			"they change places":                           f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kRec2, kRec1, true)),
			"to the root":                                  f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kRoot, kRec2, true)),
			"to a machine's key":                           f.both(kRoot, kRec1, OpRecoveryKeys, f.keysTo(kRec1, kAdmin, false)),
			"no certificate of the first":                  f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, false)),
			"a certificate of the second":                  f.both(kRoot, kRec1, OpRecoveryKeys, &RecoveryKeys{Crit: true, Recovery: []string{enc(t, kRec1), enc(t, kNewB)}, Cert: certOf(t, kNewB)}),
			"another key's certificate":                    f.both(kRoot, kRec2, OpRecoveryKeys, &RecoveryKeys{Crit: true, Recovery: []string{enc(t, kNewA), enc(t, kRec2)}, Cert: certOf(t, kNewB)}),
			"the root and a recovery key replace the root": f.both(kRoot, kRec1, OpRotate, f.rotated(kRoot2)),
			"one recovery key twice":                       f.both(kRec1, kRec1, OpRotate, f.rotated(kRoot2)),
			"a recovery key and the thief's":               f.both(kRec1, kThief, OpRotate, f.rotated(kRoot2)),
		} {
			if err := f.log.Append(line, t0); !errors.Is(err, ErrAuthority) {
				t.Errorf("%s, %s: %v, want ErrAuthority", name, what, err)
			}
		}
		f.take(f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)))
		f.take(f.both(kRoot, kNewA, OpRecoveryKeys, f.keysTo(kNewA, kNewB, false)))
		f.take(f.both(kNewB, kNewA, OpRotate, f.rotated(kRoot2)))
		_, n := f.log.Head()
		st := f.log.State()
		if st.Root != kid(t, kRoot2) || !slices.Equal(st.Recovery, []string{kid(t, kNewA), kid(t, kNewB)}) || !st.Joint {
			t.Errorf("%s: root %s, recovery %v, joint %v", name, short(st.Root), st.Recovery, st.Joint)
		}
		if a, b := st.RecoveryChange[0], st.RecoveryChange[1]; a.N != n-2 || a.Old != kid(t, kRec1) || a.Cert == nil || b.N != n-1 || b.Old != kid(t, kRec2) || b.Cert != nil || st.RootChange.N != n || len(st.RootChange.By) != 2 {
			t.Errorf("%s: changes %+v %+v %+v", name, a, b, st.RootChange)
		}
		f.refused(kRoot, OpPersonAdd, PersonAdd{Email: "x@example.com"})
		f.must(kRoot2, OpPersonAdd, PersonAdd{Email: "x@example.com"})
	}
}

// TestOneRecoveryKey: it replaces no root in an organisation made with the
// rule. In one made before it does, until the first entry two keys sign,
// and then never again.
func TestOneRecoveryKey(t *testing.T) {
	t.Parallel()
	jointOrg(t).refused(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	f := newOrg(t)
	f.must(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	if f.log.State().Joint {
		t.Fatal("a rotation by one key needs two from then on")
	}
	f.take(f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot3)))
	f.refused(kRec1, OpRotate, Rotate{Root: enc(t, kNew)})
	f.refused(kRec2, OpRotate, Rotate{Root: enc(t, kNew)})
	g := newOrg(t)
	g.take(g.both(kRoot, kRec1, OpRecoveryKeys, g.keysTo(kRec1, kNewB, false)))
	g.refused(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	g.refused(kNewB, OpRotate, Rotate{Root: enc(t, kRoot2)})
}

// TestRootOneKeyMadeIsItsHand: whoever holds one recovery key of an
// organisation made before the rule, and made a root with it, does not
// throw the other key out. The other one and that root, and both recovery
// keys, still act.
func TestRootOneKeyMadeIsItsHand(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	f.must(kRec1, OpRotate, Rotate{Root: enc(t, kThief)})
	err := f.log.Append(f.both(kThief, kRec1, OpRecoveryKeys, f.keysTo(kRec1, kNewB, false)), t0)
	if !errors.Is(err, ErrAuthority) || !strings.Contains(err.Error(), "--recovery-key-file twice") {
		t.Fatalf("%v, want a refusal that names the command", err)
	}
	f.take(f.both(kRec2, kRec1, OpRotate, f.rotated(kRoot2))) // the owner, with both
	f.take(f.both(kRoot2, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)))
	f.refused(kThief, OpPersonAdd, PersonAdd{Email: "x@example.com"})
}

// TestReplacedKeySignsNothing: beside its replacement or after it, alone or
// with a live key, whatever arrives and in whatever order the peers hold it.
func TestReplacedKeySignsNothing(t *testing.T) {
	t.Parallel()
	for name, org := range map[string]func(testing.TB) *fx{"made with the rule": jointOrg, "made before it": newOrg} {
		f := org(t)
		h, n := f.log.Head()
		both := f.bothOn(h, n, kRec1, kRec2, OpRotate, f.rotated(kThief)) // A, replaced, and B, live
		alone := f.on(h, n, kRec1, OpRotate, Rotate{Root: enc(t, kThief)})
		on := f.on(id(t, both), n+1, kThief, OpPersonAdd, PersonAdd{Email: "mallory@example.com"})
		f.take(f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)))
		head, _ := f.log.Head()
		_ = f.log.Hold(both, alone, on)
		_ = f.log.Merge(both, alone, on)
		if err := f.log.Append(f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)), t0); !errors.Is(err, ErrAuthority) {
			t.Errorf("%s: a rotation by the replaced key after it: %v", name, err)
		}
		if h, _ := f.log.Head(); h != head || f.log.State().Root != kid(t, kRoot) {
			t.Errorf("%s: the head moved, or the root changed", name)
		}
		f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"}) // and it revoked nobody
		f.take(f.both(kNewA, kRec2, OpRotate, f.rotated(kRoot2)))
		// Read again from its file, the same.
		again := New(f.log.org)
		seqd, peers := SplitFile(f.log.File())
		_ = again.Merge(seqd...)
		_ = again.Hold(peers...)
		h1, _ := f.log.Head()
		if h2, _ := again.Head(); h1 != h2 {
			t.Errorf("%s: read again, the log ends at another entry", name)
		}
	}
}

// TestCheckpointMovesNoKeyChange: a checkpoint of a chain beside the key
// change a holder took is refused, whoever signed it.
func TestCheckpointMovesNoKeyChange(t *testing.T) {
	t.Parallel()
	f := jointOrg(t)
	h, n := f.log.Head()
	other := New(f.log.org)
	if err := other.Merge(f.log.Chain()...); err != nil {
		t.Fatal(err)
	}
	fork := f.bothOn(h, n, kRec1, kRec2, OpRotate, f.rotated(kThief))
	before := New(f.log.org)
	_ = before.Merge(f.log.Chain()...)
	f.take(f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)))
	if err := other.Append(fork, t0); err != nil {
		t.Fatal(err)
	}
	_ = f.log.Merge(fork) // the sequencer hands it too, later
	for name, c := range map[string]struct {
		l  *Log
		by crypto.Signer
		ok bool
	}{"the other branch, by its root": {other, kThief, false}, "the other branch, by an admin": {other, kAdmin, false}, "before it, by an admin": {before, kAdmin, true}, "its own": {f.log, kRoot, true}} {
		line, err := SignCheckpoint(c.by, NewCheckpoint(c.l, nil, Numbers{}, t0))
		if err != nil {
			t.Fatal(err)
		}
		cp, err := ParseCheckpoint(line)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.log.Anchor(cp); (err == nil) != c.ok {
			t.Errorf("%s: %v, want taken %v", name, err, c.ok)
		}
	}
	// One beside a key change that no key change is on: the admin's branch.
	aside := New(f.log.org)
	_ = aside.Merge(before.Chain()...)
	line := f.on(h, n, kAdmin, OpPersonAdd, PersonAdd{Email: "z@example.com"})
	if err := aside.Append(line, t0); err != nil {
		t.Fatal(err)
	}
	_ = f.log.Merge(line)
	cl, _ := SignCheckpoint(kAdmin, NewCheckpoint(aside, nil, Numbers{}, t0))
	cp, _ := ParseCheckpoint(cl)
	if err := f.log.CheckCheckpoint(cp); err == nil || !strings.Contains(err.Error(), "replaced a key") {
		t.Errorf("an admin's branch without the replacement: %v", err)
	}
}

// TestOldRootRevokesNobody: what a replaced root signs beside its
// replacement takes no authority from an admin, so it does not cut the log
// short.
func TestOldRootRevokesNobody(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	h, n := f.log.Head()
	f.must(kAdmin, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	f.take(f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)))
	head, _ := f.log.Head()
	if err := f.log.Hold(f.on(h, n, kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})); err != nil {
		t.Fatal(err)
	}
	if h, _ := f.log.Head(); h != head {
		t.Fatal("the stolen root's entry cut the log short")
	}
	if _, ok := f.log.State().Admins[kid(t, kAdmin)]; !ok {
		t.Fatal("the stolen root's entry took the admin's authority")
	}
	f.must(kAdmin, OpPersonAdd, PersonAdd{Email: "dee@example.com"})
}

// TestBothSignaturesAreChecked: a line whose second signature is another's,
// or of another entry, is not kept.
func TestBothSignaturesAreChecked(t *testing.T) {
	t.Parallel()
	f := jointOrg(t)
	h, n := f.log.Head()
	good := f.rotated(kRoot2)
	f.both(kRec1, kRec2, OpRotate, good)
	other := f.rotated(kRoot3)
	f.both(kRec1, kRec2, OpRotate, other)
	for name, cosig := range map[string]string{"of another entry": other.Cosig, "none": ""} {
		b, _ := Body(&RotateBoth{Crit: true, Root: enc(t, kRoot2), Cosign: Cosign{Cosigner: kid(t, kRec2), Cosig: cosig}})
		line, err := Sign(kRec1, Entry{V: 2, Org: f.log.org, N: n + 1, Prev: h, Op: OpRotate, At: at, Body: b})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.log.Merge(line); err == nil {
			t.Errorf("a second signature %s was taken", name)
		}
		if len(f.log.entries) != int(n) {
			t.Errorf("a line with a second signature %s is kept", name)
		}
		if _, err := newState().apply(mustParse(t, line), "", 0, map[string]bool{}); err == nil {
			t.Errorf("%s: taken as a first entry", name)
		}
	}
}

func mustParse(t testing.TB, line []byte) *Entry {
	t.Helper()
	e, err := Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// later is an entry of a kind this release does not know.
func (f *fx) later(prev string, n uint64, s crypto.Signer, op, body string) []byte {
	f.t.Helper()
	line, err := Sign(s, Entry{V: 2, Org: f.log.org, N: n + 1, Prev: prev, Op: op, At: at, Body: json.RawMessage(body)})
	if err != nil {
		f.t.Fatal(err)
	}
	return line
}

// TestLaterKindIsPassedOver: an entry of a kind this release does not know
// and that is not critical stays in the chain, its bytes kept, and changes
// nothing else: the entries after it are taken and the same machines are let
// in. Only the root's and an admin's is.
func TestLaterKindIsPassedOver(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	h, n := f.log.Head()
	was := f.log.State()
	for i, s := range []crypto.Signer{kRoot, kAdmin} {
		line := f.later(h, n, s, "label", `{"crit":false,"machine":"`+kid(t, kAna)+`","key":"`+enc(t, kNew)+`"}`)
		if err := f.log.Append(line, t0); !errors.Is(err, ErrNewer) {
			t.Fatalf("the sequencer's append: %v, want ErrNewer", err)
		}
		if err := f.log.Merge(line); err != nil {
			t.Fatal(err)
		}
		h, n = f.log.Head()
		if h != id(t, line) || string(f.log.Chain()[n-1]) != string(line) {
			t.Fatalf("the head is %d %s, want the entry passed over", n, short(h))
		}
		st := f.log.State()
		if len(st.Passed) != i+1 || st.Passed[i] != (Passed{N: n, Op: "label", By: kid(t, s), At: at}) {
			t.Fatalf("passed %+v", st.Passed)
		}
		if len(st.Machines) != len(was.Machines) || !admits(f, kAna) || st.fresh(kid(t, kNew)) != nil {
			t.Fatal("the entry changed who is let in, or took a key")
		}
	}
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "ana-2", Person: "ana@example.com", Groups: []string{}})
	h, n = f.log.Head()
	for name, line := range map[string][]byte{
		"a machine's":               f.later(h, n, kAna, "label", `{"crit":false}`),
		"the issuer's":              f.later(h, n, kIss, "label", `{"crit":false}`),
		"no mark":                   f.later(h, n, kRoot, "label", `{"x":1}`),
		"the mark not first":        f.later(h, n, kRoot, "label", `{"x":1,"crit":false}`),
		"a removal said to be none": f.later(h, n, kRoot, OpMachineRemove, `{"crit":false,"key":"`+kid(t, kAna)+`"}`),
	} {
		_ = f.log.Merge(line)
		if now, _ := f.log.Head(); now != h || !admits(f, kAna) {
			t.Errorf("%s was taken", name)
		}
	}
}

// TestCriticalLaterKindStops: the log stops at it and takes nothing beside
// it, also read again from its file, and goes past it nowhere. One that a
// machine or nobody signed stops nothing.
func TestCriticalLaterKindStops(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	h, n := f.log.Head()
	for _, s := range []crypto.Signer{kAna, kIss} {
		if err := f.log.Merge(f.later(h, n, s, "must", `{"crit":true}`)); !errors.Is(err, ErrNewer) {
			t.Fatal(err)
		}
	}
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	h, n = f.log.Head()
	stop := f.later(h, n, kRoot, "must", `{"crit":true,"x":1}`)
	if err := f.log.Merge(stop); !errors.Is(err, ErrNewer) || !strings.Contains(err.Error(), "nfltr update") {
		t.Fatalf("%v, want ErrNewer with the command", err)
	}
	beside := f.on(h, n, kRoot, OpPersonAdd, PersonAdd{Email: "dee@example.com"})
	_ = f.log.Merge(beside)
	again := New(f.log.org)
	seqd, _ := SplitFile(f.log.File())
	_ = again.Merge(seqd...)
	for name, l := range map[string]*Log{"held": f.log, "read again": again} {
		if now, _ := l.Head(); now != h {
			t.Errorf("%s: the log went on beside or past the critical entry", name)
		}
		if p, ok := l.Stopped(); !ok || p.N != n+1 || p.Op != "must" {
			t.Errorf("%s: stopped %+v %v", name, p, ok)
		}
	}
	if err := f.log.Append(f.on(h, n, kRoot, OpPersonAdd, PersonAdd{Email: "eve@example.com"}), t0); err == nil {
		t.Error("the sequencer appended beside it")
	}
}

// TestKnownKindIsAlwaysCritical: an entry of a kind this release knows that
// says it is not critical is refused, not passed over: a release that passed
// it over would keep an authority that another takes away.
func TestKnownKindIsAlwaysCritical(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	h, n := f.log.Head()
	for _, op := range alwaysCritical {
		if op == OpGenesis {
			continue
		}
		if err := f.log.Merge(f.later(h, n, kRoot, op, `{"crit":false}`)); !errors.Is(err, ErrEntry) || errors.Is(err, ErrNewer) {
			t.Errorf("%s: %v, want ErrEntry", op, err)
		}
	}
}

// TestRecordGoesOn: a record that holds more key changes than the one held
// goes on from it, one with fewer is behind, and one that leaves out a
// change that is held parts from it, at whatever position.
func TestRecordGoesOn(t *testing.T) {
	t.Parallel()
	f := jointOrg(t)
	rec := func(l *Log) Record { r, _ := l.Record(); return r }
	fork := New(f.log.org)
	if err := fork.Merge(f.log.Chain()...); err != nil {
		t.Fatal(err)
	}
	none := rec(f.log)
	for _, k := range []crypto.Signer{kThief, kRoot3} {
		h, n := fork.Head()
		if err := fork.Append(f.bothOn(h, n, kRec1, kRec2, OpRotate, f.rotated(k)), t0); err != nil {
			t.Fatal(err)
		}
	}
	f.take(f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)))
	one := rec(f.log)
	f.take(f.both(kNewA, kRec2, OpRotate, f.rotated(kRoot2)))
	two := rec(f.log)
	for name, c := range map[string]struct {
		held, next Record
		over       int
		fork       bool
	}{
		"none, one": {none, one, 1, false}, "one, two": {one, two, 1, false}, "two, one": {two, one, -1, false}, "one, none": {one, none, -1, false},
		"one, one": {one, one, 0, false}, "one, a fork of two": {one, rec(fork), 0, true}, "two, a fork of two": {two, rec(fork), 0, true},
	} {
		over, err := Goes(c.held, c.next)
		if over != c.over || errors.Is(err, ErrKeyFork) != c.fork {
			t.Errorf("%s: %d %v, want %d, fork %v", name, over, err, c.over, c.fork)
		}
	}
}

// reread is f's log read again from its file.
func (f *fx) reread() *Log {
	f.t.Helper()
	l := New(f.log.org)
	if err := l.MergeFile(f.log.File()); err != nil {
		f.t.Fatal(err)
	}
	return l
}

// A thief of a recovery key hands over an entry whose prefix it holds back,
// the owner replaces that key, and the thief hands over the prefix. The
// entry takes its place only then, after the replacement: which stands, in
// the log and in the log read again from its file at every step.
func TestEntryWithoutItsPrefixTakesNoPlace(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		org   func(testing.TB) *fx
		plant func(f *fx) (p, on []byte) // on is an entry on p
		own   func(f *fx) []byte
		holds func(st *State) bool
	}{
		"a root one key made": {
			func(t testing.TB) *fx { return newOrg(t) },
			func(f *fx) ([]byte, []byte) {
				h, n := f.log.Head()
				p := f.on(h, n, kRec1, OpRotate, Rotate{Root: enc(f.t, kNew)})
				return p, f.on(id(f.t, p), n+1, kRec1, OpRotate, Rotate{Root: enc(f.t, kThief)})
			},
			func(f *fx) []byte { return f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)) },
			func(st *State) bool {
				return st.Joint && st.Root == kid(t, kRoot) && st.Recovery[0] == kid(t, kNewA) && st.Removed[kid(t, kRec1)]
			},
		},
		"the root and a recovery key": {
			jointOrg,
			func(f *fx) ([]byte, []byte) {
				h, n := f.log.Head()
				p := f.on(h, n, kRoot, OpPersonAdd, PersonAdd{Email: "z@example.com"})
				return p, f.bothOn(id(f.t, p), n+1, kRoot, kRec1, OpRecoveryKeys, f.keysTo(kRec1, kThief, false))
			},
			func(f *fx) []byte { return f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)) },
			func(st *State) bool { return st.Root == kid(t, kRoot2) && st.Recovery[1] == kid(t, kRec2) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := c.org(t)
			p, on := c.plant(f)
			before, _ := f.log.Head()
			if err := f.log.Merge(on, on); err != nil {
				t.Fatal(err)
			}
			if h, _ := f.log.Head(); h != before {
				t.Fatal("an entry without its prefix is on the chain")
			}
			if got := f.reread(); !slices.EqualFunc(got.Lines(), f.log.Lines(), bytes.Equal) || got.File() == nil || !bytes.Equal(got.File(), f.log.File()) {
				t.Fatal("the file does not keep an entry without its prefix as it was")
			}
			if err := f.log.Merge(c.own(f)); err != nil {
				t.Fatal(err)
			}
			restarted := f.reread()
			if !slices.ContainsFunc(restarted.Lines(), func(l []byte) bool { return bytes.Equal(l, on) }) {
				t.Fatal("the file forgets an entry without its prefix")
			}
			for name, l := range map[string]*Log{"running": f.log, "started again": restarted} {
				if !c.holds(l.State()) {
					t.Fatalf("%s: the owner's change is not in force", name)
				}
				if err := l.Merge(p); err != nil {
					t.Fatal(err)
				}
				if !c.holds(l.State()) {
					t.Errorf("%s: what a replaced key signed before undoes its replacement", name)
				}
			}
			if !c.holds(f.reread().State()) {
				t.Error("read again with the prefix: the replacement is undone")
			}
		})
	}
}

// A checkpoint that names a chain only peers handed gives the entries that
// waited for it their places.
func TestCheckpointPlacesWhatWaited(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	l := New(f.log.org)
	if err := l.Merge(f.log.Chain()...); err != nil {
		t.Fatal(err)
	}
	p := f.must(kRoot, OpPersonAdd, PersonAdd{Email: "y@example.com"})
	line, err := SignCheckpoint(kRoot, NewCheckpoint(f.log, nil, Numbers{}, t0))
	if err != nil {
		t.Fatal(err)
	}
	cp, err := ParseCheckpoint(line)
	if err != nil {
		t.Fatal(err)
	}
	on := f.must(kRoot, OpPersonAdd, PersonAdd{Email: "z@example.com"})
	if err := errors.Join(l.Hold(p), l.Merge(on), l.Anchor(cp)); err != nil {
		t.Fatal(err)
	}
	if h, _ := l.Head(); h != id(t, on) {
		t.Fatal("the entry that waited for the checkpoint's chain is not on it")
	}
}

// Entries handed before their prefix take their places, in the order they
// came, once it is here: a chain handed last entry first is the chain.
func TestChainHandedBackwards(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	for i := range 4 {
		f.must(kRoot, OpPersonAdd, PersonAdd{Email: fmt.Sprintf("p%d@example.com", i)})
	}
	lines := f.log.Chain()
	l := New(f.log.org)
	if err := l.Merge(lines[0]); err != nil {
		t.Fatal(err)
	}
	for _, line := range slices.Backward(lines[1:]) { // the root signed them all
		if err := l.Merge(line); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.EqualFunc(l.Chain(), lines, bytes.Equal) || len(l.Peers()) != 0 || len(l.early) != 0 {
		t.Fatalf("the chain has %d of %d entries, %d wait", len(l.Chain()), len(lines), len(l.early))
	}
}

// A key change that stands is in force: the chain goes to it, whatever valid
// entry came before it on the same place, and what it is signed on stays
// valid when a later branch revokes a signer of it.
func TestStandingChangeIsOnTheChain(t *testing.T) {
	t.Parallel()
	inForce := func(t *testing.T, f *fx) {
		t.Helper()
		for name, l := range map[string]*Log{"running": f.log, "started again": f.reread()} {
			if k := l.Keys(); !k.Joint || k.Recovery[0] != kid(t, kNewA) || k.RecoveryChange[0].Old != kid(t, kRec1) {
				t.Errorf("%s: a key change stands and is not in force: %+v", name, k)
			}
		}
	}
	t.Run("a member's entry first", func(t *testing.T) {
		t.Parallel()
		f := newOrg(t)
		h, n := f.log.Head()
		own := f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true))
		f.take(f.on(h, n, kBob, OpMachineRemove, MachineRemove{Key: kid(t, kBob)}))
		if err := f.log.Merge(own); err != nil {
			t.Fatal(err)
		}
		inForce(t, f)
		if !f.log.State().Removed[kid(t, kBob)] {
			t.Error("the removal beside it no longer denies")
		}
	})
	t.Run("a stop by the replaced key first", func(t *testing.T) {
		t.Parallel()
		f := newOrg(t)
		h, n := f.log.Head()
		own := f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true))
		if err := f.log.Merge(f.later(h, n, kRec1, "must", `{"crit":true}`)); !errors.Is(err, ErrNewer) {
			t.Fatal(err)
		}
		if err := f.log.Merge(own); err != nil {
			t.Fatal(err)
		}
		k := f.log.Keys()
		if _, stopped := f.log.Stopped(); stopped || !k.Joint {
			t.Error("one key's entry of a later kind holds back its replacement")
		}
	})
	t.Run("a revocation beside what it is signed on", func(t *testing.T) {
		t.Parallel()
		f := newOrg(t)
		h, n := f.log.Head()
		f.must(kAdmin, OpPersonAdd, PersonAdd{Email: "z@example.com"})
		f.take(f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)))
		if err := f.log.Merge(f.on(h, n, kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})); err != nil {
			t.Fatal(err)
		}
		inForce(t, f)
		if h, _ := f.log.Head(); !f.log.Valid(h) {
			t.Error("the change that stands is not valid")
		}
		if _, ok := f.log.State().Persons["z@example.com"]; !ok {
			t.Error("what the change is signed on is passed over")
		}
		if _, admin := f.log.State().Admins[kid(t, kAdmin)]; admin {
			t.Error("the revoked admin is one")
		}
		if err := f.log.Append(func() []byte {
			h, n := f.log.Head()
			return f.on(h, n, kAdmin, OpPersonAdd, PersonAdd{Email: "y@example.com"})
		}(), t0); err == nil {
			t.Error("the revoked admin signs on")
		}
	})
}

// A field of a later release in an entry two keys sign stops the log, as an
// unknown critical kind does: it is held, and the machine says to update.
func TestLaterFieldOfAKeyChangeStops(t *testing.T) {
	t.Parallel()
	for op, body := range map[string]string{
		OpRecoveryKeys: `{"crit":true,"recovery":["a","b"],"cosigner":"","cosig":"","later":1}`,
		OpRotate:       `{"crit":true,"root":"x","cert":"","cosigner":"","cosig":"","later":1}`,
		OpGenesis:      `{"crit":true,"name":"x","need":"later"}`,
	} {
		f := newOrg(t)
		h, n := f.log.Head()
		if err := f.log.Merge(f.later(h, n, kRoot, op, body)); !errors.Is(err, ErrNewer) {
			t.Errorf("%s: %v, want ErrNewer", op, err)
		}
		if p, stop := f.log.Stopped(); op != OpGenesis && (!stop || p.Op != op) { // a second first entry has no place
			t.Errorf("%s: the log goes on", op)
		}
	}
}

// The rotate entry two keys sign carries the new root's certificate, which
// one of them signed: without a good one it is no rotation.
func TestRotateCarriesTheRootsCertificate(t *testing.T) {
	t.Parallel()
	f := jointOrg(t)
	root := enc(t, kRoot2)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: t0, NotAfter: t0.Add(time.Hour)}
	pub, _, err := decodeKey(root)
	if err != nil {
		t.Fatal(err)
	}
	noCA, err := x509.CreateCertificate(rand.Reader, leaf, &x509.Certificate{Subject: pkix.Name{CommonName: "recovery"}}, pub, kRec1)
	if err != nil {
		t.Fatal(err)
	}
	for name, cert := range map[string]string{
		"none":           "AA==",
		"no base64":      "?",
		"another key's":  rootCertBy(t, enc(t, kThief), kRec1, time.Hour),
		"a stranger's":   rootCertBy(t, root, kThief, time.Hour),
		"ended":          rootCertBy(t, root, kRec1, -time.Hour),
		"not a CA's":     base64.StdEncoding.EncodeToString(noCA),
		"the old root's": rootCertBy(t, root, kRoot, time.Hour),
	} {
		if err := f.log.Append(f.both(kRec1, kRec2, OpRotate, &RotateBoth{Crit: true, Root: root, Cert: cert}), t0); !errors.Is(err, ErrAuthority) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	// Either of the two may have signed it.
	good := rootCertBy(t, root, kRec2, time.Hour)
	f.take(f.both(kRec1, kRec2, OpRotate, &RotateBoth{Crit: true, Root: root, Cert: good}))
	if k := f.log.Keys(); k.Root != kid(t, kRoot2) || base64.StdEncoding.EncodeToString(k.RootChange.Cert) != good {
		t.Fatalf("the log does not say which certificate: %+v", k.RootChange)
	}
	r, _ := f.log.Record()
	at, err := CheckRecord(r)
	if err != nil || !bytes.Equal(at.Cert, f.log.Keys().RootChange.Cert) {
		t.Fatalf("nor its record: %v", err)
	}
}

// The body of the second form says that two keys sign: with one, in an
// organisation where one still rotates, it is no entry.
func TestSecondFormNeedsTheSecondSigner(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	h, n := f.log.Head()
	b, err := Body(&RotateBoth{Crit: true, Root: enc(t, kRoot2), Cert: rootCertBy(t, enc(t, kRoot2), kRec1, time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.log.Append(f.later(h, n, kRec1, OpRotate, string(b)), t0); !errors.Is(err, ErrAuthority) {
		t.Fatalf("%v, want a refusal", err)
	}
}

// Nobody signs how a record is packed. One packed another way, or with a
// rotation by one key left out, never makes a machine that took it refuse
// the owner's.
func TestRecordPackedAnotherWay(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	first := f.must(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	one, _ := f.log.Record()
	packed := one
	packed.Steps = [][]byte{first}
	if _, err := CheckRecord(packed); !errors.Is(err, ErrEntry) {
		t.Errorf("a list of rotations by one key: %v, want a refusal", err)
	}
	f.take(f.both(kRec1, kRec2, OpRotate, f.rotated(kNew)))
	owner, _ := f.log.Record()
	stripped := owner
	stripped.Steps = nil
	if _, err := CheckRecord(stripped); !errors.Is(err, ErrEntry) {
		t.Errorf("a rotation by two keys without the list, which one key's at a later position would replace: %v, want a refusal", err)
	}
	cut := owner
	cut.Steps = owner.Steps[1:]
	if _, err := CheckRecord(cut); err != nil {
		t.Fatal(err)
	}
	f.take(f.both(kNew, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)))
	next, _ := f.log.Record()
	last := next
	last.Steps = next.Steps[2:]
	last.Rotate = nil
	h, _ := parse(owner.Steps[0])
	beside := owner
	beside.Steps = nil
	beside.Rotate = f.on(h.Prev, h.N-1, kRec1, OpRotate, Rotate{Root: enc(t, kThief)})
	for name, c := range map[string]struct {
		held, next Record
		over       int
		fork       bool
	}{
		"the owner's after a cut one":                           {cut, owner, 0, false},
		"the owner's after one without its first change by two": {last, next, 1, false},
		"one without its first change by two after the owner's": {next, last, -1, false},
		"the owner's first after the second alone":              {owner, last, 0, true},
		"the owner's next after a cut one":                      {cut, next, 1, false},
		"an older one after a cut one":                          {cut, one, -1, false},
		"a rotation in the place of another":                    {owner, beside, 0, true},
		"the owner's after a rotation beside it":                {beside, owner, 0, true},
	} {
		over, err := Goes(c.held, c.next)
		if over != c.over || errors.Is(err, ErrKeyFork) != c.fork {
			t.Errorf("%s: %d %v", name, over, err)
		}
	}
}

// The relay hands an entry signed by a key that only a peer's line binds.
// The machine's own file keeps both, and is read again whole: else one line
// of a member and one of the relay stop a machine from starting for good.
func TestFileKeepsALineOnlyAPeersLineBinds(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	h, n := f.log.Head()
	bound := f.on(h, n, kBob, OpMachineAdd, MachineAdd{Key: enc(t, kThief), Machine: "x", Person: "bob@example.com"})
	line := f.on(h, n, kThief, OpPersonAdd, PersonAdd{Email: "q@example.com"})
	if err := errors.Join(f.log.Hold(bound), f.log.Merge(line)); err != nil {
		t.Fatal(err)
	}
	if got := f.reread(); len(got.Lines()) != len(f.log.Lines()) || len(got.Peers()) != 1 {
		t.Fatalf("read again it holds %d of %d lines", len(got.Lines()), len(f.log.Lines()))
	}
}

// The organisation's id names its first entry, so it counts whoever handed
// it: the entries the sequencer hands on it have their places.
func TestFirstEntryCountsWhoeverHandedIt(t *testing.T) {
	t.Parallel()
	lines := newOrg(t).log.Chain()
	g, err := Parse(lines[0])
	if err != nil {
		t.Fatal(err)
	}
	l := New(g.ID())
	if err := errors.Join(l.Hold(lines[0]), l.Merge(lines[1:]...)); err != nil {
		t.Fatal(err)
	}
	if _, n := l.Head(); n != uint64(len(lines)) {
		t.Fatalf("the head is at %d, want %d", n, len(lines))
	}
}

// Whoever has an admin's key, an old one's too, gives the owner's new key,
// once it is known, to a machine on a branch from before, and removes that machine there. The
// new key goes on signing: as the root, and as the recovery key.
func TestNewKeyIsNotTakenBackAsAMachines(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(f *fx) []byte
		key    crypto.Signer
		next   func(f *fx) []byte // an entry the new key signs
	}{
		"the root": {
			func(f *fx) []byte { return f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)) }, kRoot2,
			func(f *fx) []byte { return f.sign(kRoot2, OpPersonAdd, PersonAdd{Email: "c@example.com"}) },
		},
		"a recovery key": {
			func(f *fx) []byte { return f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)) }, kNewA,
			func(f *fx) []byte { return f.both(kNewA, kRec2, OpRotate, f.rotated(kRoot2)) },
		},
	} {
		for _, old := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, the admin undelegated %v", name, old), func(t *testing.T) {
				t.Parallel()
				f := newOrg(t)
				h, n := f.log.Head()
				if old {
					f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
				}
				f.take(c.change(f))
				next := c.next(f)
				add := f.on(h, n, kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, c.key), Machine: "x", Person: "ad@example.com"})
				remove := f.on(id(t, add), n+1, kAdmin, OpMachineRemove, MachineRemove{Key: kid(t, c.key)})
				if err := f.log.Hold(add, remove); err != nil {
					t.Fatal(err)
				}
				f.take(next)
				for name, l := range map[string]*Log{"running": f.log, "started again": f.reread()} {
					if h, _ := l.Head(); h != id(t, next) || l.State().Removed[kid(t, c.key)] {
						t.Errorf("%s: a branch from before takes the owner's new key back", name)
					}
				}
			})
		}
	}
}

// In an organisation made before the rule of two, one recovery key signs any
// number of rotations. Reading them takes a time that grows with their
// number: with its cube, this test takes minutes.
func TestManyRotationsAreReadSoon(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	h, n := f.log.Head()
	var lines [][]byte
	for i := range 3000 {
		seed := make([]byte, ed25519.SeedSize)
		seed[0], seed[1], seed[2] = byte(i), byte(i>>8), 0x77
		lines = append(lines, f.on(h, n, kRec1, OpRotate, Rotate{Root: enc(t, ed25519.NewKeyFromSeed(seed))}))
		h, n = id(t, lines[i]), n+1
	}
	if err := f.log.Merge(lines...); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.log.Head(); got != h {
		t.Fatal("the last rotation is not the head")
	}
}
