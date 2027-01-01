// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// A machine that a relay handed the first copy of a recovery key's replacement
// signed twice refuses at once what was removed after the second, and takes the
// next checkpoints. Before, it admitted the removed machine until the
// checkpoint it held lapsed, 7 days, and then nobody, for good.
func TestAMachineGoesOnPastAKeyChangeSignedTwice(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t, t0)
	o.joint = true
	lost, _ := o.person(t, "lost-1", "ana@acme.com", "ci")
	stays, _ := o.person(t, "stays-1", "ana@acme.com", "ci")
	other, _ := o.person(t, "other-1", "ana@acme.com", "ci")
	l := o.memberLog(t)
	l.add(lost)
	l.add(stays)
	_, err := o.ver.TakeLog(l.lines())
	check(t, err)
	_, err = o.ver.TakeCheckpoint(l.checkpointAt(t0), t0)
	check(t, err)
	next := newKey(t)
	change := func() []byte { // a second run makes the certificate anew
		return l.both(o.rootKey, l.rec2, orglog.OpRecoveryKeys, &orglog.RecoveryKeys{Crit: true,
			Recovery: []string{encoded(t, next.Public()), encoded(t, l.rec2.Public())},
			Cert:     base64.StdEncoding.EncodeToString(o.recoveryCertOf(t, next, t0).Raw)})
	}
	stale := change()
	l.add(other)
	check(t, l.log.Append(change(), t0))
	l.remove(lost)
	_, err = o.ver.TakeLog([][]byte{stale})
	check(t, err)
	for day := range 10 {
		now := t0.Add(time.Duration(day) * 24 * time.Hour)
		o.takeCRL(t, now)
		_, err := o.ver.TakeLog(l.lines())
		check(t, err)
		if _, _, err := o.ver.logAdmits(lost); err == nil {
			t.Errorf("day %d: the removed machine is admitted", day)
		}
		if day%3 == 0 {
			if took, err := o.ver.TakeCheckpoint(l.checkpointAt(now), now); err != nil || took != (day > 0) {
				t.Errorf("day %d: the checkpoint taken %v: %v", day, took, err)
			}
		}
		if err := o.ver.CheckpointFault(now); err != nil {
			t.Errorf("day %d: admits nobody: %v", day, err)
		}
		if _, _, err := o.ver.logAdmits(stays); err != nil {
			t.Errorf("day %d: a machine nobody removed is refused: %v", day, err)
		}
	}
}

// A partner that took the record with the first copy of a key change keeps it
// when shown the one with the second, which has the same keys, and goes on to the
// next change. Before, it kept the first for good, and with it each key replaced
// since.
func TestAPartnerFollowsAKeyChangeSignedTwice(t *testing.T) {
	t.Parallel()
	o, l := jointOrg(t)
	record := func(l *orglog.Log) orglog.Record { r, _ := l.Record(); return r }
	next := newKey(t)
	change := func() []byte {
		return l.both(o.rootKey, l.rec2, orglog.OpRecoveryKeys, &orglog.RecoveryKeys{Crit: true,
			Recovery: []string{encoded(t, next.Public()), encoded(t, l.rec2.Public())},
			Cert:     base64.StdEncoding.EncodeToString(o.recoveryCertOf(t, next, t0).Raw)})
	}
	before := record(l.log)
	early := orglog.New(l.log.Org())
	check(t, early.Merge(append(l.lines(), change())...))
	l.sign(o.rootKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: "cy@acme.com"})
	check(t, l.log.Append(change(), t0))
	first, second := record(early), record(l.log)
	nk := rootKey(t)
	mine := rootCert(t, o.orgID, nk.Public(), o.recoveryCertOf(t, next, t0), next, t0.Add(time.Hour))
	check(t, l.log.Append(l.both(next, l.rec2, orglog.OpRotate, rotateTo(t, mine)), t0))
	dir := t.TempDir()
	ps, err := LoadPartners(dir)
	check(t, err)
	pin := Pin{Genesis: l.log.Org()}
	for i, c := range []struct {
		r     orglog.Record
		moved bool
	}{{first, true}, {second, false}, {first, false}, {record(l.log), true}} {
		h, moved, err := ps.Take(pin, c.r, t0)
		if err != nil || moved != c.moved {
			t.Fatalf("record %d: moved %v, want %v: %v", i, moved, c.moved, err)
		}
		if _, _, err := ps.Take(pin, before, t0); !errors.Is(err, ErrPartnerReplay) {
			t.Fatalf("record %d: the one from before the change: %v, want %v", i, err, ErrPartnerReplay)
		}
		if again, err := LoadPartners(dir); err != nil {
			t.Fatal(err)
		} else if g, ok := again.Held(h.ID); !ok || g.N != h.N || g.Root != h.Root {
			t.Fatalf("record %d: read again, another is held", i)
		}
	}
	other := partners(t, t.TempDir())
	for i, r := range []orglog.Record{second, first} { // the other way round, the one held is at the higher place
		if _, moved, err := other.Take(pin, r, t0); err != nil || moved != (i == 0) {
			t.Errorf("the second copy's record first, record %d: moved %v: %v", i, moved, err)
		}
	}
	if h, _ := ps.HeldGenesis(l.log.Org()); h.Root != must(orglog.KeyID(nk.Public())) {
		t.Error("the partner does not follow the next change")
	}
	if _, _, err := ps.Take(pin, first, t0); err == nil {
		t.Error("the record from before the next change is taken")
	}
}

// Whoever has replaced keys of an organisation signs again, at a position above
// all others, a change they once signed. A partner that holds the changes since
// takes nothing of it: not the replaced root, not another certificate of the root,
// not the position, so the organisation's own next record is still new to it.
func TestReplacedKeysMoveNoPartner(t *testing.T) {
	t.Parallel()
	for name, joint := range map[string]bool{"two keys from the start": true, "made before the rule of two": false} {
		o := newTestOrg(t, t0)
		o.joint = joint
		l := o.memberLog(t)
		a, b, root2, thief := newKey(t), newKey(t), rootKey(t), rootKey(t)
		keys := func(first, second ed25519.PrivateKey) *orglog.RecoveryKeys {
			k := &orglog.RecoveryKeys{Crit: true, Recovery: []string{encoded(t, first.Public()), encoded(t, second.Public())}}
			if second.Equal(l.rec2) {
				k.Cert = base64.StdEncoding.EncodeToString(o.recoveryCertOf(t, first, t0).Raw)
			}
			return k
		}
		record := func() orglog.Record { r, _ := l.log.Record(); return r }
		high := orglog.Entry{Org: l.log.Org(), N: 1000, Prev: strings.Repeat("a", 64), At: t0.Format(time.RFC3339)}
		both := func(s, co crypto.Signer, op string, body any) []byte {
			e := high
			e.Op = op
			return must(orglog.SignBoth(s, co, e, body))
		}
		alone := func(k crypto.Signer) []byte {
			e := high
			e.V, e.Op, e.Body = 1, orglog.OpRotate, must(orglog.Body(orglog.Rotate{Root: encoded(t, k.Public())}))
			return must(orglog.Sign(o.recKey, e))
		}
		bad := map[string]orglog.Record{}
		take := func(line []byte) []byte { check(t, l.log.Append(line, t0)); return line }
		genesis := record().Genesis
		if joint {
			take(l.both(o.rootKey, l.rec2, orglog.OpRecoveryKeys, keys(a, l.rec2)))
			take(l.both(o.rootKey, a, orglog.OpRecoveryKeys, keys(a, b)))
			take(l.both(a, b, orglog.OpRotate, rotateTo(t, rootCert(t, o.orgID, root2.Public(), o.recoveryCertOf(t, a, t0), a, t0.Add(time.Hour)))))
			first := both(o.rootKey, l.rec2, orglog.OpRecoveryKeys, keys(a, l.rec2))
			bad["the replaced root and recovery key, their change again"] = orglog.Record{Genesis: genesis, Steps: [][]byte{first}}
		} else {
			take(l.on(o.recKey, orglog.OpRotate, orglog.Rotate{Root: encoded(t, root2.Public())}))
			take(l.both(root2, l.rec2, orglog.OpRecoveryKeys, keys(a, l.rec2)))
			bad["the replaced recovery key, its rotation again"] = orglog.Record{Genesis: genesis, Rotate: alone(root2)}
			bad["the replaced recovery key, a rotation to another root"] = orglog.Record{Genesis: genesis, Rotate: alone(thief)}
		}
		ps := partners(t, t.TempDir())
		pin := Pin{Genesis: l.log.Org()}
		want, _, err := ps.Take(pin, record(), t0)
		check(t, err)
		if want.Root != must(orglog.KeyID(root2.Public())) {
			t.Fatal("setup: not the new root")
		}
		for what, r := range bad {
			if _, err := orglog.CheckRecord(r); err != nil {
				t.Fatalf("setup: %s: %v", what, err)
			}
			if _, moved, err := ps.Take(pin, r, t0); err == nil || moved {
				t.Errorf("%s: %s: taken", name, what)
			}
			if h, _ := ps.HeldGenesis(pin.Genesis); h.N != want.N || h.Root != want.Root {
				t.Errorf("%s: %s: the partner holds position %d and another root or place, want %d", name, what, h.N, want.N)
			}
		}
	}
}

// Both replaced recovery keys sign their rotation again with another certificate
// of the root they made, and pack it with the organisation's later changes: that
// is another rotation, and a partner that holds the first takes none of it.
func TestARotationWithAnotherCertificateIsNoCopy(t *testing.T) {
	t.Parallel()
	o, l := jointOrg(t)
	a, b, root2 := newKey(t), newKey(t), rootKey(t)
	rotation := func(prev string, n uint64) []byte {
		c := rootCert(t, o.orgID, root2.Public(), o.rec, o.recKey, t0.Add(time.Hour))
		return must(orglog.SignBoth(o.recKey, l.rec2, orglog.Entry{Org: l.log.Org(), N: n, Prev: prev, Op: orglog.OpRotate, At: t0.Format(time.RFC3339)}, rotateTo(t, c)))
	}
	head, n := l.log.Head()
	check(t, l.log.Append(rotation(head, n+1), t0))
	record := func() orglog.Record { r, _ := l.log.Record(); return r }
	ps, pin := partners(t, t.TempDir()), Pin{Genesis: l.log.Org()}
	_, _, err := ps.Take(pin, record(), t0)
	check(t, err)
	check(t, l.log.Append(l.both(root2, l.rec2, orglog.OpRecoveryKeys, &orglog.RecoveryKeys{Crit: true,
		Recovery: []string{encoded(t, a.Public()), encoded(t, l.rec2.Public())},
		Cert:     base64.StdEncoding.EncodeToString(o.recoveryCertOf(t, a, t0).Raw)}), t0))
	check(t, l.log.Append(l.both(root2, a, orglog.OpRecoveryKeys, &orglog.RecoveryKeys{Crit: true,
		Recovery: []string{encoded(t, a.Public()), encoded(t, b.Public())}}), t0))
	good := record()
	bad := orglog.Record{Genesis: good.Genesis, Rotate: rotation(head, n+1), Steps: slices.Clone(good.Steps)}
	bad.Steps[0] = bad.Rotate
	if _, err := orglog.CheckRecord(bad); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if _, moved, err := ps.Take(pin, bad, t0); !errors.Is(err, ErrPartnerFork) || moved {
		t.Errorf("the other certificate is taken: %v", err)
	}
	if _, moved, err := ps.Take(pin, good, t0); err != nil || !moved {
		t.Errorf("the organisation's own record after it: moved %v: %v", moved, err)
	}
}

// highCopy is an organisation whose first change of a key two keys that were
// replaced since signed again at position n, for a partner that knows no better:
// the record before any change, that one, and the owner's own.
func highCopy(t *testing.T, n uint64, rotates bool) (genesis, high, own orglog.Record, root string) {
	t.Helper()
	o, l := jointOrg(t)
	a, k := newKey(t), rootKey(t)
	change := func() *orglog.RecoveryKeys {
		return &orglog.RecoveryKeys{Crit: true, Recovery: []string{encoded(t, a.Public()), encoded(t, l.rec2.Public())},
			Cert: base64.StdEncoding.EncodeToString(o.recoveryCertOf(t, a, t0).Raw)}
	}
	genesis, _ = l.log.Record()
	check(t, l.log.Append(l.both(o.rootKey, l.rec2, orglog.OpRecoveryKeys, change()), t0))
	if rotates {
		check(t, l.log.Append(l.both(a, l.rec2, orglog.OpRotate, rotateTo(t, rootCert(t, o.orgID, k.Public(), o.recoveryCertOf(t, a, t0), a, t0.Add(time.Hour)))), t0))
	} else {
		check(t, l.log.Append(l.both(o.rootKey, a, orglog.OpRecoveryKeys, &orglog.RecoveryKeys{Crit: true, Recovery: []string{encoded(t, a.Public()), encoded(t, newKey(t).Public())}}), t0))
	}
	own, _ = l.log.Record()
	if n == 0 {
		_, n = l.log.Head()
	}
	line := must(orglog.SignBoth(o.rootKey, l.rec2, orglog.Entry{Org: l.log.Org(), N: n, Prev: strings.Repeat("a", 64), Op: orglog.OpRecoveryKeys, At: t0.Format(time.RFC3339)}, change()))
	return genesis, orglog.Record{Genesis: genesis.Genesis, Steps: [][]byte{line}}, own, must(orglog.CheckRecord(own)).Key
}

// A partner that is behind takes a copy at a position above the owner's own
// record, and refuses that from then on. A person who has the owner's record by
// hand puts it right, for good (mutant partner-high-copy-stays).
func TestAPersonPutsAMisledPartnerRight(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		n       uint64
		rotates bool
	}{"a new root, above": {1000, true}, "a new root, at the owner's position": {0, true},
		"a recovery key, above": {1000, false}, "a recovery key, at the owner's position": {0, false}} {
		genesis, high, own, root := highCopy(t, c.n, c.rotates)
		dir := t.TempDir()
		ps, pin := partners(t, dir), Pin{Genesis: must(orglog.CheckRecord(genesis)).Org}
		for _, r := range []orglog.Record{genesis, high} {
			_, _, err := ps.Take(pin, r, t0)
			check(t, err)
		}
		if _, moved, err := ps.Take(pin, own, t0); moved || !errors.Is(err, ErrPartnerReplay) && (c.n != 0 || c.rotates) {
			t.Errorf("%s: not by hand: moved %v: %v, want %v", name, moved, err, ErrPartnerReplay)
		}
		pin.Hand = true
		if h, _, err := ps.Take(pin, own, t0); err != nil || h.Root != root || !bytes.Equal(h.Record.Bytes(), own.Bytes()) {
			t.Errorf("%s: by hand: the owner's root %v, or not the owner's record: %v", name, h.Root == root, err)
		}
		if h, ok := partners(t, dir).Held(must(OrgIDOfKey(must(orglog.CheckRecord(genesis)).First))); !ok || h.Root != root || !bytes.Equal(h.Record.Bytes(), own.Bytes()) {
			t.Errorf("%s: read again, the partner is back on the replaced key", name)
		}
	}
}

// A recovery key is replaced, and the new one too. A copy of the first change on a
// longer head, that no issuer kept, comes after the second in a record: a partner
// that holds the first change does not go back to the key that was replaced.
func TestACopyPutsNoReplacedKeyBackAtAPartner(t *testing.T) {
	t.Parallel()
	o, l := jointOrg(t)
	a, b := newKey(t), newKey(t)
	change := func(k ed25519.PrivateKey) *orglog.RecoveryKeys {
		return &orglog.RecoveryKeys{Crit: true, Recovery: []string{encoded(t, k.Public()), encoded(t, l.rec2.Public())},
			Cert: base64.StdEncoding.EncodeToString(o.recoveryCertOf(t, k, t0).Raw)}
	}
	check(t, l.log.Append(l.both(o.rootKey, l.rec2, orglog.OpRecoveryKeys, change(a)), t0))
	first, _ := l.log.Record()
	check(t, l.log.Append(l.both(o.rootKey, l.rec2, orglog.OpRecoveryKeys, change(b)), t0))
	own, _ := l.log.Record()
	stale := must(orglog.SignBoth(o.rootKey, l.rec2, orglog.Entry{Org: l.log.Org(), N: 50, Prev: strings.Repeat("a", 64), Op: orglog.OpRecoveryKeys, At: t0.Format(time.RFC3339)}, change(a)))
	bad := orglog.Record{Genesis: own.Genesis, Steps: [][]byte{own.Steps[1], stale}}
	if _, err := orglog.CheckRecord(bad); err != nil {
		t.Fatalf("setup: %v", err)
	}
	ps, pin := partners(t, t.TempDir()), Pin{Genesis: l.log.Org()}
	_, _, err := ps.Take(pin, first, t0)
	check(t, err)
	if _, _, err := ps.Take(pin, bad, t0); !errors.Is(err, ErrPartnerFork) {
		t.Errorf("the copy after the second change: %v, want %v", err, ErrPartnerFork)
	}
	h, moved, err := ps.Take(pin, own, t0)
	if err != nil || !moved || must(orglog.CheckRecord(*h.Record)).Recovery[0] != must(orglog.KeyID(b.Public())) {
		t.Errorf("the owner's own record after it: moved %v: %v", moved, err)
	}
	if _, moved, err := ps.Take(pin, bad, t0); err == nil || moved {
		t.Errorf("the copy after the second change, for a partner that holds both: moved %v: %v", moved, err)
	}
}

// A genesis id given out of band pins what is held: the copy that came with it
// does not take its place, nor its position.
func TestAPinKeepsTheCopyHeld(t *testing.T) {
	t.Parallel()
	genesis, high, own, _ := highCopy(t, 1000, true)
	first := orglog.Record{Genesis: genesis.Genesis, Steps: own.Steps[:1]}
	at := must(orglog.CheckRecord(first))
	ps := partners(t, t.TempDir())
	id := must(OrgIDOfKey(at.First))
	_, _, err := ps.Take(Pin{ID: id}, first, t0)
	check(t, err)
	h, _, err := ps.Take(Pin{Genesis: at.Org}, high, t0)
	check(t, err)
	if !h.Pinned || h.N != at.N || !bytes.Equal(h.Record.Bytes(), first.Bytes()) {
		t.Errorf("pinned %v at position %d, want %d and the record held", h.Pinned, h.N, at.N)
	}
	if _, moved, err := ps.Take(Pin{Genesis: at.Org}, own, t0); err != nil || !moved {
		t.Errorf("the owner's next change: moved %v: %v", moved, err)
	}
}

// A record that leaves out an earlier rotation and ends at the change held says
// nothing new, and is no older one.
func TestARecordWithoutAnEarlierChange(t *testing.T) {
	t.Parallel()
	o, l := jointOrg(t)
	for range 2 {
		k := rootKey(t)
		check(t, l.log.Append(l.both(l.rec, l.rec2, orglog.OpRotate, rotateTo(t, rootCert(t, o.orgID, k.Public(), o.rec, l.rec, t0))), t0))
	}
	full, _ := l.log.Record()
	ps, pin := partners(t, t.TempDir()), Pin{Genesis: l.log.Org()}
	_, _, err := ps.Take(pin, full, t0)
	check(t, err)
	part := full
	part.Steps = full.Steps[1:]
	if h, moved, err := ps.Take(pin, part, t0); err != nil || moved || len(h.Record.Steps) != 2 {
		t.Errorf("moved %v, %d changes held: %v", moved, len(h.Record.Steps), err)
	}
}

// A relay hands a partner the first copy of a recovery key's replacement in a
// record without a rotation that a later one made moot. The partner takes the
// organisation's own record after it, which has that rotation and the second
// copy, and each change since, a new root too. Before, it refused every later
// record of the organisation, whoever brought it.
func TestARecordWithoutAnEarlierChangeAndTheOtherCopy(t *testing.T) {
	t.Parallel()
	o, l := jointOrg(t)
	var root crypto.Signer
	rotate := func(rec crypto.Signer, recCert *x509.Certificate) []byte {
		k := rootKey(t)
		root = k
		return l.both(rec, l.rec2, orglog.OpRotate, rotateTo(t, rootCert(t, o.orgID, k.Public(), recCert, rec, t0)))
	}
	for range 2 {
		check(t, l.log.Append(rotate(l.rec, o.rec), t0))
	}
	next := newKey(t)
	change := func() []byte {
		return l.both(root, l.rec2, orglog.OpRecoveryKeys, &orglog.RecoveryKeys{Crit: true,
			Recovery: []string{encoded(t, next.Public()), encoded(t, l.rec2.Public())},
			Cert:     base64.StdEncoding.EncodeToString(o.recoveryCertOf(t, next, t0).Raw)})
	}
	first := change()
	l.sign(root, orglog.OpPersonAdd, orglog.PersonAdd{Email: "cy@acme.com"})
	check(t, l.log.Append(change(), t0))
	own, _ := l.log.Record()
	cut := orglog.Record{Genesis: own.Genesis, Rotate: own.Rotate, Steps: [][]byte{own.Steps[1], first}}
	ps, pin := partners(t, t.TempDir()), Pin{Genesis: l.log.Org()}
	_, _, err := ps.Take(pin, cut, t0)
	check(t, err)
	if _, _, err := ps.Take(pin, own, t0); err != nil {
		t.Errorf("the organisation's own record: %v", err)
	}
	check(t, l.log.Append(rotate(next, o.recoveryCertOf(t, next, t0)), t0))
	own, _ = l.log.Record()
	h, moved, err := ps.Take(pin, own, t0)
	if err != nil || !moved || h.Root != must(orglog.KeyID(root.Public())) {
		t.Errorf("the organisation's next root: moved %v: %v", moved, err)
	}
	if _, _, err := ps.Take(pin, cut, t0); !errors.Is(err, ErrPartnerReplay) {
		t.Errorf("the record without the new root after it: %v, want %v", err, ErrPartnerReplay)
	}
}
