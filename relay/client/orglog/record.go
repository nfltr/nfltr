// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// A rotation's record: what a machine of another organisation checks to
// follow an organisation's root (spec/partnerroot/PartnerRoot.tla Deliver,
// spec/proverif/partnerroot.pv). It is lines the log holds already: the
// genesis entry, which names the recovery keys, and the newest rotate
// entry, which a recovery key signed and which names the new root. Once an
// entry two keys sign is in the log (keys.go), it is every entry that
// changed a key, in order: the recovery keys change too, and a machine
// that holds some of them takes only a record that goes on from those
// (Goes; spec/rootheld/RecoveryKeys.tla Fix). Nothing else is signed for
// it. A machine of the organisation never checks it this way: it holds the
// whole log. Prior art: the root rotation and the rollback check of The
// Update Framework (specification 5.3).

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Record is a rotation's record as it travels (a relay's root mailbox, a
// session's head exchange, a file a person carries). Rotate is the newest
// rotate entry, nil for an organisation that never rotated. Steps is every
// rotate and recovery-keys entry, in order, once two keys signed one; a
// release from before reads Rotate beside it.
type Record struct {
	Genesis []byte   `json:"genesis"`
	Rotate  []byte   `json:"rotate,omitempty"`
	Steps   [][]byte `json:"steps,omitempty"`
}

// Root is the root a record names, checked (CheckRecord).
type Root struct {
	Org string // the genesis id
	// N is the position in the log of the newest key change the record
	// holds, which orders an organisation's records; 0: none, the genesis's
	// own keys.
	N        uint64
	Key      string           // the root's KeyID
	Pub      crypto.PublicKey // the root's key
	First    crypto.PublicKey // the genesis's root key: what an organisation id names
	At       string           // the newest entry's own time, its signer's clock
	Recovery []string         // the KeyIDs of the recovery keys now
	// Signers are the keys that signed the root's rotate entry (nil: the
	// root is the genesis's own); Joint: both recovery keys replace it.
	Signers []crypto.PublicKey
	Joint   bool
	// Cert is the root's certificate (DER), which the rotate entry two keys
	// sign carries; nil: the entry carries none.
	Cert []byte
}

// Certifies reports whether c is the root's certificate as the record says:
// the one its rotate entry carries, or, where that carries none, one a key
// that signed the entry signed.
func (r Root) Certifies(c *x509.Certificate) bool {
	if r.Cert != nil {
		return bytes.Equal(c.Raw, r.Cert)
	}
	return slices.ContainsFunc(r.Signers, func(k crypto.PublicKey) bool {
		return (&x509.Certificate{PublicKey: k}).CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
	})
}

// steps is the key changes r carries, in order.
func (r Record) steps() [][]byte {
	switch {
	case len(r.Steps) > 0:
		return r.Steps
	case len(r.Rotate) > 0:
		return [][]byte{r.Rotate}
	}
	return nil
}

// Bytes is r's lines, one after the other: whether two records differ.
func (r Record) Bytes() []byte {
	return slices.Concat(append([][]byte{r.Genesis, r.Rotate}, r.Steps...)...)
}

// recordState is the state of a record's keys after its genesis g.
func recordState(line []byte) (*State, *Entry, error) {
	g, err := Parse(line)
	if err != nil {
		return nil, nil, fmt.Errorf("the record's genesis entry: %w", err)
	}
	st := newState()
	if _, err := st.apply(g, "", 0, map[string]bool{}); err != nil {
		return nil, nil, fmt.Errorf("the record's genesis entry: %w", err)
	}
	return st, g, nil
}

// step checks e, a key change of the record of member log org, on s, and
// applies it: its own log's, after position n, signed by the keys that may
// (applyRotate, applyRecoveryKeys).
func (s *State) step(org string, n uint64, e *Entry) error {
	if !e.changesKey() {
		return fmt.Errorf("%w: the record's entry %d is a %s, not a change of a key", ErrEntry, e.N, e.Op)
	}
	if e.Org != org { // BIND:pr.rotgid
		return authErr(e, "the entry is of another member log than the record's genesis")
	}
	if e.N <= n {
		return authErr(e, "it does not come after entry %d", n)
	}
	apply := s.applyRotate
	if e.Op == OpRecoveryKeys {
		apply = s.applyRecoveryKeys
	}
	for _, k := range e.signers() {
		if s.keys[k] == nil || s.Removed[k] {
			return authErr(e, "signer %s is no key of the organisation: only a recovery key named in genesis or by a later %s entry rotates", short(k), OpRecoveryKeys)
		}
	}
	if err := e.Verify(s.keys[e.By]); err != nil {
		return err
	}
	if err := e.VerifyCosign(s.keys[e.co.Cosigner]); err != nil {
		return err
	}
	_, err := apply(e) // BIND:pr.recovery
	return err
}

// CheckRecord checks r alone, from no earlier state: its genesis entry is
// a genesis its own root key signed, and each key change it holds carries
// that genesis's id, comes after the one before it and is signed as the
// member log's rule says (one recovery key replaces the root only in an
// organisation made before two did, and before its first entry signed by
// two). The root a machine held before signs no part of a rotation
// (partnerroot.pv mutant rotate-by-root). What the caller still compares:
// the genesis id (or the organisation id) it was given, and what it holds
// (Goes).
func CheckRecord(r Record) (Root, error) {
	st, g, err := recordState(r.Genesis)
	if err != nil {
		return Root{}, err
	}
	out := Root{Org: g.ID(), First: st.keys[st.Root], At: g.At}
	// PACKED: nobody signs how a record is packed, so there is one way.
	if len(r.Steps) > 0 && !r.closed() {
		return Root{}, fmt.Errorf("%w: the record lists key changes, and two keys signed none of them", ErrEntry)
	}
	if len(r.Steps) == 0 && len(byTwo([][]byte{r.Rotate})) > 0 { // WHOLE: read by its position alone, one key's rotation would come after it
		return Root{}, fmt.Errorf("%w: two keys signed the record's rotate entry, and the record does not list the key changes", ErrEntry)
	}
	held := len(r.Rotate) == 0
	for _, line := range r.steps() {
		held = held || bytes.Equal(line, r.Rotate)
		e, err := Parse(line)
		if err != nil {
			return Root{}, fmt.Errorf("the record's key change: %w", err)
		}
		if err := st.step(out.Org, out.N, e); err != nil {
			return Root{}, fmt.Errorf("the record's key change: %w", err)
		}
		out.N, out.At = e.N, e.At
	}
	if !held {
		return Root{}, fmt.Errorf("%w: the record's rotate entry is none of its key changes", ErrEntry)
	}
	out.Key, out.Pub, out.Recovery, out.Joint = st.Root, st.keys[st.Root], slices.Clone(st.Recovery), st.Joint
	out.Cert = st.RootChange.Cert
	for _, k := range st.RootChange.By {
		out.Signers = append(out.Signers, st.keys[k])
	}
	return out, nil
}

// ErrKeyFork: two records of one member log that part at a change of a key.
var ErrKeyFork = errors.New("orglog: the two records part at a change of a key")

// Goes compares next with held, two records CheckRecord takes of one member
// log: over 0 when next goes on from held, 0 when it holds no more, under 0
// when it holds less, and ErrKeyFork when the two part. Where one recovery
// key alone made each rotation of both, the position decides, as in every
// release: such a record holds the newest rotation only. Of the others the
// entries two keys signed count: one record goes on from the other when it
// holds all of the other's, each or a copy in its place, or begins with them
// or their copies.
// (Each names the entry before it, so all of the log up to it, and a carrier may
// leave an earlier one out, or a rotation by one key: that is no fork.)
func Goes(held, next Record) (int, error) {
	a, b := held.steps(), next.steps()
	if len(held.Steps) == 0 && len(next.Steps) == 0 {
		return cmp.Compare(lastN(b), lastN(a)), nil
	}
	switch {
	case len(held.Steps) == 0: // a rotation by one key, or none
		if len(a) == 1 && !holdsLine(b, a[0]) {
			return 0, ErrKeyFork
		}
		return 1, nil
	case len(next.Steps) == 0:
		if len(b) == 1 && partsFrom(a, b[0]) {
			return 0, ErrKeyFork
		}
		return -1, nil
	}
	if oneHistory(a, b) {
		return cmp.Compare(len(b), len(a)), nil
	}
	a, b = byTwo(a), byTwo(b)
	less, more, short, long := a, b, held, next
	if len(a) > len(b) {
		less, more, short, long = b, a, next, held
	}
	was, is := short.places(), long.places()
	for _, l := range less {
		if !holdsLine(more, l) && !holdsChange(is, was[string(l)]) { // FIRST: what a machine took stands
			return 0, ErrKeyFork
		}
	}
	return cmp.Compare(len(b), len(a)), nil
}

// holdsLine reports whether steps hold line.
func holdsLine(steps [][]byte, line []byte) bool {
	return slices.ContainsFunc(steps, func(l []byte) bool { return bytes.Equal(l, line) })
}

// places is, by its line, what each replacement of a recovery key in r does in
// its place: the three keys in force before it, and those after. Two entries
// with the same are copies, also where one record leaves out a rotation that
// a later one made moot. A key that was replaced never comes back, so a copy
// after another change has another place.
func (r Record) places() map[string]string {
	st, g, err := recordState(r.Genesis)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	var n uint64
	for _, l := range r.steps() {
		e, err := Parse(l)
		if err != nil {
			return out
		}
		before := st.Root + " " + strings.Join(st.Recovery, " ")
		if st.step(g.ID(), n, e) != nil {
			return out
		}
		if n = e.N; e.Op == OpRecoveryKeys {
			out[string(l)] = before + "\n" + e.sameChange()
		}
	}
	return out
}

// holdsChange reports whether a record with places holds the change at place
// ("": a rotation, which has no copies).
func holdsChange(places map[string]string, place string) bool {
	return place != "" && slices.Contains(slices.Collect(maps.Values(places)), place)
}

// oneHistory reports whether the shorter of a and b is the beginning of the
// longer, change by change, each the same or another copy of it. The place
// counts: a carrier has no entries between them to show, and a copy at a later
// place would put a key back that was replaced after it.
func oneHistory(a, b [][]byte) bool {
	for i := range min(len(a), len(b)) {
		s, err := Parse(a[i])
		if err != nil {
			return false
		}
		if t, err := Parse(b[i]); err != nil || s.sameChange() != t.sameChange() {
			return false
		}
	}
	return true
}

// byTwo is the entries of steps that two keys signed.
func byTwo(steps [][]byte) (out [][]byte) {
	for _, l := range steps {
		if e, err := Parse(l); err == nil && e.V == 2 {
			out = append(out, l)
		}
	}
	return out
}

// partsFrom reports whether the rotation line, which one key made, is not
// of the log steps are of: it is none of them, and at or after the first
// that two keys signed, or in the place of another.
func partsFrom(steps [][]byte, line []byte) bool {
	n, first := lastN([][]byte{line}), lastN(byTwo(steps)[:1])
	return !holdsLine(steps, line) &&
		(n >= first || slices.ContainsFunc(steps, func(l []byte) bool { return lastN([][]byte{l}) == n }))
}

// lastN is the position of the last of lines; 0: none.
func lastN(lines [][]byte) uint64 {
	if len(lines) == 0 {
		return 0
	}
	e, err := Parse(lines[len(lines)-1])
	if err != nil {
		return 0
	}
	return e.N
}

// RecordOf is the record among lines for the member log with genesis id
// org: its genesis entry and the key changes that CheckRecord takes, in the
// order of lines (a line that is no entry, another log's, or a change its
// signers may not make is passed over). Where one key made them all, the
// one at the highest position. ok false: lines hold no genesis of org.
func RecordOf(org string, lines [][]byte) (r Record, root Root, ok bool) {
	for _, l := range lines {
		if e, err := Parse(l); err == nil && e.Op == OpGenesis && e.ID() == org {
			r.Genesis = l
			break
		}
	}
	if r.Genesis == nil {
		return Record{}, Root{}, false
	}
	root, err := CheckRecord(r)
	if err != nil {
		return Record{}, Root{}, false
	}
	st, _, _ := recordState(r.Genesis)
	var n uint64
	joint := r
	for _, l := range lines {
		e, err := Parse(l)
		if err != nil || !e.changesKey() {
			continue
		}
		if e.N > n && st.step(org, n, e) == nil {
			joint.add(e)
			n = e.N
		}
		if e.V != 1 || e.N <= root.N {
			continue
		}
		if at, err := CheckRecord(Record{Genesis: r.Genesis, Rotate: l}); err == nil {
			r.Rotate, root = l, at
		}
	}
	if joint.closed() {
		if at, err := CheckRecord(joint); err == nil {
			return joint, at, true
		}
	}
	return r, root, true
}

// add puts the key change e at the end of r.
func (r *Record) add(e *Entry) {
	r.Steps = append(r.Steps, e.Line())
	if e.Op == OpRotate {
		r.Rotate = e.Line()
	}
}

// closed reports whether two keys signed a key change of r: r keeps its
// Steps then. Without one the newest rotation is all, as in every release.
func (r *Record) closed() bool {
	return slices.ContainsFunc(r.Steps, func(l []byte) bool { e, err := Parse(l); return err == nil && e.V == 2 })
}

// Record is the record of the log's chain (RecordOf); ok false for a log
// with no genesis yet.
func (l *Log) Record() (Record, bool) {
	var r Record
	for _, e := range l.result().chain {
		switch {
		case e.Op == OpGenesis:
			r.Genesis = e.Line()
		case e.changesKey():
			r.add(e)
		}
	}
	if !r.closed() {
		r.Steps = nil
	}
	return r, r.Genesis != nil
}
