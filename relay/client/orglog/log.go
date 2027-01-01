// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"time"
)

var (
	// ErrStale: Append on another head than the log's (the sequencer's
	// compare-and-set; the signer catches up and re-signs).
	ErrStale = errors.New("orglog: not on the log's head")
	// ErrExpired: a join or redeem past its key's expiry (Append only).
	ErrExpired = errors.New("orglog: the one-shot key expired")
	// ErrOrg: an entry of another organisation.
	ErrOrg = errors.New("orglog: another organisation's entry")
	// ErrFork: the log holds a valid entry that competes with an entry of
	// its chain (two entries on one parent). The competing entry is
	// refused: it is never chosen (Forks names each).
	ErrFork = errors.New("orglog: a competing entry is refused")
	// ErrSigner: a line signed by a key no entry the log holds binds. It
	// is not kept; its signer's entry, handed first, lets it in.
	ErrSigner = errors.New("orglog: signed by a key the log does not hold")
)

// Log is one holder's copy: every well-formed entry it received, on any
// branch, in any order, and which of them the sequencer's channel handed
// it, in their order of arrival (Merge; a peer's are Hold's). Its chain is
// the one the sequencer names (MemberLog.tla ChainOf): from genesis, at
// each entry its valid child that arrived first, the chain of a checkpoint
// it took before every other (Anchor), and the way to a key change that
// stands before both (standing). No rank of signer or entry id
// chooses between two branches: a competing entry that comes later is
// refused (Forks), and a peer's entry is held, never chosen. The removals
// of every branch count.
type Log struct {
	org      string
	entries  map[string]*Entry
	verified map[string]bool
	keys     map[string]crypto.PublicKey // every key an entry held binds, by its id
	order    []string                    // the sequenced entries' ids, in the order the chain takes them
	seq      map[string]bool             // the ids in order
	early    map[string][]string         // parent -> the sequencer's entries on it that came before it did (take)
	res      *result
	named    *Checkpoint // the last one that named the chain (Anchor); nil: none did
	scratch  bool        // Append's trial copy: not traced
	trust    string      // TrustRoot's key id; "": the log's own root
}

type result struct {
	chain []*Entry
	state *State
	valid map[string]bool
	// passed: the entries valid on their own branch that a revocation on
	// another one refuses, or that need an entry refused so (State.passOver).
	passed map[string]bool
	// alone: of those, the ones a revocation of their signer alone refuses.
	alone   map[string]bool
	revoked map[string][]string // signer -> the ids of its revocations
	// oldRemoves: the valid removals that count on their own chain only
	// (State.oldRemoves).
	oldRemoves map[string]bool
	// memberRemoves: each valid removal by a machine that is no admin's -> the
	// entry that added the machine it removes, on its own branch (counts).
	memberRemoves map[string]string
	stands        []*Entry          // the key changes that stand (Log.standing), on one chain
	kept          map[string]bool   // the way to the last of them, and it
	made          map[string]*Entry // a key id -> the change that stands which made that key the root or a recovery key
	history       map[string]string // a key change valid on its own branch -> the key changes up to it (history)
	force         map[string]bool   // the histories of the key changes that stand (Log.inForce)
	stop          *Entry            // the entry the chain stops at (Log.Stopped)
}

// New is an empty log of the organisation whose genesis id is org (an
// invite and an add code carry it: the log is pinned by it, never by
// what a relay serves).
func New(org string) *Log {
	return &Log{org: org, entries: map[string]*Entry{}, verified: map[string]bool{}, keys: map[string]crypto.PublicKey{}, seq: map[string]bool{}, early: map[string][]string{}}
}

// Merge adds entries the sequencer's channel handed this holder (the
// issuer's mailbox, an enrolment's answer, the sequencer's own append,
// the holder's own file), in any order: the chain grows by them in the
// order they arrive. A line that does not parse, or is another
// organisation's, is refused (the others are added), and so is one whose
// signature does not verify or whose signer no held entry binds (ErrSigner):
// a line is kept only once its signature is checked, so a copy of an entry
// with another signature never stands where the entry would (an entry's
// id does not cover its signature). An entry with a good signature that is
// not valid is held and admits nothing. One whose prefix the sequencer's
// channel has not handed yet is held as a peer's is, and takes its place in
// the order when its prefix is here: after everything that came before that
// (so a line shown without its prefix, to be completed later, never goes
// before a key change taken since). A
// critical entry of a kind this release does not know is refused with
// ErrNewer and held: the chain stops there (Stopped), so nothing beside it
// is taken in its place.
func (l *Log) Merge(lines ...[]byte) error { return l.add(lines, nil) }

// Hold adds entries a session peer handed this holder (a head exchange):
// each is held, so a valid removal on it denies, and never chosen for the
// chain until the sequencer's channel hands it too (Merge) or a
// checkpoint names it (Anchor). Errors as Merge's.
func (l *Log) Hold(lines ...[]byte) error { return l.add(nil, lines) }

// MergeFile adds the lines of a holder's file (File): the sequenced ones as
// Merge, the peers' as Hold. The two go together: a sequenced line may be
// signed by a key only a peer's line binds.
func (l *Log) MergeFile(b []byte) error { return l.add(SplitFile(b)) }

func (l *Log) add(sequenced, peers [][]byte) error {
	var errs []error
	type handed struct {
		*Entry
		sequenced bool
	}
	var es []handed
	for i, line := range slices.Concat(sequenced, peers) {
		e, err := parse(line)
		if err != nil {
			errs = append(errs, err)
		}
		if e == nil {
			continue
		}
		if e.Org != l.org && !(e.Op == OpGenesis && e.id == l.org) {
			errs = append(errs, fmt.Errorf("%w: entry %d is %q's", ErrOrg, e.N, e.Org))
			continue
		}
		es = append(es, handed{e, i < len(sequenced)})
	}
	// A line whose signer's entry comes later in the same call waits for
	// it: the lines are taken in passes until one takes none.
	for took := true; took && len(es) > 0; {
		took = false
		var wait []handed
		for _, e := range es {
			switch err := l.take(e.sequenced, e.Entry); {
			case err == nil:
				took = true
			case errors.Is(err, ErrSigner):
				wait = append(wait, e)
			default:
				errs = append(errs, err)
			}
		}
		es = wait
	}
	for _, e := range es {
		errs = append(errs, fmt.Errorf("%w: entry %d %s, by %s", ErrSigner, e.N, short(e.id), short(e.By)))
	}
	return errors.Join(errs...)
}

// take keeps e once its signature verifies under the key its signer's id
// names, which an entry held binds (the genesis binds its own).
func (l *Log) take(sequenced bool, e *Entry) error {
	sequenced = sequenced || e.id == l.org // the organisation's id names it: whoever hands it
	held := l.entries[e.id]
	if held != nil && (!sequenced || l.seq[e.id] || slices.Contains(l.early[e.Prev], e.id)) {
		return nil
	}
	if held == nil {
		pub, ok := l.keys[e.By]
		if !ok && e.Op == OpGenesis {
			pub, ok = boundKeys(e)[e.By]
		}
		if !ok {
			return ErrSigner
		}
		if err := e.Verify(pub); err != nil { // BIND: a line is kept only when its signature verifies
			return fmt.Errorf("entry %d %s: %w", e.N, short(e.id), err)
		}
		if co := e.co.Cosigner; co != "" {
			if l.keys[co] == nil {
				return ErrSigner
			}
			if err := e.VerifyCosign(l.keys[co]); err != nil { // BOTH: and only when both do
				return fmt.Errorf("entry %d %s: %w", e.N, short(e.id), err)
			}
		}
		l.entries[e.id] = e
		l.verified[e.id] = true
		for id, pub := range boundKeys(e) {
			l.keys[id] = pub
		}
	} else {
		e = held
	}
	l.res = nil
	if sequenced {
		if l.seq[e.Prev] || e.id == l.org { // PLACE: an entry without its prefix has no place yet
			l.place(e)
			return nil
		}
		l.early[e.Prev] = append(l.early[e.Prev], e.id)
	}
	if held == nil && !l.scratch {
		trace(l, "hold", e)
	}
	return nil
}

// place puts e, whose prefix is in the order, at the order's end, and after
// it the entries that waited for it.
func (l *Log) place(e *Entry) {
	l.seq[e.id] = true
	l.order = append(l.order, e.id)
	l.res = nil
	if !l.scratch {
		trace(l, "merge", e)
	}
	l.placeOn(e.id)
}

// placeOn gives the entries that waited for the entry id their places, in
// the order they came.
func (l *Log) placeOn(id string) {
	wait := l.early[id]
	delete(l.early, id)
	for _, c := range wait {
		if !l.seq[c] {
			l.place(l.entries[c])
		}
	}
}

// boundKeys is every public key e's body carries, at any depth (a pair's
// is in its act), by its id: the keys a later line may be signed by. An id
// is its key's hash, so the pair needs no authority; whether the key may
// sign is the state's rule (apply).
func boundKeys(e *Entry) map[string]crypto.PublicKey {
	out := map[string]crypto.PublicKey{}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			if pub, id, err := decodeKey(v); err == nil {
				out[id] = pub
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	var body any
	if json.Unmarshal(e.Body, &body) == nil {
		walk(body)
	}
	return out
}

// Anchor makes the chain the checkpoint c names this log's: c must be one
// the log supports (CheckCheckpoint), and its head's chain is taken before
// every entry that arrived (MemberLog.tla Promote), so the log's chain
// extends c's head whatever was handed to it before, and whoever signed
// it: the root's and an admin's entries win a fork only through a
// checkpoint. A holder calls it with the newest valid checkpoint it takes.
func (l *Log) Anchor(c *Checkpoint) error {
	if err := l.CheckCheckpoint(c); err != nil {
		return err
	}
	var chain []string
	on := map[string]bool{}
	for e := l.entries[c.Head]; e != nil; e = l.entries[e.Prev] {
		chain = append(chain, e.id)
		on[e.id] = true
	}
	slices.Reverse(chain)
	if stands := l.result().stands; len(stands) > 0 && !on[stands[len(stands)-1].id] {
		// FIRSTSTANDS: the chain holds a copy of the last key change that stands,
		// not that one, whose way stays first in the order.
		var way []string
		for e := stands[len(stands)-1]; e != nil; e = l.entries[e.Prev] {
			way = append(way, e.id)
		}
		slices.Reverse(way)
		chain = append(way, slices.DeleteFunc(chain, func(id string) bool { return slices.Contains(way, id) })...)
		for _, id := range way {
			on[id] = true
		}
	}
	l.named, l.res = c, nil
	if len(l.order) >= len(chain) && slices.Equal(l.order[:len(chain)], chain) {
		return nil
	}
	for _, id := range l.order {
		if !on[id] {
			chain = append(chain, id)
		}
	}
	l.order = chain
	for id := range on {
		l.seq[id] = true
	}
	l.res = nil
	if !l.scratch {
		trace(l, "anchor", l.entries[c.Head])
	}
	for _, id := range slices.Clone(l.order) {
		l.placeOn(id)
	}
	return nil
}

// Fork is a valid entry the log holds and refuses: it claims the position
// N of the chain's entry Adopted, on the same parent.
type Fork struct {
	N       uint64
	Adopted string // the chain's entry there (its id)
	Refused string // the competing entry's id
	Op      string // the competing entry's op
	By      string // and its signer's KeyID
}

// Forks are the competing entries the log refuses, by position then id:
// every valid entry held on a parent of the chain that is not the chain's
// own there. Each is a sign of a signer that signed twice on one head or
// on an old one (or of a sequencer that sequenced two chains): never
// chosen, unless a checkpoint names its branch (Anchor).
func (l *Log) Forks() []Fork {
	res := l.result()
	var out []Fork
	for _, e := range l.sorted() {
		if e.N < 2 || e.N > uint64(len(res.chain)) || !res.valid[e.id] {
			continue
		}
		if on := res.chain[e.N-1]; on != e && res.chain[e.N-2].id == e.Prev {
			out = append(out, Fork{N: e.N, Adopted: on.id, Refused: e.id, Op: e.Op, By: e.By})
		}
	}
	return out
}

// Append is the sequencer's step (the issuer's compare-and-set): line
// must extend the head, be valid there and be dated no more than
// MaxEntryAhead after now, and a join or redeem must come before its key's
// expiry by now. A stale entry is refused with
// ErrStale and the head; nothing changes on an error.
func (l *Log) Append(line []byte, now time.Time) error {
	e, err := Parse(line)
	if err != nil {
		return err
	}
	if e.passed { // READONLY: a sequencer carries on only what it knows
		return fmt.Errorf("%w: entry %d is of the kind %q: %w", ErrAuthority, e.N, e.Op, ErrNewer)
	}
	head, n := l.Head()
	if head == "" {
		head = ZeroID
	}
	if e.Prev != head || e.N != n+1 {
		return fmt.Errorf("%w: the head is %d %s", ErrStale, n, head)
	}
	if e.Op == OpJoin || e.Op == OpRedeem {
		if o := l.result().state.oneShots[e.By]; o != nil && !now.Before(o.expires) {
			return fmt.Errorf("%w: at %s", ErrExpired, o.expires.Format(time.RFC3339))
		}
	}
	if err := checkAhead(e, now); err != nil {
		return err
	}
	if e.Op == OpJoin { // as a redeem below
		st := l.result().state
		if o := st.oneShots[e.By]; o != nil && o.op == OpInvite {
			if err := st.stoppedInvite(o); err != nil {
				return fmt.Errorf("%w: join entry %d: %w", ErrAuthority, e.N, err)
			}
		}
	}
	if e.Op == OpRedeem { // a cancel or a maker's removal held on any branch stops the code (CodeScope.tla NoUseAfterStop)
		st := l.result().state
		if o := st.oneShots[e.By]; o != nil && o.op == OpCode {
			if err := st.stopped(o); err != nil {
				return fmt.Errorf("%w: redeem entry %d: %w", ErrAuthority, e.N, err)
			}
		}
	}
	if e.old { // READONLY: OLD ENTRIES are read, the sequencer appends no such code
		return fmt.Errorf("%w: code entry %d names no machine names: an older nfltr made it; update nfltr on that machine, then run nfltr machines add again", ErrAuthority, e.N)
	}
	if e.Op == OpMachineRemove { // READONLY: nor a removal only the old rule takes
		var b MachineRemove
		if err := e.decode(&b); err != nil {
			return err
		}
		st := l.result().state
		if m, ok := st.Machines[b.Key]; ok { // no machine: the merge below says so
			if why := st.checkRemove(e.By, m); why != "" {
				return authErr(e, "%s", why)
			}
		}
	}
	if e.Op == OpCode || e.Op == OpInvite {
		if err := checkCodeLife(e, now); err != nil {
			return err
		}
	}
	if e.Op == OpPair {
		if err := checkPairExp(e, now); err != nil {
			return err
		}
	}
	c := l.copyLog()
	if err := c.Merge(line); err != nil {
		if errors.Is(err, ErrSigner) {
			return fmt.Errorf("%w: entry %d: signer %s is no key of the log", ErrAuthority, e.N, short(e.By))
		}
		return err
	}
	if h, _ := c.Head(); h != e.id { // the chain ends at no entry that is passed over (result, LAST)
		return fmt.Errorf("%w: entry %d is not valid on the head: %w", ErrAuthority, e.N, c.why(e))
	}
	*l = *c
	l.scratch = false
	trace(l, "append", e)
	return nil
}

func (l *Log) copyLog() *Log {
	c := New(l.org)
	c.scratch, c.trust, c.named = true, l.trust, l.named
	for k, v := range l.entries {
		c.entries[k] = v
	}
	for k, v := range l.verified {
		c.verified[k] = v
	}
	for k, v := range l.keys {
		c.keys[k] = v
	}
	c.order = slices.Clone(l.order)
	for k := range l.seq {
		c.seq[k] = true
	}
	for k, v := range l.early {
		c.early[k] = slices.Clone(v)
	}
	return c
}

// why is the reason e is not valid on its parent's state.
func (l *Log) why(e *Entry) error {
	st, parent, n := newState(), "", uint64(0)
	for _, c := range l.result().chain {
		if c.id == e.Prev {
			st, parent, n = l.stateAt(c), c.id, c.N
			break
		}
	}
	_, err := st.apply(e, parent, n, l.verified)
	if err == nil {
		err = errors.New("a revoked signer, outside its revocation's prefix")
	}
	return err
}

// stateAt is the state after chain entry c.
func (l *Log) stateAt(c *Entry) *State {
	st, parent, n := newState(), "", uint64(0)
	for _, e := range l.result().chain {
		l.step(st, e, parent, n)
		parent, n = e.id, e.N
		if e == c {
			break
		}
	}
	return st
}

// step takes e, valid or passed over, into st, its parent's state.
func (l *Log) step(st *State, e *Entry, parent string, n uint64) {
	if l.res.passed[e.id] {
		st.passOver(e)
		return
	}
	if _, err := st.apply(e, parent, n, l.verified); err != nil {
		if !st.removesAny(e) {
			panic("orglog: valid entry invalid on its branch: " + err.Error())
		}
		st.takeHere(e)
	}
}

// Head is the id and n of the chosen chain's last entry ("" and 0 for a
// log without its genesis).
func (l *Log) Head() (string, uint64) {
	ch := l.result().chain
	if len(ch) == 0 {
		return "", 0
	}
	h := ch[len(ch)-1]
	return h.id, h.N
}

// Chain is the chosen chain's lines, genesis first.
func (l *Log) Chain() [][]byte {
	var out [][]byte
	for _, e := range l.result().chain {
		out = append(out, e.Line())
	}
	return out
}

// Lines is every entry held (a holder sends them all: an off-chain
// removal denies at every verifier): the sequenced ones in the order the
// chain takes them (Sequenced), then the peers' by n then id (Peers).
func (l *Log) Lines() [][]byte { return append(l.Sequenced(), l.Peers()...) }

// Sequenced is the entries the sequencer's channel handed this log or a
// checkpoint named, in the order its chain takes them, and after them those
// whose prefix it has not handed yet: merged again in that order (Merge),
// they give the same chain.
func (l *Log) Sequenced() [][]byte {
	var out [][]byte
	for _, id := range l.order {
		out = append(out, l.entries[id].Line())
	}
	for _, p := range slices.Sorted(maps.Keys(l.early)) {
		for _, id := range l.early[p] {
			out = append(out, l.entries[id].Line())
		}
	}
	return out
}

// Peers is the entries only session peers handed this log (Hold), by n
// then id.
func (l *Log) Peers() [][]byte {
	var out [][]byte
	for _, e := range l.sorted() {
		if !l.seq[e.id] && !slices.Contains(l.early[e.Prev], e.id) {
			out = append(out, e.Line())
		}
	}
	return out
}

// PeersMark is the line that separates, in a holder's file of its log, the
// sequenced entries before it from the peers' after it (File, SplitFile).
// It is no entry (Parse refuses it).
const PeersMark = `{"peers":true}`

// File is the log as a holder keeps it: Sequenced, one entry a line, then,
// when it holds peers' entries, PeersMark and Peers.
func (l *Log) File() []byte {
	lines := l.Sequenced()
	if p := l.Peers(); len(p) > 0 {
		lines = append(append(lines, []byte(PeersMark)), p...)
	}
	return append(bytes.Join(lines, []byte("\n")), '\n')
}

// SplitFile is the lines of a holder's file (File): the sequenced ones,
// for Merge in their order, and the peers', for Hold.
func SplitFile(b []byte) (sequenced, peers [][]byte) {
	lines := bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
	if i := slices.IndexFunc(lines, func(l []byte) bool { return string(l) == PeersMark }); i >= 0 {
		return lines[:i], lines[i+1:]
	}
	return lines, nil
}

// Valid reports whether the entry with id is valid in this log. One the chain
// passes over is not.
func (l *Log) Valid(id string) bool { return l.result().valid[id] }

// State is what the log admits (a copy): nothing, an empty State, while
// the root its holder trusts is no root of its chain (TrustRoot).
func (l *Log) State() *State {
	st := l.result().state
	if !l.trusts(st) {
		return newState()
	}
	return st.clone()
}

// HeldStates is the state at the end of each branch of valid entries held,
// the peers' entries (Hold) included, less every valid removal: what the
// log may admit once the sequencer's channel or a checkpoint brings those
// entries, whatever root the holder trusts (TrustRoot). It admits no one:
// State does.
func (l *Log) HeldStates() iter.Seq[*State] {
	return func(yield func(*State) bool) {
		res := l.result()
		extended := map[string]bool{}
		for id, valid := range res.valid {
			if p := l.entries[id]; valid {
				for p = l.entries[p.Prev]; p != nil && res.passed[p.id]; p = l.entries[p.Prev] {
				}
				if p != nil {
					extended[p.id] = true
				}
			}
		}
		for _, e := range l.sorted() {
			if !res.valid[e.id] || extended[e.id] {
				continue
			}
			st := l.stateOn(e)
			l.removeEverywhere(st, res)
			if !yield(st) {
				return
			}
		}
	}
}

// TrustRoot ties the log to the root its holder trusts for certificate
// chains, by its KeyID: a rotation reaches a holder as the new root's
// certificate and as the log's rotate entry, apart, and a relay may
// withhold the entry. While root is no root of a chain (its genesis's, or
// one a rotate on it names), that chain is the old root's to sign: State
// is empty and CheckCheckpoint refuses a checkpoint of it. A chain ahead
// of the certificate (it holds a rotate past root) is used: the old root
// signs nothing after the rotate. "" unties it. Entries are held and
// sequenced as before; a checkpoint the new root signed names the chain
// with the rotate (Anchor).
func (l *Log) TrustRoot(root string) { l.trust = root }

// trusts reports whether st, a chain's state, is one the holder's root
// stands behind.
func (l *Log) trusts(st *State) bool {
	return l.trust == "" || st.roots[l.trust] // TIED: a chain is used only when the trusted root is a root of it
}

// Org is the genesis id the log is pinned by (New).
func (l *Log) Org() string { return l.org }

func (l *Log) sorted() []*Entry {
	es := make([]*Entry, 0, len(l.entries))
	for _, e := range l.entries {
		es = append(es, e)
	}
	slices.SortFunc(es, func(a, b *Entry) int {
		if a.N != b.N {
			if a.N < b.N {
				return -1
			}
			return 1
		}
		return compare(a.id, b.id)
	})
	return es
}

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// result computes, from the entries held:
//  1. each entry's validity on its own branch, ignoring the other
//     branches, the key changes that stand (standing) and the revocations
//     the entries make (undelegate, rotate, a recovery key's replacement, a
//     removal by the root or an admin);
//  2. validity again, now refusing an entry of a revoked signer unless it
//     lies in the prefix of each revocation of it (MemberLog.tla
//     NotRevoked: a stolen key's fork behind its undelegation is refused).
//     What the last key change that stands is signed on stays valid. A
//     refused entry that was valid in 1 is passed over: those after it are
//     checked without it, and it adds nothing (State.passOver). Where it ended its
//     branch, the root's own removal after it counted for nothing, and no
//     checkpoint after it was taken;
//  3. the chain: from genesis, the way to the last key change that stands,
//     then the way to the head a checkpoint named, then at each entry its
//     valid child first in order (the sequenced entries as they arrived, a
//     checkpoint's chain before them), and one passed over only where no valid
//     one is and it alone is on the way to one; an entry not in order is never
//     chosen, and a critical one this release does not know ends the chain
//     (Stopped);
//  4. the state: the chain's, less every valid removal on any branch (a
//     member's only where it counts: counts), and less what an entry passed
//     over took away, on the chain a checkpoint names alone: its signer
//     counted it, and that signer's word is good (supports).
//
// Where the log holds copies of the last key change that stands, all this is
// done with each of them as the one that stands, and the state admits what
// every one of them does: which copy came first decides nothing
// (CopyOrder.tla OneAnswer). Everything but the state is that of the first.
func (l *Log) result() *result {
	if l.res != nil {
		return l.res
	}
	res := l.resultWith(nil)
	if n := len(res.stands); n > 0 {
		for _, e := range l.sorted() {
			if e != res.stands[n-1] && e.changesKey() && res.history[e.id] == res.history[res.stands[n-1].id] { // EVERYCOPY
				res.state.only(l.resultWith(e).state)
			}
		}
	}
	l.res = res
	return res
}

// resultWith is result with the copy as the last key change that stands; nil:
// the one that came first.
func (l *Log) resultWith(copy *Entry) *result {
	children := map[string][]*Entry{}
	for _, e := range l.sorted() {
		children[e.Prev] = append(children[e.Prev], e)
	}
	next := map[string][]*Entry{} // the sequenced children, first arrived first
	for _, id := range l.order {
		e := l.entries[id]
		next[e.Prev] = append(next[e.Prev], e)
	}
	var genesis *Entry
	for _, e := range children[ZeroID] {
		if e.id == l.org {
			genesis = e
		}
	}
	revoked := map[string][]string{} // signer -> the revocations' ids
	res := &result{state: newState(), valid: map[string]bool{}, passed: map[string]bool{}, alone: map[string]bool{}, revoked: revoked, oldRemoves: map[string]bool{}, memberRemoves: map[string]string{}, kept: map[string]bool{}, made: map[string]*Entry{}, history: map[string]string{}, force: map[string]bool{}}
	l.res = res
	if genesis == nil {
		return res
	}
	void := map[string]bool{}      // the key changes beside one that stands
	stops := map[string]bool{}     // the entries that stop a chain
	by := map[string][]string{}    // an entry -> the signers it revokes
	stood := map[string][]string{} // signer -> its revocations by the key changes that stand
	// walk is 1, and with what it gave (own) 2.
	walk := func(own map[string]*State) map[string]*State {
		final := own != nil
		valid := map[string]*State{} // id -> the state after it
		var visit func(e *Entry, st *State, parent string, n uint64)
		visit = func(e *Entry, st *State, parent string, n uint64) {
			if void[e.id] {
				return
			}
			if final && own[e.id] == nil && !e.newer { // OWNFIRST: what a holder without the revocation refuses, nobody takes
				return
			}
			refused := final && !res.kept[e.id] && !l.inForce(res, e) && !l.notRevoked(e, revoked) // AGAIN: a copy of what stands says nothing new
			var revs []revocation
			var err error
			if !refused {
				revs, err = st.apply(e, parent, n, l.verified)
			}
			switch {
			case errors.Is(err, errStop):
				stops[e.id] = true
				return
			case err != nil && !refused && final && st.removesAny(e): // ANYWHERE: only what it removes was passed over
				st.takeHere(e)
			case final && own[e.id] != nil && (refused || err != nil): // PASSED OVER: it ends no branch
				res.passed[e.id] = true
				if refused {
					_, err := st.clone().apply(e, parent, n, l.verified)
					res.alone[e.id] = err == nil
				}
				st.passOver(e)
			case refused || err != nil:
				return
			}
			if !final && err == nil && e.changesKey() {
				res.history[e.id] = st.history
			}
			if !final && l.notRevoked(e, stood) { // VOID: what a replaced key signs revokes nobody
				by[e.id] = nil
				for _, r := range revs {
					if l.otherRole(res, e, r.signer) {
						continue
					}
					revoked[r.signer] = append(revoked[r.signer], r.at)
					by[e.id] = append(by[e.id], r.signer)
				}
			}
			if !res.passed[e.id] && st.oldRemoves[e.id] {
				res.oldRemoves[e.id] = true
			}
			if added, ok := st.memberRemoves[e.id]; ok {
				res.memberRemoves[e.id] = added
			}
			valid[e.id] = st
			kids := children[e.id]
			for i, c := range kids {
				cs := st
				if i < len(kids)-1 {
					cs = st.clone()
				}
				visit(c, cs, e.id, e.N)
			}
		}
		visit(genesis, newState(), "", 0)
		return valid
	}
	if slices.ContainsFunc(l.order, func(id string) bool { return l.entries[id].changesKey() }) {
		// The key changes that stand come first: what a key they replaced
		// signed beside them revokes nobody, and a change beside them is void.
		own := walk(nil)
		l.standing(own, res)
		if copy != nil {
			l.stand(res, copy)
		}
		for _, k := range res.stands {
			for _, signer := range by[k.id] {
				stood[signer] = append(stood[signer], k.id)
			}
		}
		for id := range own {
			e := l.entries[id]
			void[id] = e.changesKey() && !l.inForce(res, e) && l.besideStanding(res, e)
		}
		clear(revoked)
	}
	own := walk(nil)
	// The states are per entry; walk clones only at forks, so a state
	// held for an entry with children is its last child's afterwards: the
	// chain and its state are computed again below.
	clear(stops)
	for id := range walk(own) {
		res.valid[id] = !res.passed[id]
	}
	if !res.valid[genesis.id] {
		return res
	}
	way := res.kept            // the chain's, before any other
	named := map[string]bool{} // the way to the head a checkpoint named, and it
	if l.named != nil {
		if _, err := l.supports(l.named); err == nil { // STILLGOOD: not once its signer is revoked
			for e := l.entries[l.named.Head]; e != nil; e = l.entries[e.Prev] {
				named[e.id] = true
			}
			if n := len(res.stands); n > 0 && !named[res.stands[n-1].id] && !res.kept[l.named.Head] { // ONCOPY: it goes on from a copy of the change that stands
				way = named
			}
		}
	}
	leads := map[string]bool{} // the passed-over entries on the way to a valid one
	for _, id := range l.order {
		if res.valid[id] {
			for p := l.entries[l.entries[id].Prev]; p != nil && res.passed[p.id] && !leads[p.id]; p = l.entries[p.Prev] {
				leads[p.id] = true
			}
		}
	}
	st, parent, n := newState(), "", uint64(0)
	for e := genesis; e != nil; {
		l.step(st, e, parent, n)
		res.chain = append(res.chain, e)
		parent, n = e.id, e.N
		var first, last *Entry
		ways := 0
		if i := slices.IndexFunc(next[e.id], func(c *Entry) bool { return way[c.id] }); i >= 0 { // ONCHAIN: a key change that stands is in force, whatever came before it
			e = next[e.id][i]
			continue
		}
		for _, c := range next[e.id] {
			if stops[c.id] { // UNKNOWN: nothing beside it is taken in its place
				first, res.stop = nil, c
				break
			}
			if res.valid[c.id] || res.passed[c.id] && named[c.id] { // NAMED: a checkpoint's signer held what is after it
				first = c
				break
			}
			if leads[c.id] { // LAST: only where no valid one is, and on the way to one
				last, ways = c, ways+1
			}
		}
		if first == nil && ways == 1 && res.stop == nil { // ONEWAY: of two, only a checkpoint tells
			first = last
		}
		e = first
	}
	l.removeEverywhere(st, res)
	for _, e := range res.chain {
		if res.passed[e.id] && named[e.id] { // NAMEDAWAY: the checkpoint's signer counted it
			st.takeHere(e)
		}
	}
	st.oneName()
	res.state = st
	return res
}

// counts reports whether e, a valid removal of the machine with id key on
// any branch, counts on st, a chain's state (MemberLog.tla Counts). The
// root's and an admin's always do: they may remove any machine. A member
// removes the machines of its own person only, and on an old branch it can
// add any key it knows as one of them. So its removal counts where
//
//   - the key is its own, or was added by itself or by a code it made;
//   - the key was added on the chain by the entry the removal was made
//     against, or by the same signer's again on another head. The key of a
//     code or an invite is no signer of anybody's: who was shown it can add
//     any key with it on an old head. For another addition by it the signer
//     has to be a machine of the chain that may remove this one there (on: the
//     chain's machines, before any removal off it).
//
// A key somebody else added is not the member's to shut out. What else the
// chain says of the signer or its code (cancelled, spent, no power) voids
// nothing: a removed machine can bring that about on an old head, or a relay by
// an entry signed twice, and would come back (counts_test.go).
func (l *Log) counts(st *State, res *result, on map[string]Machine, e *Entry, key string) bool {
	added, member := res.memberRemoves[e.id]
	if !member {
		return true
	}
	m, ok := on[key]
	if !ok {
		return false
	}
	by := l.entries[m.Entry].By
	code := st.oneShots[by]
	if e.By == key || e.By == by || code != nil && e.By == code.by { // OWNED
		return true
	}
	if code != nil && m.Entry != added { // SHARED: a code's key is no one's own
		own, here := on[e.By]
		return here && own.Person == m.Person && (own.Can(MayManageOwn) || own.Can(MayAdmin))
	}
	return by == l.entries[added].By // ADDEDBY: a member's removal, for the addition it was made against
}

// removeEverywhere applies to st every valid removal held, on any branch:
// only a valid signer made them, so they can deny and never admit.
func (l *Log) removeEverywhere(st *State, res *result) {
	var on map[string]Machine
	if len(res.memberRemoves) > 0 {
		on = maps.Clone(st.Machines)
	}
	for _, e := range l.sorted() {
		if !res.valid[e.id] && !l.contested(res, e) {
			continue
		}
		if e.Op == OpMachineRemove {
			var b MachineRemove
			if e.decode(&b) != nil || res.oldRemoves[e.id] || !l.counts(st, res, on, e, b.Key) { // an old one denied on its chain (apply), and denies on no other
				continue
			}
		}
		if e.Op == OpMachineRemove || e.Op == OpApproverKeyRemove {
			var b struct {
				Key string `json:"key"`
			}
			if json.Unmarshal(e.Body, &b) != nil || l.otherRole(res, e, b.Key) {
				continue
			}
		}
		st.takeAway(e)
	}
}

// contested: e is refused for revocations of its signer that are refused
// themselves (AdminOut.tla Contested). What it removes stays out: else an
// admin who was removed could sign, on an old head, the removal of another
// one, and so undo what that one removed since. It adds nothing: the
// refused revocation may be the one the root was not shown, of a stolen key.
func (l *Log) contested(res *result, e *Entry) bool {
	if !res.alone[e.id] {
		return false
	}
	for _, k := range e.signers() {
		for _, r := range res.revoked[k] {
			if res.valid[r] && !l.inPrefixOfAll(e, []string{r}) {
				return false
			}
		}
	}
	return true
}

// notRevoked: e is in the prefix of each revocation of each key that signed
// it.
func (l *Log) notRevoked(e *Entry, revoked map[string][]string) bool {
	return !slices.ContainsFunc(e.signers(), func(k string) bool { return !l.inPrefixOfAll(e, revoked[k]) })
}

// inPrefixOfAll: e is an ancestor of each revocation (by id).
func (l *Log) inPrefixOfAll(e *Entry, revs []string) bool {
	for _, r := range revs {
		u := l.entries[r]
		found := false
		for p := l.entries[u.Prev]; p != nil && p.N >= e.N; p = l.entries[p.Prev] {
			if p.id == e.id {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
