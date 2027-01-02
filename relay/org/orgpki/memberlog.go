// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The issuer as the member log's sequencer, never its authority (spec/onegroup/GroupIssuer.tla, spec/people/People.tla): the issuer
// appends an entry another signer signed (the root, an admin, a join's or
// a redeem's one-shot key) only on the head it names (compare-and-set,
// client/orglog Log.Append), refuses a stale one with the newer entries,
// signs no entry, and certifies only a key its log admits, by the log's
// name, person and groups.

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// ErrNoMemberLog: the issuer holds no member log: it sequences nothing.
var ErrNoMemberLog = errors.New("org: the issuer holds no member log")

// LogAppend is an entry for the issuer to append (Request.Log): any
// signer's (a code, an invite, a move, a removal, approvers).
type LogAppend struct {
	Line []byte `json:"line"`
}

// LogAnswer is where the log stands after an append: Appended, or the
// entries the signer's copy lacks (Newer: the issuer's chain after the
// signer's head, the whole chain when that head is not on it), so it
// catches up and signs again on Head.
type LogAnswer struct {
	Appended bool     `json:"appended,omitempty"`
	Head     string   `json:"head"`
	N        uint64   `json:"n"`
	Newer    [][]byte `json:"newer,omitempty"`
	// Kept: the name a refused join or pair asked for, which the organisation
	// keeps for another machine: the asker takes another one.
	Kept string `json:"kept,omitempty"`
}

// CheckpointPost is a checkpoint of the member log for the issuer to
// carry (Request.Checkpoint): the root's or an admin's
// (orglog.Checkpoint). The issuer signs none: it can only withhold one,
// and a withheld checkpoint lapses (the fleet fails closed).
type CheckpointPost struct {
	Line []byte `json:"line"`
}

// memberLog is the issuer's copy of the member log.
type memberLog struct {
	log   *orglog.Log // nil: none yet (a genesis begins it)
	org   string      // the genesis id
	lines [][]byte    // every line kept (sink), genesis first
	sink  Sink
	cp    *orglog.Checkpoint // the newest checkpoint carried (TakeCheckpoint); nil: none
}

// TakeCheckpoint keeps line, a checkpoint the issuer's log supports
// (orglog.Log.CheckCheckpoint), when it is newer than the one held: the
// mailbox MemberLogMailbox and an enrolment's answer carry it. took: it
// is the one held now. It reads no clock: for the issuer's own stored
// checkpoint, and one the caller signed; one that arrives goes through
// TakeCheckpointAt.
func (i *Issuer) TakeCheckpoint(line []byte) (took bool, err error) {
	return i.takeCheckpoint(line, nil)
}

// TakeCheckpointAt is TakeCheckpoint for a checkpoint that arrives, at
// now: one dated more than orglog.MaxCheckpointAhead after now is refused
// (every honest renewal would be "not newer" until its date, and the
// issuer would carry it to every machine till then), and one held that is
// dated so gives way to any the log supports.
func (i *Issuer) TakeCheckpointAt(line []byte, now time.Time) (took bool, err error) {
	return i.takeCheckpoint(line, &now)
}

func (i *Issuer) takeCheckpoint(line []byte, now *time.Time) (took bool, err error) {
	c, err := orglog.ParseCheckpoint(line)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	if now != nil && c.Ahead(*now) {
		return false, fmt.Errorf("%w: the checkpoint is dated %s, after this issuer's clock (%s)", ErrRefused, c.At, now.UTC().Format(time.RFC3339))
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() {
		return false, ErrNoMemberLog
	}
	if err := i.mlog.log.CheckCheckpoint(c); err != nil {
		return false, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	if h := i.mlog.cp; h != nil && !c.Time().After(h.Time()) && i.mlog.log.CheckCheckpoint(h) == nil && !(now != nil && h.Ahead(*now)) {
		return false, nil
	}
	i.mlog.cp = c
	return true, nil
}

// Checkpoint is the newest checkpoint the issuer carries (nil: none).
func (i *Issuer) Checkpoint() []byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() || i.mlog.cp == nil {
		return nil
	}
	return i.mlog.cp.Line()
}

// held: the issuer sequences a member log. Callers hold mu.
func (i *Issuer) held() bool { return i.mlog != nil && i.mlog.log != nil }

// TakeMemberLog makes the issuer the sequencer of the member log lines
// (none: the first appended line, the root's genesis, begins it): its
// genesis must name the issuer's root, or its chain have rotated to it.
// sink stores an appended line durably before the issuer acts on it
// (orgissuer's MemberLogFile).
func (i *Issuer) TakeMemberLog(lines [][]byte, sink Sink) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.mlog = &memberLog{sink: sink}
	i.signers.add(true)
	if len(lines) == 0 {
		return nil
	}
	l, org, err := pinMemberLog(i.root.PublicKey, lines)
	if err != nil {
		return err
	}
	if err := i.checkRecoveryEntries(l); err != nil {
		i.mlog = nil
		return err
	}
	i.mlog.log, i.mlog.org, i.mlog.lines = l, org, slices.Clone(lines)
	i.signers.add(true, lines...)
	return nil
}

// checkRecoveryEntries: each entry this log's rotations name as the one
// that replaced the first recovery key is the member log's at its place. (A
// member log that ends before it, an old copy, is completed later.)
func (i *Issuer) checkRecoveryEntries(l *orglog.Log) error {
	chain := l.Chain()
	for _, line := range i.recoveryLines {
		e, err := orglog.Parse(line)
		if err != nil {
			return err
		}
		same := e.Org == l.Org()
		if same && e.N <= uint64(len(chain)) {
			at, err := orglog.Parse(chain[e.N-1])
			same = err == nil && at.ID() == e.ID()
		}
		if !same {
			return fmt.Errorf("org: the issuer's log names entry %d of member log %s as the one that replaced the first recovery key, and the member log here has another", e.N, e.Org)
		}
	}
	return nil
}

// PinMemberLog is the log of lines whose genesis names root as its root,
// or whose chain has or had it as its root (a holder's copy: the relay can withhold
// entries, never forge one).
func PinMemberLog(root crypto.PublicKey, lines [][]byte) (*orglog.Log, error) {
	l, _, err := pinMemberLog(root, lines)
	return l, err
}

// LogID is l's id, its genesis entry's ("" without one).
func LogID(l *orglog.Log) string {
	ch := l.Chain()
	if len(ch) == 0 {
		return ""
	}
	e, err := orglog.Parse(ch[0])
	if err != nil {
		return ""
	}
	return e.ID()
}

// pinMemberLog is the log of lines whose genesis names root as its root,
// or whose chain has or had it as its root, and its id.
func pinMemberLog(root crypto.PublicKey, lines [][]byte) (*orglog.Log, string, error) {
	want, err := orglog.EncodeKey(root)
	if err != nil {
		return nil, "", err
	}
	id, err := orglog.KeyID(root)
	if err != nil {
		return nil, "", err
	}
	for _, line := range lines {
		e, err := orglog.Parse(line)
		if err != nil || e.Op != orglog.OpGenesis {
			continue
		}
		var g orglog.Genesis
		if json.Unmarshal(e.Body, &g) != nil {
			continue
		}
		l := orglog.New(e.ID())
		if err := l.Merge(lines...); err != nil {
			return nil, "", err
		}
		if g.Root != want && !l.Rooted(id) { // the root may be one the chain has gone past
			return nil, "", errors.New("org: the member log is not of the organisation's root")
		}
		return l, e.ID(), nil
	}
	return nil, "", errors.New("org: the member log has no genesis")
}

// MemberLog is the issuer's chain, genesis first (the mailbox
// MemberLogMailbox, an enrolment's answer): nil when it holds none.
func (i *Issuer) MemberLog() [][]byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() {
		return nil
	}
	return i.mlog.log.Chain()
}

// LogHead is where the issuer's chain stands; nil when it holds none.
func (i *Issuer) LogHead() *LogAnswer {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() {
		return nil
	}
	head, n := i.mlog.log.Head()
	return &LogAnswer{Head: head, N: n}
}

// MemberLogState is what the issuer's log admits; nil when it holds none.
func (i *Issuer) MemberLogState() *orglog.State {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() {
		return nil
	}
	return i.mlog.log.State()
}

// AppendLog appends line on the log's head (GroupIssuer.tla AppendEntry,
// People.tla AppendJoin, AppendRedeem). A line signed on another head is
// refused with orglog.ErrStale and the answer's Newer (People.tla Stale);
// a line on the chain already is answered Appended again (a lost answer).
// A move or a removal then lists the key's leaves in the next CRL.
func (i *Issuer) AppendLog(line []byte, now time.Time) (LogAnswer, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if e, err := orglog.Parse(line); err == nil && e.Op == orglog.OpJoin && !(i.held() && i.onChain(e)) {
		return LogAnswer{}, fmt.Errorf("%w: %w", ErrRefused, ErrJoinNeedsSignIn)
	}
	return i.appendLog(line, now)
}

// namesMachine is the name of the machine e adds; ok is false for an entry
// that adds none. The log itself takes any name, and every holder replays
// the entries that are there: only what the issuer sequences now is held to
// the names a certificate, a rule and an address can carry.
func namesMachine(e *orglog.Entry) (name string, ok bool) {
	switch e.Op {
	case orglog.OpMachineAdd, orglog.OpJoin, orglog.OpRedeem, orglog.OpPair:
		var b struct{ Machine string }
		err := json.Unmarshal(e.Body, &b)
		return b.Machine, err == nil
	}
	return "", false
}

// keptFor is what keeps name for a machine still to come, "" for nothing: an
// open machine code, a place with approvers or an access rule names it. The
// person of a join or a pair picks its machine's name, and would get what is
// meant for that machine; an admin gives such a name, with a code for it.
// Callers hold mu.
func (i *Issuer) keptFor(name string, now time.Time) string {
	st := i.mlog.log.State()
	for p, who := range st.Approvers {
		if p.Place == orgid.KindMachine+":"+name && len(who) > 0 {
			return "an approvers entry names it"
		}
	}
	if slices.ContainsFunc(st.Codes(), func(c orglog.CodeInfo) bool {
		return slices.Contains(c.Names, name) && c.Left() > 0 && now.Before(c.Expires)
	}) {
		return "an open code names it"
	}
	if slices.Contains(RuleMachines(i.policyNow().Rules), name) { // RULED
		return "an access rule names it"
	}
	return ""
}

// RuleMachines are the machines rules name, as who or as where.
func RuleMachines(rules []orgid.Rule) []string {
	var names []string
	for _, r := range rules {
		for _, p := range []string{r.Who, r.Where} {
			if n, ok := strings.CutPrefix(p, orgid.KindMachine+":"); ok && !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	return names
}

// appendLog is AppendLog; callers hold mu.
func (i *Issuer) appendLog(line []byte, now time.Time) (LogAnswer, error) {
	if i.mlog == nil {
		return LogAnswer{}, ErrNoMemberLog
	}
	e, err := orglog.Parse(line)
	if err != nil {
		return LogAnswer{}, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	if !i.held() { // the root's genesis begins the log (nfltr org init; an organisation made before the member log)
		l, org, err := pinMemberLog(i.root.PublicKey, [][]byte{line})
		if err != nil {
			return LogAnswer{}, fmt.Errorf("%w: %v", ErrRefused, err)
		}
		if err := i.mlog.sink(line); err != nil {
			return LogAnswer{}, err
		}
		i.mlog.log, i.mlog.org, i.mlog.lines = l, org, [][]byte{bytes.Clone(line)}
		i.signers.add(true, line)
		return i.logAnswer(true, e), nil
	}
	if err := i.signers.check(e); err != nil { // before anything of the log is read or built
		return LogAnswer{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if err := i.followLog(now); err != nil { // before the next entry: what a stop left undone would hide behind it
		return LogAnswer{}, err
	}
	if i.onChain(e) {
		return i.logAnswer(true, e), nil
	}
	if err := i.voidKey(e); err != nil {
		return LogAnswer{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if err := i.endedSigner(e, now); err != nil {
		return LogAnswer{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if name, ok := namesMachine(e); ok && i.names[name] == nil { // before the append, so a code stays unspent
		if err := ValidLabel("machine name", name); err != nil {
			return LogAnswer{}, fmt.Errorf("%w: %s; nothing was appended: choose another name", ErrRefused, clip(err.Error(), maxRefusalReason))
		}
		if e.Op == orglog.OpJoin || e.Op == orglog.OpPair { // KEPT: a person's machine picked it
			if why := i.keptFor(name, now); why != "" {
				return LogAnswer{Kept: name}, fmt.Errorf("%w: machine name %s is kept for another machine (%s); nothing was appended: choose another name, or ask an admin for a code for this one (nfltr machines add %s)", ErrRefused, name, why, name)
			}
		}
	}
	if err := i.checkRoom(e, now); err != nil {
		return LogAnswer{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	before := i.mlog.log.State()
	if err := i.mlog.log.Append(line, now); err != nil {
		a := LogAnswer{}
		if errors.Is(err, orglog.ErrStale) {
			a = i.logAnswer(false, e)
		}
		return a, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if err := i.mlog.sink(line); err != nil { // not kept: the log as it was
		l := orglog.New(i.mlog.org)
		_ = l.Merge(i.mlog.lines...)
		i.mlog.log = l
		return LogAnswer{}, err
	}
	i.mlog.lines = append(i.mlog.lines, bytes.Clone(line))
	i.signers.add(false, line)
	if err := i.applyLogged(before, i.mlog.log.State(), movedKeys([][]byte{line}), now); err != nil {
		return LogAnswer{}, err
	}
	return i.logAnswer(true, e), nil
}

// onChain: e is on the log's chosen chain. Callers hold mu.
func (i *Issuer) onChain(e *orglog.Entry) bool {
	return slices.ContainsFunc(i.mlog.log.Chain(), func(line []byte) bool { return bytes.Equal(line, e.Line()) })
}

// logAnswer is the answer to e: the head, and when e was not appended the
// chain after e's prev (all of it when e's prev is not on it). Callers
// hold mu.
func (i *Issuer) logAnswer(appended bool, e *orglog.Entry) LogAnswer {
	head, n := i.mlog.log.Head()
	a := LogAnswer{Appended: appended, Head: head, N: n}
	if appended {
		return a
	}
	ch := i.mlog.log.Chain()
	from := 0
	for k, line := range ch {
		if p, err := orglog.Parse(line); err == nil && p.ID() == e.Prev {
			from = k + 1
		}
	}
	a.Newer = ch[from:]
	return a
}

// applyLogged makes the issuer's leaves follow what an append changed:
// a key the log no longer admits has its name revoked (every leaf listed
// in the next CRL); a key whose groups changed, or that an entry moved
// (moved), has its leaves listed as a move's (they renew into the new
// groups). A key that none of them names stays as it is: where the roster
// and the log were apart already, no other entry decides which is right.
// GroupIssuer.tla Follow (mutants move-keeps-old-cert, removal-not-listed).
// Callers hold mu.
func (i *Issuer) applyLogged(before, after *orglog.State, moved map[string]uint64, now time.Time) error {
	for key, m := range before.Machines {
		if _, ok := before.Admits(key); !ok {
			continue
		}
		n := i.names[m.Machine]
		if n == nil || n.revoked || !i.nameHasKey(n, key) {
			continue
		}
		a, ok := after.Admits(key)
		changed := !sameGroups(a.Groups, m.Groups) // leaves in the log's old groups, whatever the roster says
		switch {
		case !ok:
			if err := i.revokeName(m.Machine, now); err != nil {
				return err
			}
		case changed || moved[key] != 0 && !sameGroups(a.Groups, n.groups):
			if err := i.regroup(m.Machine, n, a.Groups, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// regroup puts n, the name, into the member log's groups gs. Callers hold mu.
func (i *Issuer) regroup(name string, n *nameRec, gs []string, now time.Time) error {
	_, at := i.mlog.log.Head()
	sn := n.serials[len(n.serials)-1]
	if err := i.commit(Entry{Time: now, Act: ActRegrouped, Name: name, Groups: slices.Clone(gs), Serial: sn, LogN: at}); err != nil {
		return err
	}
	traceLine(map[string]any{"ev": "regroup", "o": i.orgID, "n": name, "t": now.Unix()})
	groupLine(map[string]any{"ev": "move", "o": i.orgID, "n": name, "s": sn, "gs": gs, "t": now.Unix()})
	return nil
}

// movedKeys are the keys that lines' machine-move entries name, each with
// its last one's place in the log.
func movedKeys(lines [][]byte) map[string]uint64 {
	moved := map[string]uint64{}
	for _, line := range lines {
		var b orglog.MachineMove
		if e, err := orglog.Parse(line); err == nil && e.Op == orglog.OpMachineMove && json.Unmarshal(e.Body, &b) == nil {
			moved[b.Key] = e.N
		}
	}
	return moved
}

// FollowLog finishes what a stop between an entry's line and the issuer's
// own left undone: the names whose keys the member log removed are revoked,
// and those it moved are in its groups (GroupIssuer.tla Follow). The
// issuer's service calls it in every round, before the CRL.
func (i *Issuer) FollowLog(now time.Time) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.followLog(now)
}

// followLog is FollowLog. A name in other groups than the log's follows it
// only by a machine-move the roster has not followed yet, and never where a
// move order set its groups: which of those is right is the owner's to say
// (LogGaps). Callers hold mu.
func (i *Issuer) followLog(now time.Time) error {
	if !i.held() {
		return nil
	}
	st := i.mlog.log.State()
	var moved map[string]uint64
	for name, n := range i.names {
		key, ok := i.logKey(n)
		if n.revoked || !ok {
			continue
		}
		m, admitted := st.Admits(key)
		switch {
		case !admitted && st.Knew(key):
			if err := i.revokeName(name, now); err != nil {
				return err
			}
		case admitted && !n.ordered && !sameGroups(m.Groups, n.groups):
			if moved == nil {
				moved = movedKeys(i.mlog.log.Chain())
			}
			if moved[key] > n.movedN {
				if err := i.regroup(name, n, m.Groups, now); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// logKey is the log's id of the key of n's newest leaf; ok is false when n
// has none. Callers hold mu.
func (i *Issuer) logKey(n *nameRec) (key string, ok bool) {
	if len(n.serials) == 0 {
		return "", false
	}
	c := i.certs[n.serials[len(n.serials)-1]]
	if c == nil {
		return "", false
	}
	return strings.CutPrefix(c.key, "sha256:") // orgid.KeyFingerprint
}

// LogGap is a machine the issuer's records and the member log disagree on.
type LogGap struct {
	Machine string
	Revoked bool     // revoked by the issuer, and the log still holds its key
	Groups  []string // by the issuer
	Logged  []string // by the log: no certificate is issued while the two differ
}

// LogGaps are the machines the issuer's records and the member log disagree
// on, by name (nfltr org status).
func (i *Issuer) LogGaps() (gaps []LogGap) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() {
		return nil
	}
	st := i.mlog.log.State()
	for _, name := range slices.Sorted(maps.Keys(i.names)) {
		n := i.names[name]
		key, _ := i.logKey(n)
		if m, ok := st.Admits(key); ok && (n.revoked || !sameGroups(n.groups, m.Groups)) {
			gaps = append(gaps, LogGap{Machine: name, Revoked: n.revoked, Groups: slices.Clone(n.groups), Logged: slices.Clone(m.Groups)})
		}
	}
	return gaps
}

func orNone(groups []string) string {
	if len(groups) == 0 {
		return "none"
	}
	return strings.Join(groups, ",")
}

// nameHasKey: a leaf of n's was for the log key (a KeyID). Callers hold mu.
func (i *Issuer) nameHasKey(n *nameRec, key string) bool {
	for _, sn := range n.serials {
		if c := i.certs[sn]; c != nil && c.key == "sha256:"+key { // orgid.KeyFingerprint
			return true
		}
	}
	return false
}

// logGate is the leaf's check under a member log (GroupIssuer.tla Issue,
// LeafLogged): the log must admit pub; the leaf takes the log's name,
// person and groups (a renewal after a move: the new groups; mutants
// leaf-unlogged-key, leaf-removed-key, renew-old-groups); a person the
// leaf names must be the log's (a join's leaf names it, a redeemed
// server's names none, as a token's did); may is what the entry says the
// machine may do (spec/codescope NamedOnly: the powers it names, whatever
// its person holds and whoever signed it), which the leaf carries for the relay (orgid.MayOf).
// Without a log the issuer's own records stand, as before the member
// log, and the machine holds no power: no entry names one. Callers hold mu.
func (i *Issuer) logGate(name string, groups []string, dev Device, pub crypto.PublicKey) (string, []string, Device, []string, error) {
	if !i.held() {
		return name, groups, dev, nil, nil
	}
	key, err := orglog.KeyID(pub)
	if err != nil {
		return "", nil, Device{}, nil, err
	}
	m, ok := i.mlog.log.State().Admits(key)
	if !ok {
		return "", nil, Device{}, nil, fmt.Errorf("the organisation's member log does not admit this key (%s): a leaf only for a key the log holds", orgid.KeyFingerprint(pub))
	}
	if m.Machine != name {
		return "", nil, Device{}, nil, fmt.Errorf("the member log names this key %s, not %s", m.Machine, name)
	}
	if dev.Person != "" && dev.Person != m.Person {
		return "", nil, Device{}, nil, fmt.Errorf("the member log names this key %s's, not %s's", m.Person, dev.Person)
	}
	if dev.Person == "" && ownerMade(i.orgID, i.mlog.log.State(), m) {
		dev.Person = m.Person
	}
	return m.Machine, slices.Clone(m.Groups), dev, slices.Clone(m.May), nil
}

// EnrolByLog is an enrolment by a redeem entry (orglog OpRedeem) the code's
// one-shot key signed over this request's key, or a pair entry (OpPair)
// whose act names it (a join, an invite's, is refused: ErrJoinNeedsSignIn): the issuer
// appends it on its head (a stale one refused with the newer entries,
// People.tla Stale) and certifies the key by the
// log's name, person and groups. Asked again for an entry on its chain
// (a lost answer), it certifies the key again.
func (i *Issuer) EnrolByLog(req EnrolRequest, now time.Time) ([]byte, LogAnswer, error) {
	e, j, pub, err := i.enrolEntry(req) // before the lock, and before the log is built again
	i.mu.Lock()
	defer i.mu.Unlock()
	refusal := Entry{Time: now, Name: j.Machine} // the request's choice: its refusals count by the key that signed it
	if err != nil {
		return nil, LogAnswer{}, i.refuseStranger(refusal, strings.TrimPrefix(err.Error(), ErrRefused.Error()+": "))
	}
	if e.Op == orglog.OpJoin {
		_ = i.refuseStranger(refusal, ErrJoinNeedsSignIn.Error())
		return nil, LogAnswer{}, fmt.Errorf("%w: %w", ErrRefused, ErrJoinNeedsSignIn)
	}
	if n := i.names[j.Machine]; n != nil && n.revoked { // Enrol.tla reissue-revoked; refused before the append, so the code stays unspent
		return nil, LogAnswer{}, i.refuseFrom(e.By, refusal, j.Machine+" was revoked and is never certified again: a machine joins again under a new name")
	}
	if gs, ok := i.loggedGroups(e, req.Entry, pub, now); ok && !subset(gs, i.cert.Subject.OrganizationalUnit) { // People.tla RefuseRedeem: before the append, so the code stays unspent and the name free
		return nil, LogAnswer{}, i.refuseFrom(e.By, refusal, fmt.Sprintf("groups %v are outside the issuer's policy %v: nothing was appended; a code in groups it issues joins (nfltr machines add %s --group %s)", gs, i.cert.Subject.OrganizationalUnit, j.Machine, strings.Join(i.cert.Subject.OrganizationalUnit, ",")))
	}
	var a LogAnswer
	if i.enrolledBy(e, pub) { // CodeScope.tla Retry: answered again, no use spent
		a = i.logAnswer(true, e)
	} else if a, err = i.appendLog(req.Entry, now); err != nil {
		if errors.Is(err, ErrRefused) {
			_ = i.refuseFrom(e.By, refusal, err.Error())
		}
		return nil, a, err
	}
	var dev Device
	key, _ := orglog.KeyID(pub)
	m, _ := i.mlog.log.State().Admits(key)
	if m.Person != OwnerPerson(i.orgID) { // a person's device names the person; the owner's is named by logGate (ownerMade)
		dev.Person = m.Person
	}
	if i.deniedDev(dev) { // REMOVED: the log may not hold the person's removal yet (People.tla code-outlives-offboard)
		return nil, a, i.refuseFrom(e.By, refusal, m.Person+" was removed from the organisation: a code of theirs joins no machine")
	}
	// The stated relay machine id, as for a token naming none (a login
	// bundle's): bound when the move policy admits it (the issuer's
	// account machine of that name), else none (Join.tla Issue).
	der, err := i.issue(ActIssued, j.Machine, nil, i.enrolMachineID(&tokenRec{name: j.Machine}, req.MachineID), dev, pub, "", "", now)
	return der, a, err
}

// enrolledBy: e is a redeem by the code that enrolled the key pub,
// signed again (the join run again after its answer
// was lost, on another head): the log holds the machine already, so
// nothing is appended and no use is spent (spec/codescope RetryIsFree).
// Callers hold mu.
func (i *Issuer) enrolledBy(e *orglog.Entry, pub crypto.PublicKey) bool {
	if !i.held() || e.Op != orglog.OpRedeem || i.onChain(e) {
		return false
	}
	key, err := orglog.KeyID(pub)
	if err != nil {
		return false
	}
	st := i.mlog.log.State()
	m, ok := st.Admits(key)
	c, code := st.Code(e.By)
	return ok && code && m.Code == c.ID // another name than the entry's is the leaf's refusal (logGate)
}

// ErrCodeVoid: a redeem by a code made before the issuer was restored
// from a backup (spec/codescope Restore: the lost issuer may have taken
// redeems and cancels the copy lacks).
var ErrCodeVoid = errors.New("the code was made before the organisation's issuer was restored from a backup, so it is void: make a new code (nfltr machines add NAME)")

// ErrInviteVoid is ErrCodeVoid for a join by an invite.
var ErrInviteVoid = errors.New("the invite was made before the organisation's issuer was restored from a backup, so it is void: ask the organisation's owner for a new one (nfltr people remove EMAIL, then nfltr people invite EMAIL)")

// ErrJoinNeedsSignIn: a join entry that came without the person's sign-in.
// The invite's key says who was invited, and only the sign-in who joins
// (People.tla SignJoin), so EnrolSignIn alone appends a join and certifies
// its key.
var ErrJoinNeedsSignIn = errors.New("an invite is redeemed with the invited person's sign-in: run nfltr login --join - on the machine and paste the invite")

// ErrInviteCancelled: a join by an invite the roster holds cancelled
// (PeopleCancel), whether or not the member log holds its cancel:
// an nfltr from before wrote none there.
var ErrInviteCancelled = errors.New("the invite was cancelled: ask the organisation's owner for a new one")

// voidKey is why the issuer appends no join or redeem e by its one-shot
// key, whatever the log's rule says of it: the last restore voided it, or
// the roster holds its invite cancelled (People.tla CancelledNeverRedeemed).
// Callers hold mu.
func (i *Issuer) voidKey(e *orglog.Entry) error {
	if e.Op != orglog.OpJoin && e.Op != orglog.OpRedeem {
		return nil
	}
	if n := i.mlog.log.State().OneShotAt(e.By); n != 0 && n <= i.codesVoidTo { // VOID: every code and invite the log held at the restore
		if e.Op == orglog.OpJoin {
			return ErrInviteVoid
		}
		return ErrCodeVoid
	}
	if inv := i.roster.invites[i.signers.inviteOf(e.By)]; e.Op == orglog.OpJoin && inv != nil && inv.void {
		return ErrInviteCancelled
	}
	return nil
}

// endedSigner is why the issuer appends no e signed by the key of a machine it
// renews no more, nor a redeem of a code that such a machine made: the log
// goes by the key, and names it until somebody removes it, so a person who may
// not sign in again would join a new machine that needs no sign-in
// (CodeScope.tla EndSignIn; mutants ended-maker-signs, ended-makers-code). A
// machine may always leave. Callers hold mu.
func (i *Issuer) endedSigner(e *orglog.Entry, now time.Time) error {
	key := e.By
	switch e.Op {
	case orglog.OpRedeem:
		c, _ := i.mlog.log.State().Code(e.By)
		key = c.Maker
	case orglog.OpMachineRemove:
		var b orglog.MachineRemove
		if json.Unmarshal(e.Body, &b) == nil && b.Key == key { // LEAVES
			return nil
		}
	}
	for name, n := range i.names {
		if !i.nameHasKey(n, key) {
			continue
		}
		switch {
		case n.revoked:
			return fmt.Errorf("%s, whose key signed this or the code it uses, was revoked: ask the organisation's owner or an admin", name)
		case !n.authUntil.IsZero() && now.After(n.authUntil):
			return fmt.Errorf("%s, whose key signed this or the code it uses: %w, then try again", name, ErrSignInEnded)
		case !Renews(i.certs[n.serials[len(n.serials)-1]].notAfter, now):
			return fmt.Errorf("%s, whose key signed this or the code it uses, was off for more than %s and is renewed no more: ask the organisation's owner or an admin", name, RenewGrace)
		}
	}
	return nil
}

// loggedGroups is the groups the member log would give key pub once line
// is appended on its head, tried on a copy; ok false when the copy takes
// no such line (it is on the chain already, stale, or invalid: the
// append itself answers it). Callers hold mu.
func (i *Issuer) loggedGroups(e *orglog.Entry, line []byte, pub crypto.PublicKey, now time.Time) (groups []string, ok bool) {
	if !i.held() {
		return nil, false
	}
	if head, _ := i.mlog.log.Head(); e.Prev != head { // stale: no copy is made for it
		return nil, false
	}
	key, err := orglog.KeyID(pub)
	if err != nil {
		return nil, false
	}
	l := orglog.New(i.mlog.org)
	if l.Merge(i.mlog.lines...) != nil || l.Append(line, now) != nil {
		return nil, false
	}
	m, ok := l.State().Admits(key)
	return m.Groups, ok
}

// joinEntry is the machine name of a join entry over pub signed by an
// unused invite of person; why is the refusal otherwise. Callers hold
// mu.
func (i *Issuer) joinEntry(line []byte, pub crypto.PublicKey, person string) (name, why string) {
	e, err := orglog.Parse(line)
	if err != nil {
		return "", "the join entry: " + err.Error()
	}
	var j orglog.Join
	if e.Op != orglog.OpJoin || json.Unmarshal(e.Body, &j) != nil {
		return "", "the entry is not a join"
	}
	if k, err := orglog.EncodeKey(pub); err != nil || k != j.Key {
		return "", "the join entry is for another key than the request's"
	}
	st := i.mlog.log.State()
	if op, p, _, ok := st.OneShot(e.By); ok && op == orglog.OpInvite && p != person {
		return "", fmt.Sprintf("the invite is for %s, not %s", p, person)
	}
	if err := st.CheckJoin(e.By); err != nil {
		return "", err.Error()
	}
	if n := i.names[j.Machine]; n != nil && n.revoked { // Enrol.tla reissue-revoked, as EnrolByLog's
		if head, _ := i.mlog.log.Head(); e.Prev == head { // a stale entry is told the newer ones
			return "", j.Machine + " was revoked and is never certified again: a machine joins again under a new name"
		}
	}
	return j.Machine, ""
}

// ownerMade: the root, a machine of the owner or an admin key the root
// delegated to the owner made log machine m (its machine-add, or the
// invite or code of its join or redeem). Its leaves then name the owner
// (logGate: at enrolment, renewal and rebind), and the relay counts it the
// owner's, admin (the relay's admin follows the person). An admin may add
// a machine for the owner's person too; its leaves name no person, so an
// admin's demotion leaves no machine of theirs admin.
func ownerMade(orgID string, st *orglog.State, m orglog.Machine) bool {
	owner := OwnerPerson(orgID)
	return m.Person == owner && (m.ByRoot || st.Machines[m.By].Person == owner || st.Admins[m.By].Person == owner)
}

// RenewalNamesOwner: a renewal of key under the member log lines (pinned
// to root) names the owner: the log admits key as a machine of the owner
// the root, an owner machine or an owner's admin key made, whose every
// leaf the issuer names the owner (at enrolment, renewal and rebind). A machine whose leaf
// names no person (one nfltr v2.1.120 or before enrolled for the owner)
// then renews at once (orgmachine RenewDue), so the relay links it and
// its admin rights follow without waiting for its half life.
func RenewalNamesOwner(orgID string, root, key crypto.PublicKey, lines [][]byte) bool {
	l, _, err := pinMemberLog(root, lines)
	if err != nil {
		return false
	}
	id, err := orglog.KeyID(key)
	if err != nil {
		return false
	}
	st := l.State()
	m, ok := st.Admits(id)
	return ok && ownerMade(orgID, st, m)
}

// OwnerPerson is the person the member log names for the owner's own
// machines (nfltr org init's servers and its own machine): an address in
// the organisation's domain. Every leaf of a machine the root, an owner
// machine or an owner's admin key made names it (RenewalNamesOwner); every
// other person's device's leaf names its person.
func OwnerPerson(orgID string) string { return "owner@" + orgid.Domain(orgID) }

// MemberLogGenesis is a new organisation's first member-log entry, the
// root's: it names the root, the two recovery keys (both replace the root)
// and the organisation's name constraint (orgid.Domain of orgID). The
// log's id is its entry id (orglog: an invite and a code carry it).
func MemberLogGenesis(root crypto.Signer, orgID, name string, recovery [2]crypto.PublicKey, now time.Time) ([]byte, error) {
	r, err := orglog.EncodeKey(root.Public())
	if err != nil {
		return nil, err
	}
	var rec []string
	for _, k := range recovery {
		e, err := orglog.EncodeKey(k)
		if err != nil {
			return nil, err
		}
		rec = append(rec, e)
	}
	body, err := orglog.Body(orglog.GenesisBoth{Crit: true, Genesis: orglog.Genesis{Name: name, Root: r, Recovery: rec, Domains: []string{orgid.Domain(orgID)}}, Need: 2})
	if err != nil {
		return nil, err
	}
	return orglog.Sign(root, orglog.Entry{V: 2, N: 1, Prev: orglog.ZeroID, Op: orglog.OpGenesis, At: now.UTC().Format(time.RFC3339), Body: body})
}

// SignLogEntry is op over body signed by s on the head (prev, n) of the
// log whose id is org: the entry the issuer appends only on that head.
func SignLogEntry(s crypto.Signer, org, prev string, n uint64, op string, body any, now time.Time) ([]byte, error) {
	b, err := orglog.Body(body)
	if err != nil {
		return nil, err
	}
	return orglog.Sign(s, orglog.Entry{V: 1, Org: org, N: n + 1, Prev: prev, Op: op, At: now.UTC().Format(time.RFC3339), Body: b})
}

// SignBothLogEntry is SignLogEntry for an entry two keys sign: s, and co
// inside it.
func SignBothLogEntry(s, co crypto.Signer, org, prev string, n uint64, op string, body any, now time.Time) ([]byte, error) {
	return orglog.SignBoth(s, co, orglog.Entry{Org: org, N: n + 1, Prev: prev, Op: op, At: now.UTC().Format(time.RFC3339)}, body)
}

// Recovery is the certificate of the organisation's first recovery key, as
// the member log says (orgid.RecoveryNow).
func (i *Issuer) Recovery() *x509.Certificate {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.recoveryNow()
}

// Keys are the organisation's keys as the member log says; none without one.
func (i *Issuer) Keys() orglog.Keys {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() {
		return orglog.Keys{}
	}
	return i.mlog.log.Keys()
}

// Passed are the member log's entries this release does not know: those it
// passed over, and the one the log stops at (stop; nil: none).
func (i *Issuer) Passed() (over []orglog.Passed, stop *orglog.Passed) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.held() {
		return nil, nil
	}
	if p, ok := i.mlog.log.Stopped(); ok {
		stop = &p
	}
	return i.mlog.log.State().Passed, stop
}

// recoveryNow is Recovery. Callers hold mu.
func (i *Issuer) recoveryNow() *x509.Certificate {
	if !i.held() {
		return i.recovery
	}
	return orgid.RecoveryNow(i.recovery, i.mlog.log.Keys())
}

// recoveryEntry is the member log's entry that made rec's key the first
// recovery key. Callers hold mu.
func (i *Issuer) recoveryEntry(rec *x509.Certificate) []byte {
	for _, line := range i.mlog.log.Chain() {
		if checkRecoveryEntry(line, nil, rec) == nil {
			return line
		}
	}
	return nil
}

// checkRecoveryEntry: line is the member log's entry that made rec's key
// the first recovery key, signed by root (nil: by whom is not asked) and by
// the recovery key that stays, the second it names. That the member log
// holds the entry is TakeMemberLog's to check.
func checkRecoveryEntry(line []byte, root crypto.PublicKey, rec *x509.Certificate) error {
	e, err := orglog.Parse(line)
	if err != nil {
		return err
	}
	var b orglog.RecoveryKeys
	if e.Op != orglog.OpRecoveryKeys || json.Unmarshal(e.Body, &b) != nil || b.Cert != base64.StdEncoding.EncodeToString(rec.Raw) || len(b.Recovery) != 2 {
		return errors.New("not the entry that carries this recovery certificate")
	}
	if root == nil {
		return nil
	}
	der, err := base64.StdEncoding.DecodeString(b.Recovery[1])
	if err != nil {
		return err
	}
	stays, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return err
	}
	if e.Cosigner() == "" {
		return errors.New("the entry names no second signer")
	}
	if err := e.VerifyCosign(stays); err != nil { // STAYS: the root alone replaces no recovery key
		return err
	}
	return e.Verify(root)
}
