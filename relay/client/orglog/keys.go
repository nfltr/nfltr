// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// The three keys that decide an organisation, its root and its two recovery
// keys, and the entries that change them
// (spec/rootheld/RecoveryKeys.tla): two of the three change the third. An
// organisation made before v2.1.146 let one recovery key replace the root; it
// does until its first entry signed by two (State.Joint).
//
// These entries have the second form (V 2): the body begins with crit. An
// entry of a kind a release does not know is passed over when it is not
// critical and stops the log when it is (spec/rootheld/LaterKind.tla). The
// mark decides, never the kind: one that is not critical changes nothing
// another entry is checked against and nobody's access, so a release that
// knows its kind takes exactly the ones an older release passes over, and
// ignores what is wrong inside.

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// OpRecoveryKeys replaces one recovery key: the root's entry, which the
// recovery key that stays signs too.
const OpRecoveryKeys = "recovery-keys"

// CosignPrefix is the domain separation of the second signature of an entry
// two keys sign: over the entry's line without sig, its cosig empty.
const CosignPrefix = "nfltr-org-log-cosign-v1\x00"

// need is how many keys replace the root in an organisation whose genesis
// says so (GenesisBoth.Need).
const need = 2

type (
	// Cosign is the second signer of an entry two keys sign.
	Cosign struct {
		Cosigner string `json:"cosigner"` // KeyID
		Cosig    string `json:"cosig"`
	}
	// GenesisBoth is the genesis of an organisation made since v2.1.146:
	// Need keys replace the root. Its id is the organisation's, so nobody
	// can show it without the rule.
	GenesisBoth struct {
		Crit bool `json:"crit"`
		Genesis
		Need int `json:"need"`
	}
	// RotateBoth is a rotate both recovery keys sign. Cert is the new root's
	// certificate (base64 DER, orgpki.CrossSign), which one of the two
	// signed: a machine takes no other for this root, so neither key alone
	// can hand it one that ends, or that says something else.
	RotateBoth struct {
		Crit bool   `json:"crit"`
		Root string `json:"root"`
		Cert string `json:"cert"`
		Cosign
	}
	// RecoveryKeys is the two recovery keys from now on, in their places;
	// one of them is new. Cert is the first one's certificate (base64 DER,
	// orgpki.NewRecovery), when that is the new one: machines hold the
	// first's as recovery.pem.
	RecoveryKeys struct {
		Crit     bool     `json:"crit"`
		Recovery []string `json:"recovery"`
		Cert     string   `json:"cert,omitempty"`
		Cosign
	}
)

func (c *Cosign) cosign() *Cosign { return c }

// cosigned is a body with a second signer.
type cosigned interface{ cosign() *Cosign }

// bodyFor2 is the body type of op in an entry of the second form.
func bodyFor2(op string) (any, bool) {
	switch op {
	case OpGenesis:
		return &GenesisBoth{}, true
	case OpRotate:
		return &RotateBoth{}, true
	case OpRecoveryKeys:
		return &RecoveryKeys{}, true
	}
	return nil, false
}

// alwaysCritical is the kinds of the release that brought the mark: each of
// them says so, and every release that reads the mark refuses one that does
// not. The list never grows: a later kind marked as not critical is one that
// this release passed over, so a later release passes over it too.
var alwaysCritical = []string{
	OpGenesis, OpRotate, OpDelegate, OpUndelegate, OpPersonAdd, OpPersonRemove, OpMachineAdd, OpMachineRemove, OpMachineMove,
	OpInvite, OpJoin, OpCode, OpRedeem, OpCodeCancel, OpApprovers, OpApproverKey, OpApproverKeyRemove, OpPair, OpPairResign,
	OpRecoveryKeys,
}

// critical reads the mark of a body of the second form: its first field.
// It is read off the bytes, so no field after it says otherwise.
func critical(body []byte) (crit, ok bool) {
	for mark, v := range map[string]bool{`{"crit":true`: true, `{"crit":false`: false} {
		if rest, ok := bytes.CutPrefix(body, []byte(mark)); ok && len(rest) > 0 && (rest[0] == ',' || rest[0] == '}') {
			return v, true
		}
	}
	return false, false
}

// cosignedBytes is what e's second signer signs, and that signature's
// place: nil for an entry one key signs.
func (e *Entry) cosignedBytes(body any) ([]byte, Cosign, error) {
	b, ok := body.(cosigned)
	if !ok {
		return nil, Cosign{}, nil
	}
	co := *b.cosign()
	b.cosign().Cosig = ""
	raw, err := encode(body)
	*b.cosign() = co
	if err != nil {
		return nil, Cosign{}, err
	}
	c := *e
	c.Body = raw
	u, err := c.unsigned()
	if err != nil {
		return nil, Cosign{}, err
	}
	return append([]byte(CosignPrefix), u...), co, nil
}

// SignBoth completes e, an entry of the second form over body, which co
// signs first and s then (By), and returns its line. e's Org, N, Prev, Op
// and At are the caller's.
func SignBoth(s, co crypto.Signer, e Entry, body any) ([]byte, error) {
	b, ok := body.(cosigned)
	if !ok {
		return nil, fmt.Errorf("%w: a %s entry has no second signer", ErrEntry, e.Op)
	}
	by, err := KeyID(s.Public())
	if err != nil {
		return nil, err
	}
	second, err := KeyID(co.Public())
	if err != nil {
		return nil, err
	}
	e.V, e.By, e.Sig = 2, by, ""
	*b.cosign() = Cosign{Cosigner: second}
	msg, _, err := e.cosignedBytes(body)
	if err != nil {
		return nil, err
	}
	sig, err := signMessage(co, msg)
	if err != nil {
		return nil, err
	}
	b.cosign().Cosig = base64.StdEncoding.EncodeToString(sig)
	if e.Body, err = Body(body); err != nil {
		return nil, err
	}
	return Sign(s, e)
}

// VerifyCosign checks e's second signature under pub; an entry one key
// signs has none.
func (e *Entry) VerifyCosign(pub crypto.PublicKey) error {
	if e.co.Cosigner == "" {
		return nil
	}
	c := Entry{By: e.co.Cosigner, Sig: e.co.Cosig, signed: e.cosigned}
	if err := c.Verify(pub); err != nil {
		return fmt.Errorf("the second signature: %w", err)
	}
	return nil
}

// Cosigner is the KeyID of the entry's second signer ("": one key signed it).
func (e *Entry) Cosigner() string { return e.co.Cosigner }

// signers is every key that signed e.
func (e *Entry) signers() []string {
	if e.co.Cosigner == "" {
		return []string{e.By}
	}
	return []string{e.By, e.co.Cosigner}
}

// changesKey reports whether e replaces the root or a recovery key.
func (e *Entry) changesKey() bool {
	return !e.passed && !e.newer && (e.Op == OpRotate || e.Op == OpRecoveryKeys)
}

// sameChange is what the key change e does: two entries with the same one, after
// the same key changes, are two copies of one change (the keys in force there say
// who signs it). What differs is the head each is signed on, its date, and the
// certificate a second run made anew. Only a recovery key's replacement has
// copies: the owner signs it again when the head has moved. A rotation makes a
// new root each time, and a copy of one would say anew until when the root it
// replaced signed, so it is itself alone.
func (e *Entry) sameChange() string {
	var b RecoveryKeys
	if e.Op != OpRecoveryKeys || json.Unmarshal(e.Body, &b) != nil {
		return string(e.line)
	}
	return e.Op + " " + strings.Join(b.Recovery, " ")
}

// history names the key changes up to e, the last of them, after those that
// before names: the same for each copy of e after copies of the same ones
// (RecoveryKeys.tla Hist).
func history(before string, e *Entry) string {
	sum := sha256.Sum256([]byte(before + "\n" + e.sameChange()))
	return hex.EncodeToString(sum[:])
}

// KeyChange is an entry that replaced the root or a recovery key.
type KeyChange struct {
	N    uint64
	At   string // its signer's clock
	Old  string // KeyID
	New  string
	By   []string // who signed it: one KeyID, or two
	Cert []byte   // the new root's (two keys signed it), or a new first recovery key's (DER)
}

// Passed is an entry of a kind this release does not know, passed over.
type Passed struct {
	N          uint64
	Op, By, At string
}

// applyRotate is a rotate: both recovery keys sign it, or, in an
// organisation made before that rule and until its first entry signed by
// two, one.
func (s *State) applyRotate(e *Entry) ([]revocation, error) {
	var b Rotate
	if err := e.decode(&b); err != nil {
		return nil, err
	}
	p, id, err := decodeKey(b.Root)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(s.Recovery, e.By) {
		return nil, authErr(e, "only a recovery key named in genesis or by a later %s entry rotates", OpRecoveryKeys)
	}
	switch co := e.co.Cosigner; {
	case co == "" && e.V == 2:
		return nil, authErr(e, "it names no second signer")
	case co == "" && s.Joint: // TWO: one key replaces no root
		return nil, authErr(e, "both recovery keys sign a new root: one alone does not replace it")
	case co != "" && (co == e.By || !slices.Contains(s.Recovery, co)):
		return nil, authErr(e, "the two recovery keys sign it, each once")
	}
	if s.fresh(id) != nil || slices.Contains(s.Recovery, id) {
		return nil, authErr(e, "the new root is a key the log has seen")
	}
	var cert []byte
	if e.V == 2 {
		if cert, err = s.rootCert(e, p); err != nil {
			return nil, authErr(e, "%v", err)
		}
	}
	old := s.Root
	s.history = history(s.history, e)
	s.Root, s.keys[id], s.roots[id] = id, p, true
	s.Removed[old] = true
	s.rootBy = e.By
	if e.co.Cosigner != "" {
		s.Joint, s.rootBy = true, "" // SWITCH: from here on no one key replaces the root
	}
	s.RootChange = KeyChange{N: e.N, At: e.At, Old: old, New: id, By: e.signers(), Cert: cert}
	return []revocation{{old, e.id}}, nil
}

// rootCert is the certificate the rotate e, which two keys sign, carries
// for the new root pub: a CA's one of them signed, good at the entry's date.
func (s *State) rootCert(e *Entry, pub crypto.PublicKey) ([]byte, error) {
	var b RotateBoth
	if err := e.decode(&b); err != nil {
		return nil, err
	}
	c, der, err := certOfKey(b.Cert, pub)
	if err != nil {
		return nil, fmt.Errorf("the new root's certificate: %w", err)
	}
	if !slices.ContainsFunc(e.signers(), func(id string) bool {
		return (&x509.Certificate{PublicKey: s.keys[id]}).CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
	}) {
		return nil, errors.New("the new root's certificate is signed by neither recovery key that signs the entry")
	}
	if !c.BasicConstraintsValid || !c.IsCA {
		return nil, errors.New("the new root's certificate is not a CA's")
	}
	if !e.at.Before(c.NotAfter) { // ENDED: a machine would refuse it from the start
		return nil, fmt.Errorf("the new root's certificate ended on %s", c.NotAfter.UTC().Format("2006-01-02"))
	}
	return der, nil
}

// certOfKey is the certificate in s (base64 DER), which must be of pub.
func certOfKey(s string, pub crypto.PublicKey) (*x509.Certificate, []byte, error) {
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, nil, err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	if k, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !k.Equal(pub) {
		return nil, nil, errors.New("it is of another key than the new one")
	}
	return c, der, nil
}

// applyRecoveryKeys is a recovery key's replacement: signed by the root and
// by the recovery key that stays.
func (s *State) applyRecoveryKeys(e *Entry) ([]revocation, error) {
	var b RecoveryKeys
	if err := e.decode(&b); err != nil {
		return nil, err
	}
	if e.By != s.Root {
		return nil, authErr(e, "the root and the recovery key that stays replace a recovery key")
	}
	if len(b.Recovery) != 2 {
		return nil, authErr(e, "two recovery keys")
	}
	at, stay := -1, "" // the place of the new key, and the key that stays
	var pub crypto.PublicKey
	var id string
	for i, k := range b.Recovery {
		p, kid, err := decodeKey(k)
		if err != nil {
			return nil, err
		}
		if kid == s.Recovery[i] {
			stay = kid
		} else {
			at, pub, id = i, p, kid
		}
	}
	if at < 0 || stay == "" {
		return nil, authErr(e, "exactly one of the two recovery keys changes, each in its place")
	}
	if e.co.Cosigner != stay { // STAYS: the root alone, or with the key that goes, replaces none
		return nil, authErr(e, "the recovery key that stays signs it too")
	}
	if stay == s.rootBy { // HAND: that key made this root alone, so the two are one hand
		return nil, authErr(e, "recovery key %s made this root alone: replace the root with both recovery keys first (nfltr org rotate, with --recovery-key-file twice)", short(stay))
	}
	if err := s.fresh(id); err != nil {
		return nil, authErr(e, "%v", err)
	}
	cert, err := recoveryCert(b.Cert, at, pub)
	if err != nil {
		return nil, authErr(e, "%v", err)
	}
	old := s.Recovery[at]
	s.history = history(s.history, e)
	s.Recovery = slices.Clone(s.Recovery)
	s.Recovery[at], s.keys[id] = id, pub
	s.Removed[old] = true // REPLACED: it signs nothing after this, on no branch
	s.Joint, s.rootBy = true, ""
	s.RecoveryChange[at] = KeyChange{N: e.N, At: e.At, Old: old, New: id, By: e.signers(), Cert: cert}
	return []revocation{{old, e.id}}, nil
}

// recoveryCert is the certificate a recovery-keys entry carries for the new
// key pub in place at: the first's, self-signed, and none for the second.
func recoveryCert(s string, at int, pub crypto.PublicKey) ([]byte, error) {
	if at != 0 {
		if s != "" {
			return nil, errors.New("the second recovery key has no certificate")
		}
		return nil, nil
	}
	c, der, err := certOfKey(s, pub)
	if err != nil {
		return nil, fmt.Errorf("the first recovery key's certificate: %w", err)
	}
	if err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
		return nil, fmt.Errorf("the first recovery key's certificate: %w", err)
	}
	return der, nil
}

// onChain reports whether the entry a is on the chain that ends at b, both
// held.
func (l *Log) onChain(a, b *Entry) bool {
	for e := b; e != nil && e.N >= a.N; e = l.entries[e.Prev] {
		if e.id == a.id {
			return true
		}
	}
	return false
}

// holds reports whether the chain that ends at e holds the key change k or a
// copy of it (RecoveryKeys.tla Holds).
func (l *Log) holds(res *result, k, e *Entry) bool {
	for ; e != nil && e.N > 1; e = l.entries[e.Prev] {
		if h := res.history[e.id]; h != "" && h == res.history[k.id] {
			return true
		}
	}
	return false
}

// inForce reports whether the key change e stands, or is a copy of one that
// does: what it says holds already, so it is no rival of the one that stands
// and is refused for nothing (RecoveryKeys.tla Fix).
func (l *Log) inForce(res *result, e *Entry) bool {
	return res.force[res.history[e.id]]
}

// besideStanding reports whether e is on another chain than the key changes
// that stand: neither on the way to the last of them nor after it or a copy
// of it.
func (l *Log) besideStanding(res *result, e *Entry) bool {
	if len(res.stands) == 0 || res.kept[e.id] {
		return false
	}
	return !l.holds(res, res.stands[len(res.stands)-1], e)
}

// standing sets res's key changes that stand (RecoveryKeys.tla Fix): those
// the sequencer's channel handed this log, valid on their own branch (own),
// in the order it did, less each that is beside one before it. Two valid ones
// on two branches would each revoke the other's signer, and a stolen key
// that was replaced since would undo its replacement. An entry takes its
// place in that order after the one it is on (take), so they come first to
// last on their chain. A copy of one that stands is not beside it, and does not
// take its place (inForce) before a later change is signed on it, whose signers
// went on from there.
func (l *Log) standing(own map[string]*State, res *result) {
	for _, id := range l.order {
		e := l.entries[id]
		if !e.changesKey() || own[id] == nil || l.inForce(res, e) || l.besideStanding(res, e) { // FIRST: the first a holder took stands
			continue
		}
		l.stand(res, e)
	}
}

// stand makes the key changes on the way to e, and e, those of res that stand.
func (l *Log) stand(res *result, e *Entry) {
	first := boundKeys(l.entries[l.org])
	if n := len(res.stands); n > 0 && !l.onChain(res.stands[n-1], e) { // GOESON: it is signed on a copy, whose chain it goes on from
		res.stands = nil
		clear(res.kept)
		clear(res.made)
	}
	more := len(res.stands)
	for p := e; p != nil && !res.kept[p.id]; p = l.entries[p.Prev] {
		res.kept[p.id] = true
		if p.changesKey() {
			res.stands = append(res.stands, p)
		}
	}
	slices.Reverse(res.stands[more:])
	for _, c := range res.stands[more:] {
		res.force[res.history[c.id]] = true
		for k := range boundKeys(c) {
			if first[k] == nil && res.made[k] == nil {
				res.made[k] = c
			}
		}
	}
}

// otherRole reports whether e, on another chain, takes back the key with id
// key in another role than the root's or a recovery key's, which a change
// that stands gave it. The owner's keys are new when they are made: only a
// signer that wants the owner's next key to count for nothing gives it to a
// machine on an old branch, and removes that.
func (l *Log) otherRole(res *result, e *Entry, key string) bool {
	k := res.made[key]
	return k != nil && !l.onChain(k, e)
}

// Stopped is the critical entry of a kind this release does not know that
// the log's chain stops at; ok false: none. The log goes on once a release
// that knows it reads it (ErrNewer).
func (l *Log) Stopped() (Passed, bool) {
	e := l.result().stop
	if e == nil {
		return Passed{}, false
	}
	return Passed{N: e.N, Op: e.Op, By: e.By, At: e.At}, true
}

// Apart reports whether the chains a and b, each a log's lines from its
// genesis, part at or before a change of a key either holds: the entries
// alone do not say which is the owner's (RecoveryKeys.tla RestoreIssuer).
func Apart(a, b [][]byte) bool {
	n := 0
	for n < len(a) && n < len(b) && bytes.Equal(a[n], b[n]) {
		n++
	}
	if n == len(a) || n == len(b) {
		return false
	}
	return slices.ContainsFunc(slices.Concat(a[n:], b[n:]), func(line []byte) bool {
		e, err := Parse(line)
		return err == nil && e.changesKey()
	})
}

// lenient reads line without refusing a field this release does not know:
// whether a newer release made it.
func lenient(line []byte, v any) bool { return json.Unmarshal(line, v) == nil }

// Keys are the organisation's keys as the log's chain says, whatever root
// its holder trusts (TrustRoot).
type Keys struct {
	Root     string   // KeyID; "": the log has no genesis
	Recovery []string // the first and the second
	Joint    bool     // both recovery keys replace the root
	// RootChange and RecoveryChange as State's; Signers are the keys that
	// signed RootChange.
	RootChange     KeyChange
	RecoveryChange [2]KeyChange
	Signers        []crypto.PublicKey
}

// Keys are the organisation's keys at the end of the chain.
func (l *Log) Keys() Keys {
	st := l.result().state
	k := Keys{Root: st.Root, Recovery: slices.Clone(st.Recovery), Joint: st.Joint, RootChange: st.RootChange, RecoveryChange: st.RecoveryChange}
	for _, id := range st.RootChange.By {
		k.Signers = append(k.Signers, st.keys[id])
	}
	return k
}

// Rooted reports whether the key with KeyID id is, or was, the root of the
// log's chain.
func (l *Log) Rooted(id string) bool { return l.result().state.roots[id] }

// WithoutNewer is err, what Merge or Hold returned, less each entry a later
// release made: a holder that reads its own file again met those when it
// took them, and its log stops at one (Stopped).
func WithoutNewer(err error) error {
	j, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return err
	}
	var rest []error
	for _, e := range j.Unwrap() {
		if !errors.Is(e, ErrNewer) {
			rest = append(rest, e)
		}
	}
	return errors.Join(rest...)
}
