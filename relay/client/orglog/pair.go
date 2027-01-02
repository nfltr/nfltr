// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// Pairing a computer by a QR (relay-core spec/PairQr.tla Append, Resign,
// Lose, Replace, Standing).

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// PairActPrefix is the domain separation of a pair act: a phone app's
// approver key signs PairActPrefix || the act's canonical JSON (grant acts
// use another prefix, so neither stands for the other).
const PairActPrefix = "nfltr-org-pair-v1\x00"

// PairLife is the longest a pair act lives: the QR session's 10 minutes.
const PairLife = 10 * time.Minute

// How an approver key is removed (ApproverKeyRemove.How).
const (
	RemoveLost     = "lost"     // the machines only it vouches for end at once
	RemoveReplaced = "replaced" // refused while one has no other live sponsor
)

// PairAct is what the person's phone signs on Approve: the organisation,
// the person, the computer's machine key (SPKI, base64), the relay
// session id (16 bytes, base64url without padding) and the session's
// expiry (RFC 3339).
type PairAct struct {
	Org    string `json:"org"`
	Person string `json:"person"`
	Key    string `json:"key"`
	Sid    string `json:"sid"`
	Exp    string `json:"exp"`
}

func (a PairAct) encode() ([]byte, error) { return encode(&a) }

func (a PairAct) digest() ([]byte, error) {
	b, err := a.encode()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte(PairActPrefix), b...))
	return sum[:], nil
}

// SignPairAct is a's signature by a phone app's P-256 key, base64.
func SignPairAct(s crypto.Signer, a PairAct) (string, error) {
	d, err := a.digest()
	if err != nil {
		return "", err
	}
	sig, err := s.Sign(rand.Reader, d, crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

func verifyPairAct(pub *ecdsa.PublicKey, a PairAct, sig string) bool {
	raw, err := base64.StdEncoding.DecodeString(sig)
	d, derr := a.digest()
	return err == nil && derr == nil && ecdsa.VerifyASN1(pub, d, raw)
}

// The pair bodies.
type (
	// Pair: the act, the computer's machine name (its hostname), the
	// approving key's KeyID and its signature over the act.
	Pair struct {
		Act      PairAct `json:"act"`
		Machine  string  `json:"machine"`
		Approver string  `json:"approver"`
		Sig      string  `json:"sig"`
	}
	// PairResign: another app key of the machine's person signs the
	// machine's pair act again (a replace's take-over, a loss's re-approve).
	PairResign struct {
		Key      string `json:"key"` // the machine's KeyID
		Approver string `json:"approver"`
		Sig      string `json:"sig"`
	}
)

// pairKey is the live app approver key id of person: bound by the log,
// neither it nor its person removed (GrantBindsOwner, RemovedNeverEnrols,
// ResignLive).
func (s *State) pairKey(e *Entry, id, person string) (*ecdsa.PublicKey, error) {
	k, ok := s.ApproverKeyOf(id)
	switch {
	case !ok:
		return nil, authErr(e, "%s is no live approver key of the log", short(id))
	case !k.App():
		return nil, authErr(e, "%s is a passkey: only a phone app's key pairs", short(id))
	case k.Person != person:
		return nil, authErr(e, "the approver key is %s's, not %s's", k.Person, person)
	}
	return k.Pub, nil
}

// carrier: the root, an admin or an admitted machine of person carries a
// pair or re-sign entry (the approver key signs the act, never an entry).
func (s *State) carrier(e *Entry, person string) error {
	_, admin := s.Admins[e.By]
	m, mine := s.Machines[e.By]
	if e.By == s.Root || admin || mine && m.Person == person {
		return nil
	}
	return authErr(e, "the root, an admin or a machine of %s carries a pair act", person)
}

func (s *State) applyPair(e *Entry) error {
	var b Pair
	if err := e.decode(&b); err != nil {
		return err
	}
	a := b.Act
	if err := s.carrier(e, a.Person); err != nil {
		return err
	}
	if a.Org != s.Org {
		return authErr(e, "the act is for another organisation")
	}
	if sid, err := base64.RawURLEncoding.DecodeString(a.Sid); err != nil || len(sid) != 16 {
		return authErr(e, "a session id of 16 bytes, base64url")
	}
	if end, err := time.Parse(time.RFC3339, a.Exp); err != nil {
		return authErr(e, "exp: %v", err)
	} else if lapsed(e.at, end) { // the carrier's date; the sequencer's clock is checkPairExp's
		return authErr(e, "the pair act ended at %s, before the entry's own date", a.Exp)
	}
	pub, err := s.pairKey(e, b.Approver, a.Person)
	if err != nil {
		return err
	}
	if !verifyPairAct(pub, a, b.Sig) { // ApprovedOnly
		return authErr(e, "the act is not signed by its approver key")
	}
	if s.pairSids[a.Sid] { // SingleUse
		return authErr(e, "session %s paired already", a.Sid)
	}
	if err := s.addMachine(e, a.Key, b.Machine, a.Person, nil, nil, nil); err != nil { // KeyOnce; OwnGroupOnly: no group; no power: the act names none
		return err
	}
	_, id, _ := decodeKey(a.Key)
	m := s.Machines[id]
	m.Sponsors = []string{b.Approver}
	s.Machines[id] = m
	s.pairSids[a.Sid] = true
	s.pairActs[id] = a
	return nil
}

func (s *State) applyPairResign(e *Entry) error {
	var b PairResign
	if err := e.decode(&b); err != nil {
		return err
	}
	m, ok := s.Machines[b.Key]
	a, paired := s.pairActs[b.Key]
	if !ok || !paired {
		return authErr(e, "%s is no paired machine", short(b.Key))
	}
	if err := s.carrier(e, m.Person); err != nil {
		return err
	}
	pub, err := s.pairKey(e, b.Approver, m.Person)
	if err != nil {
		return err
	}
	if slices.Contains(m.Sponsors, b.Approver) {
		return authErr(e, "%s vouches for %s already", short(b.Approver), m.Machine)
	}
	if !verifyPairAct(pub, a, b.Sig) {
		return authErr(e, "the re-sign is not the approver key's signature over %s's pair act", m.Machine)
	}
	m.Sponsors = append(slices.Clone(m.Sponsors), b.Approver)
	s.Machines[b.Key] = m
	return nil
}

// sponsored: m was not paired, or a key that vouches for it stands
// (PairQr Standing).
func (s *State) sponsored(m Machine) bool {
	if len(m.Sponsors) == 0 {
		return true
	}
	return slices.ContainsFunc(m.Sponsors, func(k string) bool {
		_, ok := s.ApproverKeys[k]
		return ok && !s.Removed[k]
	})
}

// OnlySponsor is the admitted machines key alone vouches for: those a
// removal of key as lost ends, and a removal as replaced waits for.
func (s *State) OnlySponsor(key string) []Machine {
	var out []Machine
	for _, id := range slices.Sorted(maps.Keys(s.Machines)) {
		m, ok := s.Admits(id)
		if !ok || !slices.Contains(m.Sponsors, key) {
			continue
		}
		rest := m
		rest.Sponsors = slices.DeleteFunc(slices.Clone(m.Sponsors), func(k string) bool { return k == key })
		if len(rest.Sponsors) == 0 || !s.sponsored(rest) {
			out = append(out, m)
		}
	}
	return out
}

// checkRemoveHow: how is lost or replaced ("" for an entry made before
// the two existed: as lost); replaced only once no machine depends on key
// alone (ReplaceNoOutage).
func (s *State) checkRemoveHow(e *Entry, key, how string) error {
	switch how {
	case "", RemoveLost:
		return nil
	case RemoveReplaced:
		if ms := s.OnlySponsor(key); len(ms) > 0 {
			names := make([]string, len(ms))
			for i, m := range ms {
				names[i] = m.Machine
			}
			return authErr(e, "%s alone vouches for %s: re-sign them from your new phone first (Settings > Phones > Take over), then run this again", short(key), strings.Join(names, ", "))
		}
		return nil
	}
	return authErr(e, "how is %q or %q, not %q", RemoveLost, RemoveReplaced, how)
}

// checkPairExp is Log.Append's clock check of a pair entry
// (ExpiredNeverEnrols): now by exp, and exp at most PairLife after now.
func checkPairExp(e *Entry, now time.Time) error {
	var b Pair
	if err := e.decode(&b); err != nil {
		return fmt.Errorf("%w: %v", ErrEntry, err)
	}
	t, err := time.Parse(time.RFC3339, b.Act.Exp)
	if err != nil {
		return fmt.Errorf("%w: exp: %v", ErrEntry, err)
	}
	if now.After(t) || t.After(now.Add(PairLife)) {
		return fmt.Errorf("%w: the pair act's exp %s is not within %s of now", ErrExpired, b.Act.Exp, PairLife)
	}
	return nil
}
