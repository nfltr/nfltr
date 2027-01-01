// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// A checkpoint (the design's
// question 1, answer (a); spec/rootheld/MemberLog.tla Cp, CpValid,
// CpTakes, Fresh): the root or a delegated admin signs the head of the log
// it holds, the number of the root's CRL of issuers it holds and the
// newest numbers it knows of the lists the root signs (Numbers;
// spec/rootheld/RulesFloor.tla Sign), with the time it signed and a life of at most MaxCheckpointLife. A serving machine
// admits nothing once its newest checkpoint has lapsed, and takes one only
// when it holds what it names, so a removal or an issuer's revocation that
// the relay and the issuer withhold from it is refused at most a life
// after it was made: every checkpoint signed after it names it, every one
// signed before has lapsed. A checkpoint is no log entry (it extends no
// chain and is never merged): it is a signed statement about one.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"time"
)

// CheckpointPrefix is the domain separation of a checkpoint's signature
// (never a log entry's, Prefix). The form before it (V 1) named no Numbers:
// none is read (ErrOldCheckpoint), or a machine not updated yet would keep
// a relay supplied with checkpoints that say nothing of the rules.
const CheckpointPrefix = "nfltr-org-checkpoint-v2\x00"

// checkpointV is a checkpoint's V.
const checkpointV = 2

// MaxCheckpointLife is the longest life a verifier takes (the owner's 7
// days); CheckpointRenew the age at which an admin machine signs a new one
// (nfltr daemon, every hour after); CheckpointWarn the age from which the
// agent and nfltr org status warn that no admin machine has renewed;
// MaxCheckpointAhead how far after its holder's clock a checkpoint may be
// dated (a signer's clock running fast): one dated later is not taken,
// since it would lapse a life after its date, not after now, and no honest
// renewal would be newer until then (Checkpoint.Ahead).
const (
	MaxCheckpointLife  = 7 * 24 * time.Hour
	MaxCheckpointAhead = 5 * time.Minute
	CheckpointRenew    = 3 * 24 * time.Hour
	CheckpointWarn     = 5 * 24 * time.Hour
)

// Ahead reports whether c is dated more than MaxCheckpointAhead after now,
// its holder's clock. c is a parsed one (ParseCheckpoint).
func (c *Checkpoint) Ahead(now time.Time) bool {
	return c.Time().After(now.Add(MaxCheckpointAhead)) // AHEAD: a checkpoint is dated no later than its holder's clock
}

// ErrCheckpoint: a line that is no well-formed checkpoint, or one the log
// held does not support (its org, its head, its signer).
var ErrCheckpoint = errors.New("orglog: bad checkpoint")

// ErrOldCheckpoint (an ErrCheckpoint): one an nfltr before v2.1.142 signed.
var ErrOldCheckpoint = fmt.Errorf("%w: it names no version of the organisation's access rules and members, as an nfltr before v2.1.142 signs it: update nfltr on the organisation's admin machine (where nfltr org init ran), whose daemon then signs one that does", ErrCheckpoint)

// Numbers are the numbers of the two lists the organisation's root signs:
// Rules its access rules' (orgid.Policy), Version the version's of rules
// and members a relay renews machines by (orghosted.Delegation); 0: none
// signed. A checkpoint names the newest its signer knows, each machine
// keeps the highest it was shown (orgid.Verifier.Newest) and goes by no
// older list (spec/rootheld/RulesFloor.tla NoOlder).
type Numbers struct {
	Rules   int64 `json:"rules"`
	Version int64 `json:"version"`
}

// MaxNumber is the highest number a checkpoint names: an admin's stolen key
// can name any, and the root always has higher ones left to sign its next
// lists by.
const MaxNumber = 1 << 62

// Max is the higher of each number of a and b.
func (a Numbers) Max(b Numbers) Numbers {
	return Numbers{Rules: max(a.Rules, b.Rules), Version: max(a.Version, b.Version)}
}

// Checkpoint is one checkpoint line. Issuers is the decimal number of the
// root's CRL of issuers its signer held ("0": none); Numbers the newest
// its signer knows of the root's lists (always written: 0 is said); CRL the newest issuer
// CRL number it held (omitted: none; the relay server's
// spec/HostedIssuer/HostedRemove.tla Checkpoint); At is RFC 3339 in UTC
// to the second; Life is in seconds.
type Checkpoint struct {
	V       int    `json:"v"`
	Org     string `json:"org"`
	Head    string `json:"head"`
	N       uint64 `json:"n"`
	Issuers string `json:"issuers"`
	CRL     string `json:"crl,omitempty"`
	Numbers
	At   string `json:"at"`
	Life int64  `json:"life"`
	By   string `json:"by"`
	Sig  string `json:"sig,omitempty"`

	line, signed []byte
	at           time.Time
	issuers      *big.Int
	crl          int64
}

// NewCheckpoint is the checkpoint of l's head, the CRL of issuers
// numbered issuers (nil: none) and the root's lists newest at now, with
// the longest life, for SignCheckpoint. A number above MaxNumber is named
// as MaxNumber.
func NewCheckpoint(l *Log, issuers *big.Int, newest Numbers, now time.Time) Checkpoint {
	head, n := l.Head()
	is := "0"
	if issuers != nil {
		is = issuers.String()
	}
	newest = Numbers{Rules: min(newest.Rules, MaxNumber), Version: min(newest.Version, MaxNumber)}
	return Checkpoint{V: checkpointV, Org: l.org, Head: head, N: n, Issuers: is, Numbers: newest, At: now.UTC().Format(time.RFC3339),
		Life: int64(MaxCheckpointLife / time.Second)}
}

func (c *Checkpoint) unsigned() ([]byte, error) {
	u := *c
	u.Sig = ""
	return encode(&u)
}

// SignCheckpoint completes c (By from s's key; Sig) and returns its line.
func SignCheckpoint(s crypto.Signer, c Checkpoint) ([]byte, error) {
	id, err := KeyID(s.Public())
	if err != nil {
		return nil, err
	}
	c.By, c.Sig = id, ""
	u, err := c.unsigned()
	if err != nil {
		return nil, err
	}
	var opts crypto.SignerOpts = crypto.SHA256
	if _, ok := s.Public().(ed25519.PublicKey); ok {
		opts = crypto.Hash(0)
	}
	sig, err := crypto.SignMessage(s, rand.Reader, append([]byte(CheckpointPrefix), u...), opts)
	if err != nil {
		return nil, err
	}
	c.Sig = base64.StdEncoding.EncodeToString(sig)
	return encode(&c)
}

// ParseCheckpoint reads one checkpoint line in its canonical form. Its
// signature and signer are CheckCheckpoint's, against a log.
func ParseCheckpoint(line []byte) (*Checkpoint, error) {
	var c Checkpoint
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCheckpoint, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: data after it", ErrCheckpoint)
	}
	if c.V == 1 {
		return nil, ErrOldCheckpoint
	}
	if c.V != checkpointV || c.Sig == "" || !isID(c.Org) || !isID(c.Head) || !isID(c.By) || c.N == 0 {
		return nil, fmt.Errorf("%w: bad v, sig, org, head, by or n", ErrCheckpoint)
	}
	if c.Life <= 0 || c.Life > int64(MaxCheckpointLife/time.Second) {
		return nil, fmt.Errorf("%w: life %ds is not within (0, %s]", ErrCheckpoint, c.Life, MaxCheckpointLife)
	}
	at, err := time.Parse(time.RFC3339, c.At)
	if err != nil || at.UTC().Format(time.RFC3339) != c.At {
		return nil, fmt.Errorf("%w: at %q is not RFC 3339 UTC", ErrCheckpoint, c.At)
	}
	is, ok := new(big.Int).SetString(c.Issuers, 10)
	if !ok || is.Sign() < 0 || is.String() != c.Issuers {
		return nil, fmt.Errorf("%w: issuers %q", ErrCheckpoint, c.Issuers)
	}
	if c.Rules < 0 || c.Rules > MaxNumber || c.Version < 0 || c.Version > MaxNumber {
		return nil, fmt.Errorf("%w: rules %d or version %d is not within [0, %d]", ErrCheckpoint, c.Rules, c.Version, int64(MaxNumber))
	}
	var crl int64
	if c.CRL != "" {
		n, err := strconv.ParseInt(c.CRL, 10, 64)
		if err != nil || n < 1 || strconv.FormatInt(n, 10) != c.CRL {
			return nil, fmt.Errorf("%w: crl %q", ErrCheckpoint, c.CRL)
		}
		crl = n
	}
	if b, err := encode(&c); err != nil || !bytes.Equal(b, line) {
		return nil, fmt.Errorf("%w: not in its canonical form", ErrCheckpoint)
	}
	u, err := c.unsigned()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCheckpoint, err)
	}
	c.line, c.signed, c.at, c.issuers, c.crl = bytes.Clone(line), append([]byte(CheckpointPrefix), u...), at, is, crl
	return &c, nil
}

// Line is the checkpoint's exact bytes.
func (c *Checkpoint) Line() []byte { return bytes.Clone(c.line) }

// Time is when it was signed (its signer's clock).
func (c *Checkpoint) Time() time.Time { return c.at }

// Until is when it lapses: At plus Life.
func (c *Checkpoint) Until() time.Time { return c.at.Add(time.Duration(c.Life) * time.Second) }

// IssuersNumber is the number of the CRL of issuers it names (0: none).
func (c *Checkpoint) IssuersNumber() *big.Int { return new(big.Int).Set(c.issuers) }

// CRLNumber is the newest issuer CRL number its signer held (0: none).
func (c *Checkpoint) CRLNumber() int64 { return c.crl }

// CheckCheckpoint: c is of l's organisation, names a head l holds at the
// end of a chain of entries it takes, valid or passed over (on any branch:
// the checkpoint names the chain, Anchor), and is signed by the root or an admin of that chain's
// state no valid entry l holds revokes (MemberLog.tla CpValid: an
// undelegated or removed admin's and a rotated-out root's checkpoints are
// refused, whatever they name; the issuer, the relay and a machine sign
// none).
func (l *Log) CheckCheckpoint(c *Checkpoint) error {
	st, err := l.supports(c)
	if err == nil && !l.trusts(st) {
		return fmt.Errorf("%w: names head %s, of a chain without the rotation to the root this machine trusts", ErrCheckpoint, short(c.Head))
	}
	return err
}

// supports is CheckCheckpoint, whatever root the holder trusts, and the state
// at the head c names.
func (l *Log) supports(c *Checkpoint) (*State, error) {
	if c.Org != l.org {
		return nil, fmt.Errorf("%w: of organisation %s, not %s", ErrCheckpoint, short(c.Org), short(l.org))
	}
	res := l.result()
	h := l.entries[c.Head]
	if h == nil {
		return nil, fmt.Errorf("%w: names head %s, which this log does not hold", ErrCheckpoint, short(c.Head))
	}
	if h.N != c.N {
		return nil, fmt.Errorf("%w: names head %s at n %d, which is at %d", ErrCheckpoint, short(c.Head), c.N, h.N)
	}
	if !res.valid[h.id] && !res.passed[h.id] { // PASTREFUSED: a refused entry on the way is passed over, by this holder alone
		return nil, fmt.Errorf("%w: names head %s, which ends no chain of valid entries this log holds", ErrCheckpoint, short(c.Head))
	}
	if l.besideStanding(res, h) { // STANDS: whoever signed it, its chain is not the one the holder's key changes are on
		return nil, fmt.Errorf("%w: names head %s, of a chain without entry %d, which replaced a key of the organisation", ErrCheckpoint, short(c.Head), res.stands[len(res.stands)-1].N)
	}
	st := l.stateOn(h)
	for e := h; e != nil; e = l.entries[e.Prev] {
		if res.passed[e.id] { // AWAYTHERE: whom an entry of its own chain put out signs none for it
			st.takeHere(e)
		}
	}
	if _, admin := st.Admins[c.By]; c.By != st.Root && !admin {
		return nil, fmt.Errorf("%w: signed by %s, neither the root nor an admin", ErrCheckpoint, short(c.By))
	}
	for _, r := range res.revoked[c.By] {
		if res.valid[r] {
			return nil, fmt.Errorf("%w: signed by %s, which entry %d revokes", ErrCheckpoint, short(c.By), l.entries[r].N)
		}
	}
	pub := st.keys[c.By]
	if pub == nil {
		return nil, fmt.Errorf("%w: no key for %s", ErrCheckpoint, short(c.By))
	}
	e := Entry{By: c.By, Sig: c.Sig, signed: c.signed}
	if err := e.Verify(pub); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCheckpoint, err)
	}
	return st, nil
}

// stateOn is the state after h, an entry valid or passed over, on its own branch.
func (l *Log) stateOn(h *Entry) *State {
	var branch []*Entry
	for e := h; e != nil; e = l.entries[e.Prev] {
		branch = append(branch, e)
	}
	st, parent, n := newState(), "", uint64(0)
	for i := len(branch) - 1; i >= 0; i-- {
		l.step(st, branch[i], parent, n)
		parent, n = branch[i].id, branch[i].N
	}
	return st
}
