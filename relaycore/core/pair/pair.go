// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package pair is the record protocol that pairs a computer to a person by
// a QR (spec/PairQr.tla,
// spec/proverif/pair_qr.pv). It runs over a Channel: the anon-share
// mailbox (kind=pair) after its PAKE and key confirmation. The computer
// offers its machine key (OFFER), takes one COMMIT of the claimer's org
// root, only then reveals a fresh nonce signed by its machine key (REVEAL),
// and takes a BUNDLE only of the committed root. The phone checks the
// offered key against the QR's fingerprint and the REVEAL against the
// offered key. Both derive the same four confirm words from (root, sid,
// secret, nonce). It links nothing but the standard library.
package pair

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Life is how long a QR lives unclaimed, and the computer's own timer.
const Life = 10 * time.Minute

const (
	revealDomain = "nfltr-pair-reveal-v1\x00"
	wordsDomain  = "nfltr-pair-words-v2\x00"
)

//go:embed bip39_english.txt
var bip39English string

// wordlist is the BIP-39 English list (2048 words, 11 bits each).
var wordlist = strings.Fields(bip39English)

// Wordlist is a copy of the BIP-39 English list (the anon-share code's words).
func Wordlist() []string { return slices.Clone(wordlist) }

// The refusals. A computer-side refusal leaves it not joined; a phone-side
// one means the session is not the person's computer.
var (
	ErrFingerprint = errors.New("pair: the offered key is not the QR's computer: do not confirm on the computer; run nfltr up there for a fresh QR")
	ErrRevealSig   = errors.New("pair: the reveal is not signed by the offered key: do not confirm on the computer; run nfltr up there for a fresh QR")
	ErrNoCommit    = errors.New("pair: a record before the commit: not joined. For a fresh QR: nfltr up")
	ErrRecommit    = errors.New("pair: a second commit: not joined. For a fresh QR: nfltr up")
	ErrBundleRoot  = errors.New("pair: a bundle of another organisation than the committed one: not joined. For a fresh QR: nfltr up")
	ErrExpired     = errors.New("pair: the QR expired: not joined. For a fresh QR: nfltr up")
	ErrRecord      = errors.New("pair: a malformed record: not joined. For a fresh QR: nfltr up")
)

// RecType is a typed AEAD record's type on the pair mailbox.
type RecType string

// The pair records.
const (
	RecOffer  RecType = "OFFER"
	RecCommit RecType = "COMMIT"
	RecReveal RecType = "REVEAL"
	RecBundle RecType = "BUNDLE"
)

// Channel is the port: one PAKE-confirmed, typed AEAD record channel (the
// anon-share mailbox after CONFIRM). Recv blocks until a record or ctx ends.
type Channel interface {
	Send(ctx context.Context, t RecType, body []byte) error
	Recv(ctx context.Context) (RecType, []byte, error)
}

// Fingerprint is the SHA-256 of pub's SPKI DER.
func Fingerprint(pub crypto.PublicKey) ([32]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(der), nil
}

// four is the first 44 bits of h as four BIP-39 words.
func four(h []byte) [4]string {
	n := binary.BigEndian.Uint64(append(h[:6:6], 0, 0)) >> 20 // 44 bits
	var w [4]string
	for i := range w {
		w[i] = wordlist[(n>>(33-11*i))&2047]
	}
	return w
}

// FPWords are the four words of a machine key's fingerprint, shown beside
// the code for a phone that cannot scan the QR.
func FPWords(fp [32]byte) [4]string { return four(fp[:]) }

// Words are the confirm words: four BIP-39 words of
// SHA-256("nfltr-pair-words-v2" || 0 || rootFP || sid || secret || nonce).
// On the code path the secret is the code.
func Words(rootFP [32]byte, sid [16]byte, secret []byte, nonce [16]byte) [4]string {
	h := sha256.New()
	h.Write([]byte(wordsDomain))
	h.Write(rootFP[:])
	h.Write(sid[:])
	h.Write(secret)
	h.Write(nonce[:])
	return four(h.Sum(nil))
}

// QR is what nfltr up shows: https://<host>/p#<sid>.<secret>.<fp>, all
// three base64url in the fragment (RFC 3986 3.5: no web server sees them).
type QR struct {
	Host        string
	SID, Secret [16]byte
	FP          [32]byte
}

// NewQR draws a fresh sid and secret for the machine key machine.
func NewQR(host string, machine crypto.PublicKey) (QR, error) {
	q := QR{Host: host}
	fp, err := Fingerprint(machine)
	if err != nil {
		return QR{}, err
	}
	q.FP = fp
	// crypto/rand.Read never returns an error (it crashes the program instead)
	_, _ = rand.Read(q.SID[:])
	_, _ = rand.Read(q.Secret[:])
	return q, nil
}

var b64 = base64.RawURLEncoding.Strict()

// URL is the QR's content. Its path letter is the form's version (as a
// share link's): /p today; ParseURL answers another letter with the update step.
func (q QR) URL() string {
	return "https://" + q.Host + "/p#" + b64.EncodeToString(q.SID[:]) + "." +
		b64.EncodeToString(q.Secret[:]) + "." + b64.EncodeToString(q.FP[:])
}

// errNotQR and errNewer never quote the input: it holds the pairing secret.
var (
	errNotQR = errors.New("pair: that is not a pairing QR: scan the QR nfltr up shows")
	errNewer = errors.New("pair: that pairing QR is from a newer nfltr: update the app (or nfltr: nfltr update), then scan it again")
)

// ParseURL is the inverse of URL; a path letter other than p (and the share
// link's s and l) is a newer form, refused with the update step; anything
// else is refused. No refusal quotes the input (it holds the secret).
func ParseURL(s string) (QR, error) {
	bad := errNotQR
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		return QR{}, bad
	}
	host, path, ok := strings.Cut(rest, "/")
	if !ok || host == "" || strings.ContainsAny(host, "?#") {
		return QR{}, bad
	}
	if len(path) >= 2 && path[1] == '#' && path[0] >= 'a' && path[0] <= 'z' && !strings.ContainsRune("psl", rune(path[0])) {
		return QR{}, errNewer
	}
	frag, ok := strings.CutPrefix(path, "p#")
	if !ok {
		return QR{}, bad
	}
	parts := strings.Split(frag, ".")
	if len(parts) != 3 {
		return QR{}, bad
	}
	q := QR{Host: host}
	for i, dst := range [][]byte{q.SID[:], q.Secret[:], q.FP[:]} {
		b, err := b64.DecodeString(parts[i])
		if err != nil || len(b) != len(dst) || b64.EncodeToString(b) != parts[i] { // the decoder skips CR and LF
			return QR{}, bad
		}
		copy(dst, b)
	}
	return q, nil
}

// Offer is the computer's OFFER: its machine key (SPKI DER) and names.
type Offer struct {
	Key      []byte `json:"key"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
}

// NewOffer is the OFFER of machine key k.
func NewOffer(k crypto.PublicKey, hostname, os string) (Offer, error) {
	der, err := x509.MarshalPKIXPublicKey(k)
	return Offer{Key: der, Hostname: hostname, OS: os}, err
}

// Commit is the claimer's COMMIT: its org and root key (SPKI DER).
type Commit struct {
	Org  string `json:"org"`
	Root []byte `json:"root"`
}

// NewCommit is the COMMIT of org's root key.
func NewCommit(org string, root crypto.PublicKey) (Commit, error) {
	der, err := x509.MarshalPKIXPublicKey(root)
	return Commit{Org: org, Root: der}, err
}

// Reveal is the computer's REVEAL: a fresh nonce and its machine key's
// signature over "nfltr-pair-reveal-v1\0 || sid || nonce".
type Reveal struct {
	Nonce []byte `json:"nonce"`
	Sig   []byte `json:"sig"`
}

// Bundle is the phone's BUNDLE: what the computer needs to fetch and check
// the log entry and redeem it.
type Bundle struct {
	Org        string `json:"org"`
	RootFP     []byte `json:"root_fp"`
	RecoveryFP []byte `json:"recovery_fp"`
	Relay      string `json:"relay"`
	Person     string `json:"person"`
	LogPos     uint64 `json:"log_pos"`
}

func revealDigest(sid [16]byte, nonce []byte) [32]byte {
	return sha256.Sum256(append(append([]byte(revealDomain), sid[:]...), nonce...))
}

// Computer is the side that showed the QR. Secret is the QR's secret (on
// the code path the code); Exp is the session's expiry.
type Computer struct {
	Key          crypto.Signer // the machine key, Ed25519 (relay org/orgenrol)
	Hostname, OS string
	SID          [16]byte
	Secret       []byte
	Exp          time.Time
	Now          func() time.Time // nil: time.Now
}

// Pending is what the computer holds for the join prompt: the bundle of
// the committed root, that root, and the confirm words.
type Pending struct {
	Bundle Bundle
	Root   crypto.PublicKey
	Words  [4]string
}

func (c *Computer) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Run is PairQr's Offer and Deliver on the computer: OFFER, one COMMIT,
// REVEAL, then the BUNDLE of the committed root, all before Exp. Any other
// order ends the session not joined.
func (c *Computer) Run(ctx context.Context, ch Channel) (*Pending, error) {
	ctx, cancel := context.WithDeadline(ctx, c.Exp)
	defer cancel()
	off, err := NewOffer(c.Key.Public(), c.Hostname, c.OS)
	if err != nil {
		return nil, err
	}
	if err := sendJSON(ctx, ch, RecOffer, off); err != nil {
		return nil, c.endErr(err)
	}
	typ, body, err := ch.Recv(ctx)
	if err != nil {
		return nil, c.endErr(err)
	}
	if typ != RecCommit {
		return nil, ErrNoCommit
	}
	if c.now().After(c.Exp) {
		return nil, ErrExpired
	}
	var cm Commit
	if json.Unmarshal(body, &cm) != nil || cm.Org == "" {
		return nil, ErrRecord
	}
	root, err := x509.ParsePKIXPublicKey(cm.Root)
	if err != nil {
		return nil, ErrRecord
	}
	rootFP := sha256.Sum256(cm.Root)
	// the nonce exists only now, after the root is fixed
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	sum := revealDigest(c.SID, nonce[:])
	sig, err := c.Key.Sign(rand.Reader, sum[:], crypto.Hash(0)) // Ed25519 signs the digest as its message
	if err != nil {
		return nil, err
	}
	if err := sendJSON(ctx, ch, RecReveal, Reveal{Nonce: nonce[:], Sig: sig}); err != nil {
		return nil, c.endErr(err)
	}
	typ, body, err = ch.Recv(ctx)
	if err != nil {
		return nil, c.endErr(err)
	}
	switch {
	case typ == RecCommit:
		return nil, ErrRecommit
	case typ != RecBundle:
		return nil, ErrRecord
	case c.now().After(c.Exp):
		return nil, ErrExpired
	}
	var b Bundle
	if json.Unmarshal(body, &b) != nil {
		return nil, ErrRecord
	}
	if string(b.RootFP) != string(rootFP[:]) || b.Org != cm.Org {
		return nil, ErrBundleRoot
	}
	return &Pending{Bundle: b, Root: root, Words: Words(rootFP, c.SID, c.Secret, nonce)}, nil
}

// endErr is ErrExpired when the session's own deadline ended the wait.
func (c *Computer) endErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) && !c.now().Before(c.Exp) {
		return ErrExpired
	}
	return err
}

func sendJSON(ctx context.Context, ch Channel, t RecType, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return ch.Send(ctx, t, b)
}

// Phone is the claimer side, an approver of Org whose root is Root. FP is
// the QR's fingerprint; nil on the code path, where the person compares
// the offered key's FPWords with the computer's screen.
type Phone struct {
	SID    [16]byte
	Secret []byte
	FP     *[32]byte
	Org    string
	Root   crypto.PublicKey
}

// Offered is the computer's checked OFFER.
type Offered struct {
	Offer   Offer
	Key     ed25519.PublicKey
	FPWords [4]string
}

// ReadOffer takes the OFFER and, on the QR path, refuses a key whose
// fingerprint is not the QR's (PairQr Approve: offer[s] = qr[s].comp).
func (p *Phone) ReadOffer(ctx context.Context, ch Channel) (*Offered, error) {
	typ, body, err := ch.Recv(ctx)
	if err != nil {
		return nil, err
	}
	var o Offer
	if typ != RecOffer || json.Unmarshal(body, &o) != nil {
		return nil, ErrRecord
	}
	fp := sha256.Sum256(o.Key)
	if p.FP != nil && fp != *p.FP {
		return nil, ErrFingerprint
	}
	pub, err := x509.ParsePKIXPublicKey(o.Key)
	k, ok := pub.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, fmt.Errorf("%w (the machine key is not Ed25519)", ErrRecord)
	}
	return &Offered{Offer: o, Key: k, FPWords: FPWords(fp)}, nil
}

// Commit sends the COMMIT of the phone's root, takes the REVEAL, refuses
// one not signed by the offered key, and returns the confirm words to show.
func (p *Phone) Commit(ctx context.Context, ch Channel, o *Offered) ([4]string, error) {
	cm, err := NewCommit(p.Org, p.Root)
	if err != nil {
		return [4]string{}, err
	}
	if err := sendJSON(ctx, ch, RecCommit, cm); err != nil {
		return [4]string{}, err
	}
	typ, body, err := ch.Recv(ctx)
	if err != nil {
		return [4]string{}, err
	}
	var r Reveal
	if typ != RecReveal || json.Unmarshal(body, &r) != nil || len(r.Nonce) != 16 {
		return [4]string{}, ErrRecord
	}
	sum := revealDigest(p.SID, r.Nonce)
	if !ed25519.Verify(o.Key, sum[:], r.Sig) {
		return [4]string{}, ErrRevealSig
	}
	var nonce [16]byte
	copy(nonce[:], r.Nonce)
	return Words(sha256.Sum256(cm.Root), p.SID, p.Secret, nonce), nil
}

// SendBundle hands the computer its join bundle, after the log took the
// pair act.
func (p *Phone) SendBundle(ctx context.Context, ch Channel, b Bundle) error {
	return sendJSON(ctx, ch, RecBundle, b)
}
