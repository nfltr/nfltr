// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package pluspass is the anonymous Plus pass (spec/PlusPass.tla): a Privacy Pass token of the
// publicly verifiable type (RFC 9578 section 6, token type 0x0002: blind
// RSA, RFC 9474 RSABSSA-SHA384-PSS-Deterministic, from
// github.com/cloudflare/circl). The issuer blind-signs passes for a verified
// purchase; it never sees a pass, so a pass the relay takes cannot be
// linked to the purchase it came from. A pass names no relay (its token
// challenge, RFC 9577 section 2.1, has an empty origin_info): relays are
// ephemeral, so any listed relay takes it and asks the issuer, which holds
// the one spent set (spec/PlusPass.tla; Issuer.Spend).
//
// A key is a tier and an epoch; its passes give a share the key's cap.
// Keys are published in the signed relay list (relaylist "plus_keys"); the
// relay reads the same entries from its own file.
package pluspass

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

// TokenType is RFC 9578's publicly verifiable token type (blind RSA, 2048-bit).
const TokenType = 0x0002

// IssuerName is the token challenge's issuer_name.
const IssuerName = "pass.nfltr.xyz"

const (
	nonceLen = 32
	nk       = 256 // the authenticator: a 2048-bit RSA signature
	inputLen = 2 + nonceLen + 32 + 32
	// TokenLen is a pass's length in bytes.
	TokenLen = inputLen + nk
)

var variant = blindrsa.SHA384PSSDeterministic

// Key is a published issuer key: a tier and an epoch. Unknown JSON fields
// are ignored (a later version may add some).
type Key struct {
	Tier    string    `json:"tier"`    // "plus" or "oneoff"
	Epoch   int       `json:"epoch"`   // the issuer's key epoch (Plus: the calendar month it signs in, YYYYMM, UTC)
	Expires time.Time `json:"expires"` // after it the relay refuses the key's passes and forgets their nullifiers
	Cap     int64     `json:"cap"`     // the bytes one share of this tier carries through the relay
	Public  []byte    `json:"public"`  // the RSA public key, PKIX DER (base64 in JSON)
}

// ID is the key's token_key_id: SHA-256 of its public key's encoding.
func (k Key) ID() [32]byte { return sha256.Sum256(k.Public) }

func (k Key) rsa() (*rsa.PublicKey, error) {
	p, err := x509.ParsePKIXPublicKey(k.Public)
	if err != nil {
		return nil, fmt.Errorf("pluspass: key %s/%d: %w", k.Tier, k.Epoch, err)
	}
	pk, ok := p.(*rsa.PublicKey)
	if !ok || pk.Size() != nk {
		return nil, fmt.Errorf("pluspass: key %s/%d is not a 2048-bit RSA key", k.Tier, k.Epoch)
	}
	return pk, nil
}

// SignKey is the issuer's private half of a published key.
type SignKey struct {
	Key
	Private *rsa.PrivateKey
	// From and Until bound when the key signs new requests (zero: always):
	// a month's key signs in its month only, so no epoch's passes are more
	// than its budget. A request it signed before is answered again until
	// the key expires.
	From, Until time.Time
}

func (k SignKey) signsAt(now time.Time) bool {
	return !now.Before(k.From) && (k.Until.IsZero() || now.Before(k.Until))
}

// Month is the Plus key epoch of t: YYYYMM, UTC.
func Month(t time.Time) int { t = t.UTC(); return t.Year()*100 + int(t.Month()) }

// NewSignKey makes a fresh 2048-bit key for tier and epoch (tests, and the
// issuer's key ceremony).
func NewSignKey(tier string, epoch int, expires time.Time, capBytes int64) (SignKey, error) {
	sk, err := rsa.GenerateKey(rand.Reader, nk*8)
	if err != nil {
		return SignKey{}, err
	}
	der, err := x509.MarshalPKIXPublicKey(&sk.PublicKey)
	if err != nil {
		return SignKey{}, err
	}
	return SignKey{Key: Key{Tier: tier, Epoch: epoch, Expires: expires.UTC(), Cap: capBytes, Public: der}, Private: sk}, nil
}

// challengeDigest is SHA-256 of the TokenChallenge (RFC 9577 section 2.1):
// no redemption context, no origin_info (a pass is for every listed relay).
func challengeDigest() [32]byte {
	b := binary.BigEndian.AppendUint16(nil, TokenType)
	b = binary.BigEndian.AppendUint16(b, uint16(len(IssuerName)))
	b = append(b, IssuerName...)
	b = append(b, 0)    // redemption_context: empty
	b = append(b, 0, 0) // origin_info: empty
	return sha256.Sum256(b)
}

// tokenInput is RFC 9578's token_type || nonce || challenge_digest || token_key_id.
func tokenInput(nonce []byte, digest, kid [32]byte) []byte {
	b := binary.BigEndian.AppendUint16(make([]byte, 0, inputLen), TokenType)
	b = append(b, nonce...)
	b = append(b, digest[:]...)
	return append(b, kid[:]...)
}

// Pending is a pass being issued: the client's blinding state.
type Pending struct {
	c     blindrsa.Client
	st    blindrsa.State
	input []byte
}

// Request makes n blinded pass requests for key k. The blinded messages
// go to the issuer; the Pendings stay with the client.
func Request(k Key, n int) ([][]byte, []*Pending, error) {
	var seed [32]byte
	_, _ = rand.Read(seed[:])
	return RequestSeed(k, n, seed)
}

// RequestSeed is Request with every random value drawn from seed
// (SHAKE256, FIPS 202, as an extendable output): the same seed, key and n
// are the same request, so a client that kept the seed asks again after a
// lost answer and gets the passes it was granted. The seed is as secret as
// the passes and is used for one request.
func RequestSeed(k Key, n int, seed [32]byte) ([][]byte, []*Pending, error) {
	random := sha3.NewSHAKE256()
	_, _ = random.Write([]byte("nfltr plus pass request\x00"))
	_, _ = random.Write(seed[:])
	pk, err := k.rsa()
	if err != nil {
		return nil, nil, err
	}
	c, err := blindrsa.NewClient(variant, pk)
	if err != nil {
		return nil, nil, err
	}
	digest, kid := challengeDigest(), k.ID()
	blinded := make([][]byte, n)
	ps := make([]*Pending, n)
	for i := range n {
		nonce := make([]byte, nonceLen)
		_, _ = random.Read(nonce)
		in := tokenInput(nonce, digest, kid)
		prep, err := c.Prepare(random, in)
		if err != nil {
			return nil, nil, err
		}
		bm, st, err := c.Blind(random, prep)
		if err != nil {
			return nil, nil, err
		}
		blinded[i], ps[i] = bm, &Pending{c: c, st: st, input: in}
	}
	return blinded, ps, nil
}

// Finalize unblinds the issuer's blind signature into the pass, checked
// against the key the request was made for: an issuer that signed with
// another key (one only this buyer gets) is caught here.
func (p *Pending) Finalize(blindSig []byte) ([]byte, error) {
	sig, err := p.c.Finalize(p.st, blindSig)
	if err != nil {
		return nil, fmt.Errorf("pluspass: the issuer's signature does not verify under the published key: %w", err)
	}
	return append(append(make([]byte, 0, TokenLen), p.input...), sig...), nil
}

// Parsed is a pass's fields.
type Parsed struct {
	Nonce  [32]byte
	Digest [32]byte
	KeyID  [32]byte
}

// Parse splits a pass; it does not verify it.
func Parse(tok []byte) (Parsed, error) {
	var p Parsed
	if len(tok) != TokenLen || binary.BigEndian.Uint16(tok) != TokenType {
		return p, ErrForged
	}
	copy(p.Nonce[:], tok[2:34])
	copy(p.Digest[:], tok[34:66])
	copy(p.KeyID[:], tok[66:98])
	return p, nil
}

func blindSigner(k SignKey) blindrsa.Signer { return blindrsa.NewSigner(k.Private) }
