// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package carriage is how the wire carries tokens (a Plus pass, and the
// passes, grants and certificates that come later): a token set is the
// token entries in ascending type order, each
//
//	type (2 bytes, big-endian) | length (2 bytes, big-endian) | bytes
//
// with no type twice and no empty token. A type with its high bit set
// (Critical) is critical: a receiver that does not know it refuses the
// whole set (ErrUnknownCritical: the sender needs a receiver that knows
// it); one that does not know an optional type skips its bytes. The
// mandatory bit is Babel's sub-TLV rule (RFC 8966 section 4.4); the
// ascending order makes the encoding of a set unique (as DER's SET OF).
//
// A layer that carries a set (the anonshare open) decodes the frame
// only: a token's bytes are opaque here and go to the package that owns
// the type (PlusPass: core/pluspass). The rule is in
// docs/reference/wire.md; testdata/vectors.json holds its bytes.
package carriage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// Type is a token's carriage type.
type Type uint16

// Critical is the mandatory bit: a receiver refuses a set holding a
// critical type it does not know.
const Critical Type = 0x8000

// The known types.
const (
	// PlusPass is a Plus pass (core/pluspass: an RFC 9578 token,
	// pluspass.TokenLen bytes). Critical: a relay that cannot check it
	// must not open the share at the free cap.
	PlusPass Type = Critical | 1
	// NF1Bind is a share sender's BIND of its nf1 address to its box:
	// the rid (capaddr.RIDSize
	// bytes), then its registration proof for the relay
	// (capaddr.RegistrationProof). Critical: a relay that cannot check it
	// must not budget the address as the share's.
	NF1Bind Type = Critical | 2
	// NF1Address is a share's capability nf1 address (capaddr.Format's
	// text), sealed end to end under the share's address key (send/share):
	// a relay never sees or parses it. Critical: a receiver that cannot
	// read it has no transfer to dial.
	NF1Address Type = Critical | 3
)

// Types lists every known type with what it carries
// (docs/reference/wire.md is rendered from it).
var Types = []struct {
	Type Type
	Name string
	Doc  string
}{
	{PlusPass, "plus-pass", "A Plus pass: an RFC 9578 Privacy Pass token (token type 0x0002, 354 bytes), checked and spent by the relay's pass verifier."},
	{NF1Bind, "nf1-bind", "A share sender's BIND of its one-transfer nf1 address to its box: the rid (16 bytes), then its registration proof for the relay; the relay checks the proof and budgets the address's relayed legs as the share's."},
	{NF1Address, "nf1-address", "A share's one-transfer capability nf1 address (nf1..., capaddr's text form), sent sealed end to end in the share's ADDRESS frame; never read by a relay."},
}

// IsCritical reports whether t has the mandatory bit.
func (t Type) IsCritical() bool { return t&Critical != 0 }

func (t Type) String() string { return fmt.Sprintf("0x%04x", uint16(t)) }

// MaxSet is the largest encoded set: room for a Plus pass and two
// tokens signed with ML-DSA-87 that each carry their public key
// (2 x (4627 + 2592) bytes, FIPS 204 table 2), the largest a token of
// ours may grow to once its signatures are post-quantum.
const MaxSet = 16 << 10

const header = 4

// Token is one token: its type and its bytes.
type Token struct {
	Type  Type
	Bytes []byte
}

var (
	// ErrTooLarge is a set over MaxSet bytes.
	ErrTooLarge = fmt.Errorf("the token set is over %d bytes", MaxSet)
	// ErrMalformed is a set that does not follow the frame: a cut entry,
	// an empty token, or a type out of order or twice.
	ErrMalformed = errors.New("the token set is malformed")
	// ErrUnknownCritical is a set holding a critical type the receiver
	// does not know (the error names the type).
	ErrUnknownCritical = errors.New("the token set holds a critical token type this receiver does not know")
)

// Encode is ts's set, ascending by type (nil for none).
func Encode(ts []Token) ([]byte, error) {
	ts = slices.SortedFunc(slices.Values(ts), func(a, b Token) int { return int(a.Type) - int(b.Type) })
	var b []byte
	for i, t := range ts {
		switch {
		case len(t.Bytes) == 0 || len(t.Bytes) > 0xffff:
			return nil, fmt.Errorf("%w: token %s is %d bytes", ErrMalformed, t.Type, len(t.Bytes))
		case i > 0 && ts[i-1].Type == t.Type:
			return nil, fmt.Errorf("%w: token %s twice", ErrMalformed, t.Type)
		}
		b = binary.BigEndian.AppendUint16(b, uint16(t.Type))
		b = binary.BigEndian.AppendUint16(b, uint16(len(t.Bytes))) // #nosec G115 -- <= 0xffff, checked above
		b = append(b, t.Bytes...)
	}
	if len(b) > MaxSet {
		return nil, fmt.Errorf("%w (%d)", ErrTooLarge, len(b))
	}
	return b, nil
}

// Decode reads set b and returns its tokens of the known types, in
// order; an unknown optional token is skipped, an unknown critical one
// refuses the set.
func Decode(b []byte, known ...Type) ([]Token, error) {
	if len(b) > MaxSet { // before reading any entry
		return nil, fmt.Errorf("%w (%d)", ErrTooLarge, len(b))
	}
	var out []Token
	last := -1
	for len(b) > 0 {
		if len(b) < header {
			return nil, fmt.Errorf("%w: %d bytes left, a header is %d", ErrMalformed, len(b), header)
		}
		t, n := Type(binary.BigEndian.Uint16(b)), int(binary.BigEndian.Uint16(b[2:]))
		switch {
		case int(t) <= last:
			return nil, fmt.Errorf("%w: token %s out of order or twice", ErrMalformed, t)
		case n == 0 || len(b)-header < n:
			return nil, fmt.Errorf("%w: token %s says %d bytes, %d follow", ErrMalformed, t, n, len(b)-header)
		}
		last = int(t)
		switch {
		case slices.Contains(known, t):
			out = append(out, Token{Type: t, Bytes: b[header : header+n]})
		case t.IsCritical():
			return nil, fmt.Errorf("%w: %s", ErrUnknownCritical, t)
		}
		b = b[header+n:]
	}
	return out, nil
}

// Find is the bytes of ts's token of type t, nil without one.
func Find(ts []Token, t Type) []byte {
	for _, x := range ts {
		if x.Type == t {
			return x.Bytes
		}
	}
	return nil
}
