// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/gtank/ristretto255"
)

// CPace as draft-irtf-cfrg-cpace-21 specifies it for ristretto255 and
// SHA-512 (sections 6.2, 7.2, A.1-A.3; vectors Appendix B.3 in
// cpace_test.go). Our own code only because neither Go library computes
// the draft: filippo.io/cpace follows draft-haase-cpace-01 (HKDF generator,
// salt in the message) and github.com/bytemare/cpace its own encoding
// (hash-to-curve DSI "CPace<group>-1").
//
// Replace this port with a maintained library once one computes
// draft-irtf-cfrg-cpace-21 or its RFC (it must pass cpace_test.go's B.3
// vectors and TestCPaceDifferential). An external cryptographer's review
// is wanted but gates neither the wire freeze nor a release, because a
// later CPace change (a review's, or the RFC's if it changes any byte)
// ships as a new wire version, never as a change to a
// shipped one, negotiated by the version and both ranges that CI binds
// from wire v4 on.
const (
	cpaceDSI    = "CPaceRistretto255"
	cpaceDSIISK = "CPaceRistretto255_ISK"
	sInBytes    = 128 // SHA-512's input block
)

var errBadPoint = errors.New("anonshare: the peer's CPace message is not a valid point")

// errCPaceUsed is a CPace state used again after its ISK (its scalar is
// gone: draft section 10.9, scalars MUST NOT be reused).
var errCPaceUsed = errors.New("anonshare: a CPace state derives one key only")

// The wire: version 4 is draft-irtf-cfrg-cpace-21 with this package's
// label, CI and key confirmation: CI binds
// the version, both sides' ranges and the relay's routing id; CPace's sid
// is empty; the keyed session id is sid_output (draft 10.6); the tags are
// draft 10.4's. A PAKE frame is the version byte, the sender's own range
// (lo, hi), then the 32-byte point and the AD; the label (in CI and the
// HKDF info) names the version too, so two versions can never agree on a
// key even if the byte were stripped. Any change to what a peer reads
// after the handshake (records, stripes, frames) lands as a new version.
// Versions 1-3 (earlier CPace confirmation and records) are refused.
// This build speaks wire versions MinWire..MaxWire (one, 4); a later
// build adds its version and label and keeps 4 while installed apps need
// it (spec/WireVersion.tla).
const (
	wireVersion byte = 4
	label            = "nfltr-anon-v4 cpace-draft-21"
	pakeLen          = 3 + 32
	MinWire          = 4
	MaxWire          = 4
)

// Wire is a range of PAKE wire versions, Lo..Hi: what an app speaks, sent
// as open's and claim's "w" ([lo, hi]); a claim's answer carries the
// opener's. The zero Wire is this build's (ThisWire).
type Wire struct{ Lo, Hi int }

// ThisWire is the range this build speaks.
var ThisWire = Wire{MinWire, MaxWire}

func (w Wire) orThis() Wire {
	if w == (Wire{}) {
		return ThisWire
	}
	return w
}

func (w Wire) valid() bool { return 1 <= w.Lo && w.Lo <= w.Hi && w.Hi <= 255 }

// MarshalJSON is [lo, hi].
func (w Wire) MarshalJSON() ([]byte, error) { return json.Marshal([2]int{w.Lo, w.Hi}) }

// UnmarshalJSON reads [lo, hi].
func (w *Wire) UnmarshalJSON(b []byte) error {
	var a [2]int
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	w.Lo, w.Hi = a[0], a[1]
	return nil
}

// pickWire is the version two ranges agree on: the highest both speak
// (TLS 1.3 supported_versions, RFC 8446 4.2.1); false when none
// (WireVersion.tla Pick).
func pickWire(a, b Wire) (byte, bool) {
	v := min(a.Hi, b.Hi)
	if v < max(a.Lo, b.Lo) {
		return 0, false
	}
	return byte(v), true // #nosec G115 -- v <= a.Hi, and a range is at most 255 (Wire.valid; ThisWire is 4..4)
}

// wireMiss is the refusal of a claimer of range c for a session whose
// opener speaks o, under the relay's minimum (nil: they meet): ErrUpdate
// when the claimer is the older side, ErrPeerUpdate when the opener is
// (WireVersion.tla Claim).
func wireMiss(c, o Wire, minWire int) error {
	if c.Hi < max(minWire, o.Lo) {
		return ErrUpdate
	}
	if _, ok := pickWire(c, o); !ok {
		return ErrPeerUpdate
	}
	return nil
}

// ErrVersion is a PAKE frame of another wire version.
var ErrVersion = errors.New("the other side runs another anonymous-share protocol version; update nfltr on both sides (nfltr update) and share again")

// maxAD is the most bytes of associated data (CPace ADa/ADb, bound in
// ISK) after a PAKE frame's point: extensions, each type (1 byte) | length
// (2, big-endian) | value, of which a side ignores those it does not know
// (TLS's extensions, RFC 8446 section
// 4.2, with a 1-byte type): this version sends extPark. A later version offers a suite or a feature
// there; the relay cannot strip one, as the whole AD is in ISK. 2 KiB
// leaves room for a KEM key (ML-KEM-768's is 1184 bytes).
const maxAD = 2 << 10

// extPark is the extension of a side that knows a share's pause (park.go):
// no value. Types 1 and 2 were earlier versions'.
const extPark = 3

// adPark is this side's associated data in a session of kind: a share's says
// that this side knows a pause.
func adPark(kind Kind) []byte {
	if kind != KindShare {
		return nil
	}
	return []byte{extPark, 0, 0}
}

// adParks: ad, the other side's, has extPark (spec/proverif/share_park.pv
// query 6: the ISK binds it).
func adParks(ad []byte) bool {
	for len(ad) >= 3 {
		n := 3 + int(binary.BigEndian.Uint16(ad[1:]))
		if len(ad) < n {
			return false
		}
		if ad[0] == extPark {
			return true
		}
		ad = ad[n:]
	}
	return false
}

// versionErr is ErrVersion for a peer of range w: it names both ranges
// when the frame carried one.
func versionErr(w Wire) error {
	if !w.valid() {
		return ErrVersion
	}
	return fmt.Errorf("%w (it speaks wire %d..%d, this build %d..%d)", ErrVersion, w.Lo, w.Hi, ThisWire.Lo, ThisWire.Hi)
}

// pakeMsg is the PAKE frame body for Y and the side's associated data,
// of this build's highest version and range.
func pakeMsg(y, ad []byte) []byte { return pakeMsgV(wireVersion, ThisWire, y, ad) }

// pakeMsgV is pakeMsg of version v (the claimer's pick, the opener's echo)
// naming the sender's range w.
func pakeMsgV(v byte, w Wire, y, ad []byte) []byte {
	return append(append([]byte{v, byte(w.Lo), byte(w.Hi)}, y...), ad...) // #nosec G115 -- a range is at most 255 (Wire.valid)
}

// parsePAKE is the PAKE frame decoder: a version this build speaks and the
// sender's range, then a canonical, non-identity ristretto255 encoding
// (scalar_mult_vfy still checks K), then up to maxAD bytes of associated
// data.
func parsePAKE(b []byte) (y, ad []byte, err error) {
	_, _, y, ad, err = parsePAKEV(b)
	return y, ad, err
}

// parsePAKEV is parsePAKE with the frame's version and the sender's range
// (also on ErrVersion: the range stays at the same place in every version).
func parsePAKEV(b []byte) (v byte, w Wire, y, ad []byte, err error) {
	if len(b) >= 3 {
		w = Wire{int(b[1]), int(b[2])}
	}
	if len(b) > 0 && (b[0] < MinWire || b[0] > MaxWire) {
		return 0, w, nil, nil, versionErr(w)
	}
	y, ad, err = parsePoint(b)
	if err != nil {
		return 0, Wire{}, nil, nil, err
	}
	return b[0], w, y, ad, nil
}

func parsePoint(b []byte) (y, ad []byte, err error) {
	if len(b) < pakeLen || len(b) > pakeLen+maxAD {
		return nil, nil, errBadPoint
	}
	p, err := ristretto255.NewElement().SetCanonicalBytes(b[3:pakeLen])
	if err != nil || p.Equal(ristretto255.NewIdentityElement()) == 1 {
		return nil, nil, errBadPoint
	}
	return b[3:pakeLen], b[pakeLen:], nil
}

// prependLen is prepend_len (A.1): the LEB128 length, then data.
func prependLen(b []byte) []byte {
	out := binary.AppendUvarint(nil, uint64(len(b)))
	return append(out, b...)
}

// lvCat is lv_cat (A.2).
func lvCat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, prependLen(p)...)
	}
	return out
}

// generatorString is generator_string(G.DSI, PRS, CI, sid, s_in_bytes) (7.2).
func generatorString(prs, ci, sid []byte) []byte {
	zpad := sInBytes - 1 - len(prependLen(prs)) - len(prependLen([]byte(cpaceDSI)))
	zpad = max(zpad, 0)
	return lvCat([]byte(cpaceDSI), prs, make([]byte, zpad), ci, sid)
}

// generator is calculate_generator (7.2): element_derivation of the
// generator string's SHA-512 (ristretto255's one-way map).
func generator(prs, ci, sid []byte) *ristretto255.Element {
	gs := generatorString(prs, ci, sid) // holds the password
	h := sha512.Sum512(gs)
	clear(gs)
	defer clear(h[:])
	return ristretto255.NewElement().FromUniformBytes(h[:])
}

// cpace is one party: its secret scalar and its message Y = y*g. It
// derives one ISK (isk), then holds no secret (nil y).
type cpace struct {
	y *ristretto255.Scalar
	Y []byte
}

// newCPace takes y (nil draws one, sample_scalar) and computes Y.
func newCPace(y *ristretto255.Scalar, g *ristretto255.Element) *cpace {
	if y == nil {
		var b [64]byte
		// crypto/rand.Read never returns an error (it crashes the program instead)
		_, _ = rand.Read(b[:])
		y = ristretto255.NewScalar().FromUniformBytes(b[:])
		clear(b[:])
	}
	return &cpace{y: y, Y: ristretto255.NewElement().ScalarMult(y, g).Bytes()}
}

// k is scalar_mult_vfy(y, peer): it aborts on a non-canonical encoding and
// on the identity (6.2); errCPaceUsed after the ISK.
func (c *cpace) k(peer []byte) ([]byte, error) {
	if c.y == nil {
		return nil, errCPaceUsed
	}
	p, err := ristretto255.NewElement().SetCanonicalBytes(peer)
	if err != nil {
		return nil, errBadPoint
	}
	k := ristretto255.NewElement().ScalarMult(c.y, p)
	if k.Equal(ristretto255.NewIdentityElement()) == 1 {
		return nil, errBadPoint
	}
	return k.Bytes(), nil
}

// transcriptIR is transcript_ir (A.3.4): initiator's message first.
func transcriptIR(ya, ada, yb, adb []byte) []byte {
	return append(lvCat(ya, ada), lvCat(yb, adb)...)
}

// isk is ISK = H(lv_cat(DSI_ISK, sid, K) || transcript) (6.2), once: it
// clears the scalar and K, refused or not, so a second call errors (errCPaceUsed). A peer
// message equal to our own Y (reflected back) is refused as a bad one
// before the scalar touches it: an encoding is canonical (parsePoint, k),
// so equal bytes are the equal point.
func (c *cpace) isk(sid, peer, transcript []byte) ([]byte, error) {
	defer c.burn()
	if bytes.Equal(peer, c.Y) {
		return nil, errBadPoint
	}
	k, err := c.k(peer)
	if err != nil {
		return nil, err
	}
	in := lvCat([]byte(cpaceDSIISK), sid, k)
	clear(k)
	h := sha512.New()
	h.Write(in)
	clear(in)
	h.Write(transcript)
	return h.Sum(nil), nil
}

// sidOutput is sid_output = H("CPaceSidOutput" || transcript) (10.6): the
// session id the keys use (record AD, PATH-CONFIRM, the schedule's salt),
// from the transcript, so the relay cannot choose it.
func sidOutput(transcript []byte) []byte {
	h := sha512.New()
	h.Write([]byte("CPaceSidOutput"))
	h.Write(transcript)
	return h.Sum(nil)
}

// macKey is mac_key = H("CPaceMac" || sid || ISK) with the empty sid (10.4).
func macKey(isk []byte) []byte {
	h := sha512.New()
	h.Write([]byte("CPaceMac"))
	h.Write(isk)
	return h.Sum(nil)
}

// confirmTag is a side's key confirmation tag (10.4): HMAC-SHA512 under
// mac_key over lv_cat(Y, AD), the message the side sent. Both tags share
// mac_key, so each side refuses a peer Y equal to its own (isk) before it
// sends a tag; ISK holds both ADs, which is what makes the two sides agree
// on the peer's AD (anon_cpace.pv query 4).
func confirmTag(mk, y, ad []byte) []byte {
	m := hmac.New(sha512.New, mk)
	m.Write(lvCat(y, ad))
	return m.Sum(nil)
}

// burn clears the scalar: the state derives nothing more (errCPaceUsed).
func (c *cpace) burn() {
	if c.y != nil {
		c.y.Zero()
		c.y = nil
	}
}
