// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package phonebuffer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"

	"github.com/nfltr/nfltr/relay/client/capaddr"
)

// MaxNotice is the most computers that a notice names.
const MaxNotice = 8

const (
	noticeVersion = 1
	sealSize      = 1216 // KEM's public key
)

// Notice is the one field by which a phone tells a sender of the computers that
// keep files for it, at a pairing (PAIRED) or at a later look: their Deposits, in
// the phone's order. In either answer it is one more JSON field, which a reader
// from before it leaves out.
//
// It has at most MaxRecord bytes, as the answer's small message needs. A sealing
// key alone has 1,216, so what the Deposits have in common is there once: a
// version, the sealing key, Transfer and Made; then of each its signature,
// Computer, Address without its version and check, Space, Hold, Keep and
// Expires. Both ends of a pairing know the phone's key and the sender's. A relay
// that is the one before's is left out.
type Notice struct {
	Buffer []byte `json:"buffer,omitempty"`
}

// PackNotice is a notice of the first of signed, Deposits of one phone for one
// sender that differ in nothing but their computer, as many as fit (none: nil).
func PackNotice(phone ed25519.PublicKey, signed [][]byte) ([]byte, error) {
	var b []byte
	var first Deposit
	relay := ""
	for n, s := range signed {
		d, err := OpenDeposit(s, phone)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			first = d
			b = append([]byte{noticeVersion}, d.Seal...)
			b = binary.AppendUvarint(binary.AppendUvarint(b, uint64(d.Transfer)), uint64(d.Made)) // #nosec G115 -- ok checked both
		}
		if !bytes.Equal(d.Seal, first.Seal) || !d.Sender.Equal(first.Sender) || d.Transfer != first.Transfer || d.Made != first.Made {
			return nil, ErrRecord
		}
		a, _ := capaddr.Parse(d.Address) // never fails: ok parsed it
		one := append(bytes.Clone(s[:ed25519.SignatureSize]), d.Computer...)
		if a.Relay == relay {
			one = append(one, 0)
		} else {
			one = append(append(one, byte(len(a.Relay))), a.Relay...) // #nosec G115 -- 255 at most
		}
		one = append(append(append(one, a.RID[:]...), a.Pin[:]...), a.Secret[:]...)
		one = binary.AppendUvarint(binary.AppendUvarint(one, uint64(d.Space)), uint64(d.Hold)) // #nosec G115 -- ok checked both
		keep := byte(0)
		if d.Keep {
			keep = 1
		}
		one = binary.AppendUvarint(append(one, keep), uint64(d.Expires)) // #nosec G115 -- ok checked it
		if n == MaxNotice || len(b)+len(one) > MaxRecord {
			break
		}
		b, relay = append(b, one...), a.Relay
	}
	return b, nil
}

// OpenNotice is what PackNotice packed for sender: each Deposit as the phone
// signed it, which is what its computer is shown. One bad one refuses all.
func OpenNotice(b []byte, phone, sender ed25519.PublicKey) (signed [][]byte, all []Deposit, err error) {
	if len(b) > MaxRecord || len(b) < 1+sealSize || b[0] != noticeVersion {
		return nil, nil, ErrRecord
	}
	r := reader{b: b[1:]}
	common := Deposit{V: version, Phone: phone, Sender: sender, Seal: r.take(sealSize), Transfer: r.number(), Made: r.number()}
	relay := ""
	for !r.bad && len(r.b) > 0 {
		d := common
		sig := r.take(ed25519.SignatureSize)
		d.Computer = r.take(32)
		if n := r.take(1); !r.bad && n[0] > 0 {
			relay = string(r.take(int(n[0])))
		}
		a := capaddr.Address{Relay: relay}
		copy(a.RID[:], r.take(len(a.RID)))
		copy(a.Pin[:], r.take(len(a.Pin)))
		copy(a.Secret[:], r.take(len(a.Secret)))
		d.Space, d.Hold = r.number(), r.number()
		keep := r.take(1)
		d.Expires = r.number()
		if r.bad || keep[0] > 1 || len(all) == MaxNotice {
			return nil, nil, ErrRecord
		}
		d.Keep, d.Address = keep[0] == 1, a.String()
		body, err := encode(d)
		if err != nil {
			return nil, nil, err
		}
		s := append(bytes.Clone(sig), body...)
		if d, err = OpenDeposit(s, phone); err != nil {
			return nil, nil, err
		}
		signed, all = append(signed, s), append(all, d)
	}
	if r.bad || len(all) == 0 {
		return nil, nil, ErrRecord
	}
	return signed, all, nil
}

// reader takes a notice apart; bad once it was too short.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if len(r.b) < n {
		r.bad, r.b = true, nil
		return make([]byte, n)
	}
	b := r.b[:n]
	r.b = r.b[n:]
	return b
}

func (r *reader) number() int64 {
	v, n := binary.Uvarint(r.b)
	if n <= 0 || v > 1<<62 {
		r.bad, r.b = true, nil
		return 0
	}
	r.b = r.b[n:]
	return int64(v) // #nosec G115 -- bounded above
}
