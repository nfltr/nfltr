// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// FuzzCheck feeds a relay's look at a pass what a client with no account
// sends for one, as it is and naming a published key: no panic, and nothing
// that the issuer did not sign is a pass.
func FuzzCheck(f *testing.F) {
	pk, ok := keys(f)
	v, err := NewVerifier([]Key{pk.Key, ok.Key}, IssuerClient{})
	if err != nil {
		f.Fatal(err)
	}
	v.Now = func() time.Time { return t0 }
	var id [32]byte
	for k := range v.keys {
		id = k
	}
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0}, inputLen))
	f.Add(bytes.Repeat([]byte{0xff}, TokenLen+1))
	f.Fuzz(func(t *testing.T, tok []byte) {
		if k, err := v.Check(tok); err == nil {
			t.Fatalf("%x passes as %v", tok, k)
		}
		tok = append(bytes.Clone(tok), make([]byte, TokenLen)...)[:TokenLen]
		binary.BigEndian.PutUint16(tok, TokenType)
		copy(tok[inputLen-len(id):], id[:])
		if k, err := v.Check(tok); err == nil {
			t.Fatalf("%x passes as %v", tok, k)
		}
	})
}
