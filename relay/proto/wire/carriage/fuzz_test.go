// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package carriage

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
)

// FuzzDecode feeds a token set's bytes, as a request or a sealed frame
// carries them, to Decode: no panic; a set it takes holds only known
// types, each once, in ascending order and not empty, and with every type
// known encodes back to the same bytes (the encoding of a set is unique).
func FuzzDecode(f *testing.F) {
	for _, ts := range [][]Token{
		nil,
		{{NF1Address, []byte("nf1x")}},
		{{PlusPass, []byte{1}}, {NF1Bind, []byte{2, 3}}, {1, []byte("optional")}},
	} {
		b, err := Encode(ts)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{0x80, 1, 0, 0})
	f.Add([]byte{0x80, 1, 0xff, 0xff, 1})
	f.Add([]byte{0x80, 2, 0, 1, 7, 0x80, 1, 0, 1, 7})
	f.Add(make([]byte, MaxSet+1))
	f.Fuzz(func(t *testing.T, b []byte) {
		known := []Type{PlusPass, NF1Bind, NF1Address}
		if ts, err := Decode(b, known...); err == nil {
			for i, x := range ts {
				if !slices.Contains(known, x.Type) || len(x.Bytes) == 0 || i > 0 && ts[i-1].Type >= x.Type {
					t.Fatalf("%x decoded to %v", b, ts)
				}
			}
		}
		var all []Type // every type an entry could start with
		for i := 0; i+1 < len(b) && i < 1<<10; i++ {
			all = append(all, Type(binary.BigEndian.Uint16(b[i:])))
		}
		if len(b) > 1<<10 {
			return
		}
		if ts, err := Decode(b, all...); err == nil {
			if again, err := Encode(ts); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("%x encodes back as %x, %v", b, again, err)
			}
		}
	})
}
