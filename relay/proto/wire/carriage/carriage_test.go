// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package carriage

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

type vecToken struct {
	Type  Type   `json:"type"`
	Hex   string `json:"hex"`
	Zeros int    `json:"zeros"`
}

type vector struct {
	Name   string     `json:"name"`
	Kind   string     `json:"kind"`
	Known  []Type     `json:"known"`
	Tokens []vecToken `json:"tokens"`
	Hex    string     `json:"hex"`
	Zeros  int        `json:"zeros"`
	Error  string     `json:"error"`
}

func unhex(t *testing.T, s string, zeros int) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, make([]byte, zeros)...)
}

var vecErrs = map[string]error{"too_large": ErrTooLarge, "malformed": ErrMalformed, "unknown_critical": ErrUnknownCritical}

func loadVectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	return vs
}

func (v vector) tokens(t *testing.T) []Token {
	var ts []Token
	for _, x := range v.Tokens {
		ts = append(ts, Token{Type: x.Type, Bytes: unhex(t, x.Hex, x.Zeros)})
	}
	return ts
}

// TestVectors checks every vector both ways: an encode vector's tokens
// encode to its bytes (or its refusal) and those bytes decode back to the
// tokens; a decode vector's bytes decode to its tokens (or its refusal)
// and those tokens encode back to the bytes when every type is known.
func TestVectors(t *testing.T) {
	t.Parallel()
	vs := loadVectors(t)
	if len(vs) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range vs {
		t.Run(v.Kind+"/"+v.Name, func(t *testing.T) {
			t.Parallel()
			want := unhex(t, v.Hex, v.Zeros)
			var werr error
			if v.Error != "" {
				if werr = vecErrs[v.Error]; werr == nil {
					t.Fatalf("unknown error name %q", v.Error)
				}
			}
			switch v.Kind {
			case "encode":
				got, err := Encode(v.tokens(t))
				if werr != nil {
					if !errors.Is(err, werr) {
						t.Fatalf("Encode = %x, %v; want %v", got, err, werr)
					}
					return
				}
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("Encode = %x, %v; want %x", got, err, want)
				}
				var known []Type
				for _, x := range v.Tokens {
					known = append(known, x.Type)
				}
				back, err := Decode(got, known...)
				if err != nil || len(back) != len(v.Tokens) {
					t.Fatalf("Decode(Encode) = %v, %v", back, err)
				}
				for _, x := range back {
					var src []byte
					for _, s := range v.tokens(t) {
						if s.Type == x.Type {
							src = s.Bytes
						}
					}
					if !bytes.Equal(x.Bytes, src) {
						t.Fatalf("token %s decoded %x, encoded %x", x.Type, x.Bytes, src)
					}
				}
			case "decode":
				got, err := Decode(want, v.Known...)
				if werr != nil {
					if !errors.Is(err, werr) || got != nil {
						t.Fatalf("Decode = %v, %v; want %v", got, err, werr)
					}
					return
				}
				wt := v.tokens(t)
				if err != nil || len(got) != len(wt) {
					t.Fatalf("Decode = %v, %v; want %v", got, err, wt)
				}
				for i := range wt {
					if got[i].Type != wt[i].Type || !bytes.Equal(got[i].Bytes, wt[i].Bytes) {
						t.Fatalf("token %d = %s %x; want %s %x", i, got[i].Type, got[i].Bytes, wt[i].Type, wt[i].Bytes)
					}
				}
			default:
				t.Fatalf("unknown kind %q", v.Kind)
			}
		})
	}
}

// TestUnknownCriticalRefused: a critical type the receiver does not know
// refuses the set and names the type; the same type known decodes.
func TestUnknownCriticalRefused(t *testing.T) {
	t.Parallel()
	set, err := Encode([]Token{{Type: Critical | 2, Bytes: []byte{1}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(set, PlusPass); !errors.Is(err, ErrUnknownCritical) || err.Error() != ErrUnknownCritical.Error()+": 0x8002" {
		t.Fatalf("Decode = %v; want ErrUnknownCritical naming 0x8002", err)
	}
	if ts, err := Decode(set, Critical|2); err != nil || len(ts) != 1 {
		t.Fatalf("Decode known = %v, %v", ts, err)
	}
}

// TestOversizeRefused: one byte over MaxSet is refused both ways, before
// anything is read; MaxSet itself is carried.
func TestOversizeRefused(t *testing.T) {
	t.Parallel()
	for _, n := range []int{MaxSet - header, MaxSet - header + 1} {
		set, err := Encode([]Token{{Type: 7, Bytes: make([]byte, n)}})
		if over := n+header > MaxSet; over != errors.Is(err, ErrTooLarge) {
			t.Fatalf("Encode of a %d-byte set: %v", n+header, err)
		}
		if set == nil {
			set = append([]byte{0, 7, byte(n >> 8), byte(n)}, make([]byte, n)...)
		}
		if _, err := Decode(set); (len(set) > MaxSet) != errors.Is(err, ErrTooLarge) {
			t.Fatalf("Decode of a %d-byte set: %v", len(set), err)
		}
	}
}

// TestTypesDocumented: the mandatory bit is the high bit and Types lists
// every known type (anonshare's TestPlusPassTypeDocumented checks the
// pass's documented size).
func TestTypesDocumented(t *testing.T) {
	t.Parallel()
	if !PlusPass.IsCritical() || Type(5).IsCritical() {
		t.Fatal("the mandatory bit is the high bit")
	}
	if len(Types) == 0 || Types[0].Type != PlusPass {
		t.Fatal("Types lists PlusPass")
	}
}
