// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package share

import (
	"testing"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/proto/wire/carriage"
)

// FuzzParseAddressBody feeds the sealed ADDRESS frame's plaintext, any
// sender's bytes, to the receiver: no panic; what it takes is a whole
// capability address, which reads back the same.
func FuzzParseAddressBody(f *testing.F) {
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		f.Fatal(err)
	}
	good, err := addressBody(l.Address())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add(good[:len(good)-1])
	for _, text := range []string{"nf1x", "relay.test/web", "1.2.3.4:5"} {
		b, err := carriage.Encode([]carriage.Token{{Type: carriage.NF1Address, Bytes: []byte(text)}})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := parseAddressBody(b)
		if err != nil {
			return
		}
		if got.Kind != nfnet.AddressTarget || !got.Share {
			t.Fatalf("took %x as %+v", b, got)
		}
		if _, err := capaddr.Format(got.Address); err != nil {
			t.Fatalf("took an address that has no text: %v", err)
		}
	})
}
