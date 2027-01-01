// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package phonebuffer

// The bindings spec/proverif/phone_buffer.pv relies on, against the real
// code: each BIND:<id> the model lists has one row here that changes just
// what the attacker can change of an honest exchange and requires a refusal.
// `make spec-bindings`.

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/internal/modelbind"
)

var bindings = map[string]func(t *testing.T){
	// The authorisation, under the phone's key and no other's.
	"pb.deposit": func(t *testing.T) {
		d := deposit(t)
		forged, err := SignDeposit(key(9), d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDeposit(forged, pub(phone)); !errors.Is(err, ErrSignature) {
			t.Errorf("another key's authorisation: %v", err)
		}
		d.V, d.Phone = version, pub(phone)
		named, err := sign(depositDomain, key(9), d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDeposit(named, pub(phone)); !errors.Is(err, ErrSignature) {
			t.Errorf("the phone's name over another key's signature: %v", err)
		}
		good, err := SignDeposit(phone, d)
		if err != nil {
			t.Fatal(err)
		}
		more := strings.Replace(string(good), `"keep":false`, `"keep":true`, 1)
		if _, err := OpenDeposit([]byte(more), pub(phone)); more == string(good) || !errors.Is(err, ErrSignature) {
			t.Errorf("the word on a readable copy changed: %v", err)
		}
		other, err := sign(itemDomain, phone, d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDeposit(other, pub(phone)); !errors.Is(err, ErrSignature) {
			t.Errorf("signed as another kind of record: %v", err)
		}
	},
	// A copy of the authorisation in the hands of another key.
	"pb.sender": func(t *testing.T) {
		d := deposit(t)
		i, _, err := OpenItem(item(t, d))
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Takes(pub(key(9)), i, now); !errors.Is(err, ErrNotYours) {
			t.Errorf("the sender's item from a thief's session: %v", err)
		}
		if _, err := NewItem(key(9), d, 1, [32]byte{}, now, [KeySize]byte{}); !errors.Is(err, ErrNotYours) {
			t.Errorf("a thief's own item: %v", err)
		}
	},
	// The computer's key against the fingerprint the phone signed and the pin
	// of the address.
	"pb.computer": func(t *testing.T) {
		d := deposit(t)
		if err := d.CheckComputer(pub(key(9))); !errors.Is(err, ErrComputer) {
			t.Errorf("another computer: %v", err)
		}
		e := d
		e.Address = address(t, key(9), "relay.example.com")
		if err := e.CheckComputer(pub(computer)); !errors.Is(err, ErrComputer) {
			t.Errorf("another machine's address: %v", err)
		}
		if err := e.CheckComputer(pub(key(9))); !errors.Is(err, ErrComputer) {
			t.Errorf("another machine at its own address: %v", err)
		}
		if err := d.CheckComputer(nil); !errors.Is(err, ErrComputer) {
			t.Errorf("no key: %v", err)
		}
	},
	// The envelope, under its sender's key, whole.
	"pb.item": func(t *testing.T) {
		d := deposit(t)
		b := item(t, d)
		for from, to := range map[string]string{`"keep":false`: `"keep":true`, `"size":1000`: `"size":1001`} {
			c := strings.Replace(string(b), from, to, 1)
			if _, _, err := OpenItem([]byte(c)); c == string(b) || !errors.Is(err, ErrSignature) {
				t.Errorf("%s in place of %s: %v", to, from, err)
			}
		}
		i, _, err := OpenItem(b)
		if err != nil {
			t.Fatal(err)
		}
		forged, err := sign(itemDomain, key(9), i)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := OpenItem(forged); !errors.Is(err, ErrSignature) {
			t.Errorf("another key's envelope under the sender's name: %v", err)
		}
	},
	// The item's key, sealed to the phone and for this envelope only.
	"pb.seal": func(t *testing.T) {
		i, _, err := OpenItem(item(t, deposit(t)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := i.Unseal(sealKey(t, 9)); !errors.Is(err, ErrSealed) {
			t.Errorf("another key opens it: %v", err)
		}
		for name, mod := range map[string]func(*Item){
			"another phone's name":  func(i *Item) { i.To = pub(key(9)) },
			"another sender's name": func(i *Item) { i.From = pub(key(9)) },
			"another size":          func(i *Item) { i.Size++ },
			"other bytes":           func(i *Item) { i.Hash = make([]byte, 32) },
			"a later end":           func(i *Item) { i.Expires++ },
			"a readable copy":       func(i *Item) { i.Keep = true },
			"another sealed key":    func(i *Item) { i.Key = slices.Clone(i.Key); i.Key[len(i.Key)-1] ^= 1 },
		} {
			c := i
			mod(&c)
			if _, err := c.Unseal(sealKey(t, 4)); !errors.Is(err, ErrSealed) {
				t.Errorf("%s: %v", name, err)
			}
		}
	},
	// The sealed bytes, each part under the item's key, in its place.
	"pb.parts": func(t *testing.T) {
		s, _ := sample(t)
		b := bytesOf(t, s)
		if err := whole(itemKey, b); err != nil {
			t.Fatal(err)
		}
		if c, err := OpenContents(itemKey, bytes.NewReader(b), s.Size); err != nil || !slices.Equal(c.Files, s.files) {
			t.Errorf("the names, folders and times are not the sender's: %v", err)
		}
		if err := whole([KeySize]byte{1}, b); !errors.Is(err, ErrPart) {
			t.Errorf("under another key: %v", err)
		}
		for name, c := range map[string][]byte{
			"a changed list": slices.Concat(b[:NonceSize+40], []byte{b[NonceSize+40] ^ 1}, b[NonceSize+41:]),
			"a changed part": append(slices.Clone(b[:len(b)-1]), b[len(b)-1]^1),
			"parts swapped":  slices.Concat(b[:NonceSize], partOf(b, 1), partOf(b, 0), b[NonceSize+2*sealedPart:]),
		} {
			if err := whole(itemKey, c); !errors.Is(err, ErrPart) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if err := whole(itemKey, b[:NonceSize+2*sealedPart]); err == nil {
			t.Error("a part of it was taken as the whole")
		}
	},
	// The items of the key this session proved, and nobody else's.
	"pb.fetch": func(t *testing.T) {
		i, _, err := OpenItem(item(t, deposit(t)))
		if err != nil {
			t.Fatal(err)
		}
		g := fetchGrant()
		for name, k := range map[string]ed25519.PrivateKey{"a stranger": key(9), "the sender": sender} {
			if err := g.May(pub(k), i, now); !errors.Is(err, ErrNotYours) {
				t.Errorf("%s: %v", name, err)
			}
			own := g
			own.Device = pub(k)
			if err := own.May(pub(k), i, now); !errors.Is(err, ErrNotYours) {
				t.Errorf("%s with a grant of its own: %v", name, err)
			}
		}
		if err := g.May(pub(phone), i, time.Unix(g.Expires, 0)); !errors.Is(err, ErrOver) {
			t.Errorf("a grant that is over: %v", err)
		}
		g.Revoked = 1
		if err := g.May(pub(phone), i, now); !errors.Is(err, ErrOver) {
			t.Errorf("a grant that was ended: %v", err)
		}
	},
	// The receipt, under the addressee's key, for this item.
	"pb.receipt": func(t *testing.T) {
		d := deposit(t)
		b, other := item(t, d), item(t, d)
		_, id, err := OpenItem(b)
		if err != nil {
			t.Fatal(err)
		}
		for name, k := range map[string]ed25519.PrivateKey{"the computer": computer, "the sender": sender, "a stranger": key(9)} {
			r, err := sign(receiptDomain, k, Receipt{version, id[:], false, now.Unix()})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := OpenReceipt(r, b); !errors.Is(err, ErrSignature) {
				t.Errorf("signed by %s: %v", name, err)
			}
		}
		r, err := SignReceipt(phone, b, 1000, [32]byte{5}, false, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenReceipt(r, other); !errors.Is(err, ErrNotYours) {
			t.Errorf("for the same file sent again: %v", err)
		}
		later := strings.Replace(string(r), `"at":18`, `"at":19`, 1)
		if _, err := OpenReceipt([]byte(later), b); later == string(r) || !errors.Is(err, ErrSignature) {
			t.Errorf("another time: %v", err)
		}
		kept, err := sign(receiptDomain, phone, Receipt{version, id[:], true, now.Unix()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenReceipt(kept, b); !errors.Is(err, ErrKeep) {
			t.Errorf("kept, where the sender was told of no copy: %v", err)
		}
	},
	// What became of an item, to the sender that the authorisation names, and of its
	// own items alone.
	"pb.ask": func(t *testing.T) {
		d := deposit(t)
		if err := d.Asks(pub(key(9)), now); !errors.Is(err, ErrNotYours) {
			t.Errorf("a copy of the authorisation in another's hands: %v", err)
		}
		over := time.Unix(d.Expires+d.Hold, 0)
		if err := d.Asks(pub(sender), over.Add(-time.Second)); err != nil {
			t.Errorf("while an item left under it may wait: %v", err)
		}
		if err := d.Asks(pub(sender), over); !errors.Is(err, ErrOver) {
			t.Errorf("after the last such item: %v", err)
		}
		i, _, err := OpenItem(item(t, d))
		if err != nil || !d.Of(i) {
			t.Fatalf("its own item: %v", err)
		}
		from, to := i, i
		from.From, to.To = pub(key(9)), pub(key(9))
		if d.Of(from) || d.Of(to) || d.Of(Item{}) {
			t.Error("another sender's item, one for another phone, or none, is its own")
		}
	},
	// No receipt for less than the whole item, nor a key the sender was not
	// told of.
	"pb.whole": func(t *testing.T) {
		b := item(t, deposit(t))
		for name, c := range map[string]struct {
			size int64
			hash [32]byte
		}{"a part": {999, [32]byte{5}}, "other bytes": {1000, [32]byte{6}}, "nothing": {}} {
			if _, err := SignReceipt(phone, b, c.size, c.hash, false, now); !errors.Is(err, ErrNotWhole) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if _, err := SignReceipt(phone, b, 1000, [32]byte{5}, true, now); !errors.Is(err, ErrKeep) {
			t.Errorf("a release the sender was not told of: %v", err)
		}
		if _, err := SignReceipt(key(9), b, 1000, [32]byte{5}, false, now); !errors.Is(err, ErrNotYours) {
			t.Errorf("another phone's receipt: %v", err)
		}
	},
}

func TestPhoneBufferModelBindings(t *testing.T) {
	t.Parallel()
	model, err := os.ReadFile("../../spec/proverif/phone_buffer.pv")
	if err != nil {
		t.Fatal(err)
	}
	if err := modelbind.Check(model, regexp.MustCompile(`BIND:(pb\.[a-z]+)`), slices.Collect(maps.Keys(bindings))); err != nil {
		t.Fatal(err)
	}
	for id, row := range bindings {
		t.Run(id, row)
	}
}
