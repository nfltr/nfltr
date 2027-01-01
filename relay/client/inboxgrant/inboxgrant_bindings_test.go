// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxgrant

// The bindings spec/proverif/inbox_grant.pv relies on, against the real
// code: each BIND:<id> the model lists has one row here that changes just
// what the attacker can change of an honest exchange and requires a refusal.
// `make spec-bindings`.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/nfltr/nfltr/relay/client/internal/modelbind"
)

// replay is a peer that says the same bytes whatever it is asked.
type replay struct {
	io.Reader
	io.Writer
}

var bindings = map[string]func(t *testing.T){
	// DOOR's key against the QR's fingerprint, and against the address.
	"ig.fp": func(t *testing.T) {
		key, a := newInbox(t)
		other, oa := newInbox(t)
		dev := newDevice(t)
		q := QR{SID: [16]byte{1}, FP: Fingerprint(pub(key))}
		me := Device{Name: "phone", Key: pub(dev)}
		i, d := wires()
		if _, _, _, err := pairing(t, i, d, q, Door{Name: "nas", Address: oa.String(), Key: pub(other)}, other, me); !errors.Is(err, ErrOtherKey) {
			t.Errorf("an inbox with another key than the QR's: %v", err)
		}
		i, d = wires()
		if _, _, _, err := pairing(t, i, d, q, Door{Name: "nas", Address: oa.String(), Key: pub(key)}, key, me); !errors.Is(err, ErrOtherKey) {
			t.Errorf("the QR's key with another machine's address: %v", err)
		}
		i, d = wires()
		if _, _, _, err := pairing(t, i, d, q, Door{Name: "nas", Address: a.String(), Key: pub(key)}, key, me); err != nil {
			t.Errorf("the honest one: %v", err)
		}
	},
	// SEEN over the session, the inbox's record and the device's record.
	"ig.seen": func(t *testing.T) {
		key, a := newInbox(t)
		_, a2 := newInbox(t)
		dev, thief := newDevice(t), newDevice(t)
		q := QR{SID: [16]byte{1}, FP: Fingerprint(pub(key))}
		me := Device{Name: "phone", Key: pub(dev), Back: a2.String()}
		door := Door{Name: "nas", Address: a.String(), Key: pub(key)}
		swap := func(d Device) func(record) record {
			return func(r record) record {
				b, _ := json.Marshal(d)
				return record{r.t, b}
			}
		}
		for name, mod := range map[string]func(record) record{
			"the thief's key":  swap(Device{Name: "phone", Key: pub(thief), Back: a2.String()}),
			"another way back": swap(Device{Name: "phone", Key: pub(dev), Back: a.String()}),
			"no way back":      swap(Device{Name: "phone", Key: pub(dev)}),
			"another name":     swap(Device{Name: "tablet", Key: pub(dev), Back: a2.String()}),
		} {
			i, d := wires()
			i.mod = mod
			if _, _, _, err := pairing(t, i, d, q, door, key, me); !errors.Is(err, ErrNotSeen) {
				t.Errorf("%s in place of the device's record: %v", name, err)
			}
		}
		i, d := wires()
		d.mod = func(r record) record {
			if r.t == recDoor {
				o := door
				o.Device = pub(thief)
				r.b, _ = json.Marshal(o)
			}
			return r
		}
		if _, _, _, err := pairing(t, i, d, q, door, key, me); !errors.Is(err, ErrNotSeen) {
			t.Errorf("the thief's key as the inbox's own device: %v", err)
		}
		i, d = wires()
		q2 := q
		q2.SID = [16]byte{9}
		done := make(chan struct{})
		go func() { defer close(done); _, _ = Invite(t.Context(), i, q2.SID, door, key) }()
		if _, err := Join(t.Context(), d, q, me); !errors.Is(err, ErrNotSeen) {
			t.Errorf("the word of another session: %v", err)
		}
		<-done
	},
	// The key a computer names long after the pairing, against the address.
	"ig.later": func(t *testing.T) {
		key, a := newInbox(t)
		other, _ := newInbox(t)
		if err := CheckSends(a, pub(key)); err != nil {
			t.Errorf("the key of the address: %v", err)
		}
		for name, k := range map[string]ed25519.PublicKey{"another machine's": pub(other), "none": nil, "a short one": pub(key)[:31]} {
			if err := CheckSends(a, k); !errors.Is(err, ErrOtherKey) {
				t.Errorf("%s: %v", name, err)
			}
		}
	},
	// The way back is the proved key's, whatever key the record names.
	"ig.back": func(t *testing.T) {
		_, a := newInbox(t)
		dev, thief := newDevice(t), newDevice(t)
		say := func(d Device) []byte { b, _ := json.Marshal(d); return b }
		me := Device{Name: "phone", Kind: KindPhone, Key: pub(dev), Back: a.String()}
		if got, err := ReadBack(say(me), pub(dev)); err != nil || got.Back != me.Back {
			t.Errorf("the honest one: %+v, %v", got, err)
		}
		if _, err := ReadBack(say(me), pub(thief)); !errors.Is(err, ErrRecord) {
			t.Errorf("a record of another's key: %v", err)
		}
		none, bad := me, me
		none.Back, bad.Back = "", "nf1.no"
		if got, err := ReadBack(say(none), pub(dev)); err != nil || got.Back != "" {
			t.Errorf("one that takes its address back: %+v, %v", got, err)
		}
		if _, err := ReadBack(say(none), pub(thief)); !errors.Is(err, ErrRecord) {
			t.Errorf("another's address taken back: %v", err)
		}
		if _, err := ReadBack(say(bad), pub(dev)); !errors.Is(err, ErrRecord) {
			t.Errorf("back %q: %v", bad.Back, err)
		}
	},
	// The proof over the address and this session's challenge, by the key
	// it names.
	"ig.proof": func(t *testing.T) {
		_, a := newInbox(t)
		_, other := newInbox(t)
		dev, thief := newDevice(t), newDevice(t)
		if _, err := session(t, a, other, dev); !errors.Is(err, ErrProof) {
			t.Errorf("a proof for another inbox: %v", err)
		}
		samePin := a
		samePin.RID = other.RID
		if _, err := session(t, a, samePin, dev); !errors.Is(err, ErrProof) {
			t.Errorf("a proof for another rid: %v", err)
		}
		sameRID := a
		sameRID.Pin = other.Pin
		if _, err := session(t, a, sameRID, dev); !errors.Is(err, ErrProof) {
			t.Errorf("a proof for another pin: %v", err)
		}
		// An old session's answer, whole, in a new one.
		var said bytes.Buffer
		ch := append([]byte(Hello), make([]byte, challengeSize)...)
		if err := Prove(replay{bytes.NewReader(ch), &said}, a, dev); err != nil {
			t.Fatal(err)
		}
		if _, err := Admit(replay{bytes.NewReader(said.Bytes()), io.Discard}, a); !errors.Is(err, ErrProof) {
			t.Errorf("an old proof again: %v", err)
		}
		// Another's key named over one's own signature.
		b := said.Bytes()
		copy(b, pub(thief))
		if _, err := Admit(replay{bytes.NewReader(b), io.Discard}, a); !errors.Is(err, ErrProof) {
			t.Errorf("a key that did not sign: %v", err)
		}
	},
}

func TestInboxGrantModelBindings(t *testing.T) {
	t.Parallel()
	model, err := os.ReadFile("../../spec/proverif/inbox_grant.pv")
	if err != nil {
		t.Fatal(err)
	}
	if err := modelbind.Check(model, regexp.MustCompile(`BIND:(ig\.[a-z]+)`), slices.Collect(maps.Keys(bindings))); err != nil {
		t.Fatal(err)
	}
	for id, row := range bindings {
		t.Run(id, row)
	}
}
