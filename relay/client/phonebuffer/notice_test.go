// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package phonebuffer

import (
	"bytes"
	"errors"
	"reflect"
	"strconv"
	"testing"

	"github.com/nfltr/nfltr/relay/client/inboxgrant"
)

// several are signed Deposits at n computers, each at relay(its number).
func several(t *testing.T, n int, relay func(int) string) (signed [][]byte, all []Deposit) {
	t.Helper()
	for i := range n {
		d := deposit(t)
		k := key(byte(20 + i))
		fp := inboxgrant.Fingerprint(pub(k))
		d.Computer, d.Address, d.Keep = fp[:], address(t, k, relay(i)), i%2 == 1
		d.Space, d.Hold, d.Expires = d.Space<<10+int64(i), d.Hold-int64(i), d.Expires+int64(i)
		b, err := SignDeposit(phone, d)
		if err != nil {
			t.Fatal(err)
		}
		signed, all = append(signed, b), append(all, d)
	}
	return signed, all
}

// TestANoticeNamesManyComputers: eight at one relay fit, in the phone's order,
// and each comes out as the phone signed it; of more, or at relays of long names,
// the first that fit.
func TestANoticeNamesManyComputers(t *testing.T) {
	t.Parallel()
	one := func(int) string { return "relay.example.com:8443" }
	each := func(i int) string { return "relay-" + strconv.Itoa(i) + ".a-long-name.example.com:8443" }
	for _, c := range []struct {
		n, want int
		relay   func(int) string
	}{{0, 0, one}, {1, 1, one}, {2, 2, each}, {MaxNotice, MaxNotice, one}, {MaxNotice + 1, MaxNotice, one}, {MaxNotice, 7, each}} {
		signed, all := several(t, c.n, c.relay)
		b, err := PackNotice(pub(phone), signed)
		if err != nil || len(b) > MaxRecord || (len(b) == 0) != (c.n == 0) {
			t.Fatalf("%d computers: %d bytes, %v", c.n, len(b), err)
		}
		t.Logf("%d computers: %d bytes", c.want, len(b))
		if c.n == 0 {
			continue
		}
		s, ds, err := OpenNotice(b, pub(phone), pub(sender))
		if err != nil || !reflect.DeepEqual(ds, all[:c.want]) || !reflect.DeepEqual(s, signed[:c.want]) {
			t.Errorf("%d of %d computers came out, %v", len(ds), c.n, err)
		}
	}
}

// TestAChangedNoticeIsRefused: any byte of it changed or cut, for another sender,
// of another phone, or with one more.
func TestAChangedNoticeIsRefused(t *testing.T) {
	t.Parallel()
	signed, _ := several(t, 2, func(int) string { return "relay.example.com" })
	b, err := PackNotice(pub(phone), signed)
	if err != nil {
		t.Fatal(err)
	}
	for i := range b {
		c := bytes.Clone(b)
		c[i] ^= 1
		if _, _, err := OpenNotice(c, pub(phone), pub(sender)); err == nil {
			t.Errorf("byte %d changed", i)
		}
		if _, ds, err := OpenNotice(b[:i], pub(phone), pub(sender)); err == nil && len(ds) != 1 {
			t.Errorf("cut at %d", i) // between two it is a notice of the first
		}
	}
	if _, _, err := OpenNotice(b, pub(phone), pub(key(9))); !errors.Is(err, ErrSignature) {
		t.Errorf("another sender: %v", err)
	}
	if _, _, err := OpenNotice(b, pub(key(9)), pub(sender)); !errors.Is(err, ErrSignature) {
		t.Errorf("another phone: %v", err)
	}
	for n := len(signed); n <= MaxNotice; n++ {
		b = append(b, b[len(b)-(len(b)-1-sealSize)/n:]...)
	}
	if _, _, err := OpenNotice(b, pub(phone), pub(sender)); err == nil {
		t.Error("more than MaxNotice")
	}
	other := deposit(t)
	other.Made++
	s, err := SignDeposit(phone, other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PackNotice(pub(phone), [][]byte{signed[0], s}); !errors.Is(err, ErrRecord) {
		t.Errorf("two times made: %v", err)
	}
	if _, err := PackNotice(pub(key(9)), signed); !errors.Is(err, ErrSignature) {
		t.Errorf("another phone's: %v", err)
	}
}
