// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// A Transfer that asks for a link is the count with its top bit set, which a
// service from before links refuses; without one the bytes are as before.
func TestTransferLink(t *testing.T) {
	t.Parallel()
	for ask, last := range map[[2]bool]byte{{false, false}: 4, {true, false}: 0x84, {true, true}: 0xc4} {
		link := ask[0]
		var b bytes.Buffer
		want := Transfer{ID: [16]byte{1}, Run: [8]byte{2}, Sessions: 4, Link: link, Once: ask[1]}
		if err := WriteTransfer(&b, want); err != nil {
			t.Fatal(err)
		}
		if b.Len() != 25 || b.Bytes()[24] != last {
			t.Fatalf("%x, want 25 bytes ending in %x", b.Bytes(), last)
		}
		if last > MaxSessions != link {
			t.Fatalf("an older service takes the count %d", last)
		}
		if got, err := ReadTransfer(&b); err != nil || got != want {
			t.Fatalf("%+v %v, want %+v", got, err, want)
		}
	}
}

// One that asks for a code has the bit below it set, which a service from
// before codes refuses, one that knows links too; both at once are none.
func TestTransferCode(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	want := Transfer{ID: [16]byte{1}, Run: [8]byte{2}, Sessions: 4, Code: true}
	if err := WriteTransfer(&b, want); err != nil {
		t.Fatal(err)
	}
	if last := b.Bytes()[24]; b.Len() != 25 || last != 0x24 || last <= MaxSessions || last&^0x80 <= MaxSessions {
		t.Fatalf("%x, want 25 bytes ending in 24, a count that older services refuse", b.Bytes())
	}
	if got, err := ReadTransfer(&b); err != nil || got != want {
		t.Fatalf("%+v %v, want %+v", got, err, want)
	}
	both := append(make([]byte, 24), 0xa4)
	if got, err := ReadTransfer(bytes.NewReader(both)); err == nil {
		t.Fatalf("a link and a code: %+v, want a refusal", got)
	}
}

// The hello is one for each version, and the 25 bytes after it have no room
// for a field: a later ask is a count that this release does not know, which
// ends the session before anything is offered.
func TestLaterTransferIsRefused(t *testing.T) {
	t.Parallel()
	known := 0
	for n := range 256 {
		var b bytes.Buffer
		tr, err := ReadTransfer(bytes.NewReader(append(make([]byte, 24), byte(n))))
		if err != nil {
			continue
		}
		known++
		if err := WriteTransfer(&b, tr); err != nil || b.Bytes()[24] != byte(n) {
			t.Errorf("the count %#x is read as %+v, which is another", n, tr)
		}
	}
	if known != 7*MaxSessions+1 {
		t.Errorf("%d counts are read, want %d for each of the seven asks, and one with a pass", known, MaxSessions)
	}
	if err := (Grant{}).Begin(struct {
		io.Reader
		io.Writer
	}{strings.NewReader("\x00nfltr-recv/3\n" + strings.Repeat("x", 40)), io.Discard}, Transfer{Sessions: 1}); err == nil {
		t.Error("the hello of a later version was taken")
	}
}
