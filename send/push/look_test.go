// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/send/xfer"
)

// A look is a count that every service from before it refuses, and asks for
// nothing else.
func TestTransferLook(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	want := Transfer{Sessions: 1, Look: true}
	if err := WriteTransfer(&b, want); err != nil {
		t.Fatal(err)
	}
	if last := b.Bytes()[24]; last != 0x11 || last <= MaxSessions {
		t.Fatalf("the count is %x, want 11, which older services refuse", last)
	}
	if got, err := ReadTransfer(&b); err != nil || got != want {
		t.Fatalf("%+v %v, want %+v", got, err, want)
	}
	for _, n := range []byte{0x91, 0xb1} {
		if got, err := ReadTransfer(bytes.NewReader(append(make([]byte, 24), n))); err == nil {
			t.Errorf("%x: %+v, want a refusal", n, got)
		}
	}
}

// lookAt is Look at a service that says hello and then does answer.
func lookAt(t *testing.T, answer func(net.Conn)) (About, error) {
	t.Helper()
	mine, theirs := net.Pipe()
	defer mine.Close() //nolint:errcheck
	go func() {
		defer theirs.Close() //nolint:errcheck
		_, _ = io.WriteString(theirs, RecvHello)
		if tr, err := ReadTransfer(theirs); err == nil && tr.Look {
			answer(theirs)
		}
	}()
	return Grant{}.Look(mine)
}

func TestLook(t *testing.T) {
	t.Parallel()
	say := func(a About) func(net.Conn) { return func(c net.Conn) { _ = WriteAbout(c, a) } }
	raw := func(s string) func(net.Conn) { return func(c net.Conn) { _, _ = io.WriteString(c, s) } }
	good := About{From: "nas", Transfer: 5 << 30, Expires: 1829536000}
	if a, err := lookAt(t, say(good)); err != nil || !reflect.DeepEqual(a, good) {
		t.Errorf("%+v, %v", a, err)
	}
	later := `{"from":"nas","later":{"x":1}}`
	if a, err := lookAt(t, raw(LookHello+"\x00\x00\x00"+string(rune(len(later)))+later)); err != nil || !reflect.DeepEqual(a, About{From: "nas"}) {
		t.Errorf("a field of a later release: %+v, %v", a, err)
	}
	if a, err := lookAt(t, say(About{From: "na\x1b[2J\ns"})); err != nil || a.From != "na[2Js" {
		t.Errorf("a name that commands a terminal: %+v, %v", a, err)
	}
	a, err := lookAt(t, say(About{From: "nas", Refused: "revoked", Message: "ended"}))
	if no, ok := errors.AsType[*xfer.Refusal](err); !ok || no.Word != "revoked" || no.Message != "ended" || !reflect.DeepEqual(a, About{}) {
		t.Errorf("a grant that is over: %+v, %v", a, err)
	}
	if _, err := lookAt(t, func(net.Conn) {}); !errors.Is(err, ErrNoLook) {
		t.Errorf("an older service: %v", err)
	}
	if _, err := lookAt(t, raw(LookHello[:5])); err == nil || errors.Is(err, ErrNoLook) {
		t.Errorf("a cut answer: %v, want a cut", err)
	}
	for what, s := range map[string]string{"another protocol": strings.Repeat("x", 40), "too long": LookHello + "\xff\xff\xff\xff", "no JSON": LookHello + "\x00\x00\x00\x02no"} {
		if _, err := lookAt(t, raw(s)); !errors.Is(err, xfer.ErrProtocol) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := WriteAbout(io.Discard, About{From: strings.Repeat("x", maxAbout)}); err == nil {
		t.Error("an About over the bound went")
	}
}

// The ask for a share is a count of its own, which holds what is left to send,
// and which a service from before it refuses (it is a look at a link for one
// device with no link).
func TestTransferShare(t *testing.T) {
	t.Parallel()
	for _, left := range []int64{0, 1, 5 << 30, math.MaxInt64} {
		c, s := net.Pipe()
		got := make(chan Transfer, 1)
		go func() {
			_, _ = io.WriteString(s, RecvHello)
			tr, err := ReadTransfer(s)
			if err != nil {
				t.Error(err)
			}
			got <- tr
			_ = WriteAbout(s, About{From: "nas", Share: "4217-walnut-otter"})
			_ = s.Close()
		}()
		code, err := Grant{}.AskShare(c, [16]byte{7}, left)
		if err != nil || code != "4217-walnut-otter" {
			t.Errorf("%q, %v", code, err)
		}
		if tr := <-got; !tr.Share || tr.Look || tr.Once || tr.ID != [16]byte{7} || tr.AskSize() != left {
			t.Errorf("%+v, left %d, want %d", tr, tr.AskSize(), left)
		}
		_ = c.Close()
	}
	var b bytes.Buffer
	for _, both := range []Transfer{{Sessions: 1, Share: true, Link: true}, {Sessions: 1, Share: true, Code: true}} {
		b.Reset()
		if err := WriteTransfer(&b, both); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadTransfer(&b); err == nil {
			t.Errorf("%+v read as %+v", both, got)
		}
	}
	if n := byte(1 | shareBits); n&^(linkBit|codeBit|lookBit) <= MaxSessions {
		t.Errorf("a service from before it reads the count %#x as a look", n)
	}
	if tr := (Transfer{Run: [8]byte{0xff}}); tr.AskSize() != math.MaxInt64 {
		t.Errorf("a size over an int64 is %d", tr.AskSize())
	}
}

// The record of a paired device's own address goes as TestTransferBack has it,
// byte for byte: apps that are installed say it so.
func TestTransferBack(t *testing.T) {
	t.Parallel()
	synctest.Test(t, transferBack)
}

func transferBack(t *testing.T) {
	key := NewSecret().Device()
	me := inboxgrant.Device{Name: "Anna's phone", Kind: inboxgrant.KindPhone, Key: key.Public().(ed25519.PublicKey), Back: backAddress(t)}
	for name, c := range map[string]struct {
		proved ed25519.PublicKey
		me     inboxgrant.Device
		ok     bool
	}{
		"its own":    {me.Key, me, true},
		"another's":  {NewSecret().Device().Public().(ed25519.PublicKey), me, false},
		"taken back": {me.Key, inboxgrant.Device{Name: me.Name, Kind: me.Kind, Key: me.Key}, true},
		"no address": {me.Key, inboxgrant.Device{Name: me.Name, Kind: me.Kind, Key: me.Key, Back: "nf1.no"}, false},
	} {
		mine, theirs := net.Pipe()
		_ = mine.SetDeadline(time.Now().Add(time.Minute))
		head := make([]byte, 25)
		go func() {
			defer theirs.Close() //nolint:errcheck
			_, _ = io.WriteString(theirs, RecvHello)
			if _, err := io.ReadFull(theirs, head); err != nil {
				t.Error(err)
				return
			}
			tr, err := ReadTransfer(bytes.NewReader(head))
			if err != nil || tr != (Transfer{Sessions: 1, Back: true, Run: tr.Run}) {
				t.Errorf("%s: %+v %v", name, tr, err)
			}
			d, err := ReadBack(theirs, tr, c.proved)
			if err != nil {
				_ = WriteAbout(theirs, About{Message: "no"})
				return
			}
			if d.Back != c.me.Back || d.Kind != "phone" {
				t.Errorf("%+v", d)
			}
			_ = WriteAbout(theirs, About{})
		}()
		if err := (Grant{}).GiveBack(mine, c.me); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if head[24] != 0x31 {
			t.Errorf("%s: the bits %#x, want 31", name, head[24])
		}
		_ = mine.Close()
	}
}

// A record that no device has is not waited for.
func TestReadBackTooLong(t *testing.T) {
	t.Parallel()
	tr := Transfer{Back: true}
	binary.BigEndian.PutUint64(tr.Run[:], maxAbout+1)
	if _, err := ReadBack(iotest.ErrReader(io.ErrNoProgress), tr, nil); !errors.Is(err, inboxgrant.ErrRecord) {
		t.Error(err)
	}
}

func backAddress(t *testing.T) string {
	t.Helper()
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	a, err := capaddr.Format(l.Address())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The second question has a pass behind it, or none, after a refusal that said
// that one may help: a count that a service from before it refuses.
func TestTransferSharePass(t *testing.T) {
	t.Parallel()
	for _, pass := range [][]byte{nil, []byte("a pass"), bytes.Repeat([]byte{1}, maxPass)} {
		c, s := net.Pipe()
		go func() {
			_, _ = io.WriteString(s, RecvHello)
			tr, err := ReadTransfer(s)
			if err != nil || !tr.Share || !tr.Pass || tr.Look || tr.Code || tr.Link || tr.ID != [16]byte{7} || tr.AskSize() != 9 {
				t.Errorf("%+v, %v", tr, err)
			}
			if got, err := ReadPass(s); err != nil || !bytes.Equal(got, pass) {
				t.Errorf("the pass %q, %v, want %q", got, err, pass)
			}
			_ = WriteAbout(s, About{Share: "4217-walnut-otter"})
			_ = s.Close()
		}()
		if code, err := (Grant{}).AskSharePass(c, [16]byte{7}, 9, pass); err != nil || code != "4217-walnut-otter" {
			t.Errorf("%q, %v", code, err)
		}
		_ = c.Close()
	}
	if _, err := (Grant{}).AskSharePass(nil, [16]byte{7}, 9, make([]byte, maxPass+1)); err == nil {
		t.Error("a pass over the bound went")
	}
	for what, b := range map[string][]byte{"over the bound": append([]byte{0xff, 0xff}, make([]byte, 0xffff)...), "cut": {0, 9, 1}, "none": nil} {
		if _, err := ReadPass(bytes.NewReader(b)); err == nil {
			t.Errorf("%s: read", what)
		}
	}
	// A phone's fetch is lent a pass only by a computer that says that no other pays.
	for name, a := range map[string]About{"from before it": {Lend: true}, "of now": {Fetch: true}} {
		c, s := net.Pipe()
		go func() {
			_, _ = io.WriteString(s, RecvHello)
			_, _ = ReadTransfer(s)
			_ = WriteAbout(s, About{Refused: "relay_spent", Message: "no more", Lend: a.Lend, Fetch: a.Fetch})
			_ = s.Close()
		}()
		if _, err := (Grant{}).AskShare(c, FetchID, 9); err == nil || errors.Is(err, ErrMayLend) != a.Fetch {
			t.Errorf("a computer %s: %v", name, err)
		}
		_ = c.Close()
	}
	for _, lend := range []bool{false, true} {
		c, s := net.Pipe()
		go func() {
			_, _ = io.WriteString(s, RecvHello)
			_, _ = ReadTransfer(s)
			_ = WriteAbout(s, About{Refused: "relay_spent", Message: "no more", Lend: lend})
			_ = s.Close()
		}()
		_, err := Grant{}.AskShare(c, [16]byte{7}, 9)
		if no, ok := errors.AsType[*xfer.Refusal](err); !ok || no.Word != "relay_spent" || errors.Is(err, ErrMayLend) != lend {
			t.Errorf("lend %v: %v", lend, err)
		}
		_ = c.Close()
	}
}
