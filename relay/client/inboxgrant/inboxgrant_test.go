// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxgrant

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/capaddr"
)

func newInbox(t *testing.T) (ed25519.PrivateKey, capaddr.Address) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	a, err := capaddr.New("relay.example.com", der)
	if err != nil {
		t.Fatal(err)
	}
	return key, a
}

func newDevice(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// rec is a record type of the caller's own, as core/pair.RecType is.
type rec string

type record struct {
	t rec
	b []byte
}

// wire is one end of a record channel in memory; in, when set, may change
// what arrives at this end.
type wire struct {
	out chan<- record
	in  <-chan record
	mod func(record) record
}

func (w wire) Send(ctx context.Context, t rec, b []byte) error {
	select {
	case w.out <- record{t, b}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w wire) Recv(ctx context.Context) (rec, []byte, error) {
	select {
	case r, ok := <-w.in:
		if !ok {
			return "", nil, io.EOF
		}
		if w.mod != nil {
			r = w.mod(r)
		}
		return r.t, r.b, nil
	case <-ctx.Done():
		return "", nil, ctx.Err()
	}
}

func wires() (inbox, device wire) {
	a, b := make(chan record, 4), make(chan record, 4)
	return wire{out: a, in: b}, wire{out: b, in: a}
}

// pairing runs both halves up to the person's decision.
func pairing(t *testing.T, inbox, device wire, q QR, door Door, key ed25519.PrivateKey, me Device) (took Device, ierr error, d Door, derr error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if took, ierr = Invite(ctx, inbox, q.SID, door, key); ierr != nil {
			cancel()
		}
	}()
	if d, derr = Join(ctx, device, q, me); derr != nil {
		cancel()
	}
	<-done
	return took, ierr, d, derr
}

func TestPairingTellsEachTheOther(t *testing.T) {
	t.Parallel()
	key, a := newInbox(t)
	dev := newDevice(t)
	_, back := newInbox(t)
	q := QR{Host: "relay.example.com", SID: [16]byte{1}, Secret: [16]byte{2}, FP: Fingerprint(pub(key))}
	i, d := wires()
	took, ierr, door, derr := pairing(t, i, d, q, Door{Name: "nas", Address: a.String(), Key: pub(key)}, key, Device{Name: "Anna's phone", Key: pub(dev), Back: back.String()})
	if ierr != nil || derr != nil {
		t.Fatal(ierr, derr)
	}
	if !took.Key.Equal(pub(dev)) || took.Name != "Anna's phone" || took.Back != back.String() {
		t.Errorf("the inbox took %+v", took)
	}
	if door.Address != a.String() || door.Name != "nas" {
		t.Errorf("the device was told %+v", door)
	}
	want := Terms{Grant: "g2", Expires: 9, Transfer: 1, Space: 2, Senders: 3, RelayDay: 4}
	if err := Accept(t.Context(), i, want); err != nil {
		t.Fatal(err)
	}
	if got, err := Paired(t.Context(), d); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Paired: %+v, %v", got, err)
	}
}

func TestInboxTakesNoBrokenDevice(t *testing.T) {
	t.Parallel()
	key, a := newInbox(t)
	dev := newDevice(t)
	for name, me := range map[string]Device{
		"no key":          {Name: "phone"},
		"a short key":     {Name: "phone", Key: pub(dev)[:31]},
		"no name":         {Key: pub(dev)},
		"a long name":     {Name: strings.Repeat("a", MaxName+1), Key: pub(dev)},
		"an escape in it": {Name: "a\x1b[2Jb", Key: pub(dev)},
		"a line in it":    {Name: "a\nb", Key: pub(dev)},
		"a turned text":   {Name: "a\u202eb", Key: pub(dev)},
		"a bad address":   {Name: "phone", Key: pub(dev), Back: "nf1nonsense"},
	} {
		i, d := wires()
		if _, err := send(t.Context(), d, recDevice, me); err != nil {
			t.Fatal(err)
		}
		if _, err := Invite(t.Context(), i, [16]byte{1}, Door{Name: "nas", Address: a.String(), Key: pub(key)}, key); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v, want ErrRecord", name, err)
		}
	}
}

func TestRecordsComeInTheirOrder(t *testing.T) {
	t.Parallel()
	i, d := wires()
	if err := i.Send(t.Context(), recSeen, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if _, err := Join(t.Context(), d, QR{}, Device{}); !errors.Is(err, ErrRecord) {
		t.Errorf("Join on another record: %v", err)
	}
	if err := i.Send(t.Context(), recPaired, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if _, err := Paired(t.Context(), d); !errors.Is(err, ErrRecord) {
		t.Errorf("Paired with no grant: %v", err)
	}
}

// A field that a later release adds to a record of a pairing is passed over at
// both ends, and what the inbox signs covers it: the whole record as it came.
func TestLaterFieldIsPassedOver(t *testing.T) {
	t.Parallel()
	later := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return append(b[:len(b)-1], `,"later":{"x":1}}`...)
	}
	key, a := newInbox(t)
	dev := newDevice(t)
	sid := [16]byte{1}
	door, me := Door{Name: "nas", Address: a.String(), Key: pub(key)}, Device{Name: "phone", Key: pub(dev)}

	inbox, device := wires()
	doorSaid := later(door)
	go func() { // an inbox of a later release
		_ = inbox.Send(t.Context(), recDoor, doorSaid)
		_, b, _ := inbox.Recv(t.Context())
		_, _ = send(t.Context(), inbox, recSeen, ed25519.Sign(key, seenMessage(sid, doorSaid, b)))
		_ = inbox.Send(t.Context(), recPaired, later(Terms{Grant: "g2"}))
	}()
	d, err := Join(t.Context(), device, QR{SID: sid, FP: Fingerprint(pub(key))}, me)
	if err != nil || d.Address != door.Address {
		t.Fatalf("Join: %+v, %v", d, err)
	}
	if got, err := Paired(t.Context(), device); err != nil || got.Grant != "g2" {
		t.Errorf("Paired: %+v, %v", got, err)
	}

	inbox, device = wires()
	meSaid := later(me)
	if err := device.Send(t.Context(), recDevice, meSaid); err != nil { // a device of one
		t.Fatal(err)
	}
	if got, err := Invite(t.Context(), inbox, sid, door, key); err != nil || got.Name != me.Name {
		t.Fatalf("Invite: %+v, %v", got, err)
	}
	_, told, _ := device.Recv(t.Context())
	var sig []byte
	if _, err := recv(t.Context(), device, recSeen, &sig); err != nil || !ed25519.Verify(pub(key), seenMessage(sid, told, meSaid), sig) {
		t.Errorf("the inbox did not sign the whole record it took: %v", err)
	}
}

// session runs Admit and Prove over a pipe.
func session(t *testing.T, at, dialled capaddr.Address, key ed25519.PrivateKey) (ed25519.PublicKey, error) {
	t.Helper()
	s, c := net.Pipe()
	defer s.Close() //nolint:errcheck
	defer c.Close() //nolint:errcheck
	done := make(chan error, 1)
	go func() { done <- Prove(c, dialled, key) }()
	got, err := Admit(s, at)
	if perr := <-done; perr != nil {
		t.Fatal(perr)
	}
	return got, err
}

func TestAdmitReturnsTheProvedKey(t *testing.T) {
	t.Parallel()
	_, a := newInbox(t)
	dev := newDevice(t)
	got, err := session(t, a, a, dev)
	if err != nil || !got.Equal(pub(dev)) {
		t.Fatalf("Admit: %x, %v", got, err)
	}
}

func TestProveRefusesAnotherService(t *testing.T) {
	t.Parallel()
	s, c := net.Pipe()
	defer c.Close() //nolint:errcheck
	go func() {
		_, _ = io.WriteString(s, "\x00nfltr-recv/2\nxxxxxxxxxxxx")
		_ = s.Close()
	}()
	_, a := newInbox(t)
	if err := Prove(c, a, newDevice(t)); !errors.Is(err, ErrNotDevices) {
		t.Errorf("Prove at a link's service: %v", err)
	}
}

func TestQRText(t *testing.T) {
	t.Parallel()
	q := QR{Host: "relay.example.com:8443", SID: [16]byte{1, 2}, Secret: [16]byte{3}, FP: [32]byte{4}}
	got, err := ParseQR(q.URL())
	if err != nil || got != q {
		t.Fatalf("ParseQR(URL): %+v, %v", got, err)
	}
	u := q.URL()
	for _, bad := range []string{"", "https://", u[:len(u)-1], u + "A", u + "\n", strings.Replace(u, "/d#", "/p#", 1),
		strings.Replace(u, "https", "http", 1), strings.Replace(u, "relay", "a@relay", 1), strings.Replace(u, "relay.example.com:8443", "", 1), u + ".AA"} {
		if _, err := ParseQR(bad); !errors.Is(err, ErrQR) {
			t.Errorf("ParseQR(%q): %v", bad, err)
		} else if strings.Contains(err.Error(), "AQI") {
			t.Errorf("the refusal quotes the text: %v", err)
		}
	}
}

func FuzzParseQR(f *testing.F) {
	f.Add(QR{Host: "relay.example.com", SID: [16]byte{1}}.URL())
	f.Fuzz(func(t *testing.T, s string) {
		if q, err := ParseQR(s); err == nil && q.URL() != s {
			t.Errorf("ParseQR took %q, which is not %q", s, q.URL())
		}
	})
}

// FuzzPeer: neither half ends in a panic, and neither pairs, whatever the
// other says.
func FuzzPeer(f *testing.F) {
	f.Add("DOOR", []byte(`{"name":"nas","address":"nf1x","key":"AA=="}`), "DEVICE", []byte(`{"name":"a","key":"AA=="}`))
	f.Fuzz(func(t *testing.T, t1 string, b1 []byte, t2 string, b2 []byte) {
		key := ed25519.NewKeyFromSeed(make([]byte, 32))
		in := make(chan record, 2)
		in <- record{rec(t1), b1}
		in <- record{rec(t2), b2}
		close(in)
		if _, err := Join(t.Context(), wire{out: make(chan record, 4), in: in}, QR{FP: Fingerprint(pub(key))}, Device{Name: "x", Key: pub(key)}); err == nil {
			t.Error("paired with an inbox that signed nothing")
		}
		in = make(chan record, 1)
		in <- record{rec(t2), b2}
		close(in)
		if d, err := Invite(t.Context(), wire{out: make(chan record, 4), in: in}, [16]byte{}, Door{}, key); err == nil && (len(d.Key) != 32 || CheckName(d.Name) != nil) {
			t.Errorf("took %+v", d)
		}
	})
}

// The records as they are frozen on the wire. A field that this version does
// not know, a kind it does not know, and a record from before kinds are read.
func TestRecordsAreFrozen(t *testing.T) {
	t.Parallel()
	key := ed25519.PublicKey(bytes.Repeat([]byte{7}, ed25519.PublicKeySize))
	const k = `"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="`
	for want, v := range map[string]any{
		`{"name":"nas","kind":"computer","address":"nf1x","key":` + k + `,"device":` + k + `}`: Door{Name: "nas", Kind: KindComputer, Address: "nf1x", Key: key, Device: key},
		`{"name":"nas","address":"nf1x","key":` + k + `}`:                                      Door{Name: "nas", Address: "nf1x", Key: key},
		`{"name":"Anna's phone","kind":"phone","key":` + k + `,"back":"nf1y"}`:                 Device{Name: "Anna's phone", Kind: KindPhone, Key: key, Back: "nf1y"},
		`{"name":"laptop","key":` + k + `}`:                                                    Device{Name: "laptop", Key: key},
	} {
		if b, err := json.Marshal(v); err != nil || string(b) != want {
			t.Errorf("%s, %v; want %s", b, err, want)
		}
	}
	var d Door
	if err := json.Unmarshal([]byte(`{"name":"tv","kind":"tablet","later":1}`), &d); err != nil || d.Kind != "tablet" || KindOf(d.Kind) != "" {
		t.Errorf("a kind of a later version: %+v, %v", d, err)
	}
	if KindOf("") != "" || KindOf(KindPhone) != KindPhone || KindOf(KindComputer) != KindComputer {
		t.Error("KindOf")
	}
}
