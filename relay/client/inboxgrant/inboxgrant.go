// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package inboxgrant lets one device put files into another machine's inbox
// and nothing else: the pairing that tells the
// inbox the device's key, and the device's proof of that key at each session
// it opens to the inbox's address for devices. The rules are
// spec/proverif/inbox_grant.pv.
//
// The address admits every holder of a copy, so it admits nobody by itself:
// Admit asks for the key.
package inboxgrant

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nfltr/nfltr/relay/client/capaddr"
)

// Hello is the first word of a service that asks for a device's proof.
const Hello = "\x00nfltr-device/1\n"

const (
	challengeSize = 32
	proofDomain   = "nfltr-inbox-device-v1\x00"
	seenDomain    = "nfltr-inbox-seen-v1\x00"
	// MaxName bounds the name a device gives itself, in bytes.
	MaxName = 64
)

var (
	// ErrProof is a proof that is not one: the key it names did not sign this
	// challenge for this address.
	ErrProof = errors.New("inboxgrant: the device did not prove its key")
	// ErrNotDevices is a service that does not ask for a device's proof.
	ErrNotDevices = errors.New("inboxgrant: this address is not an inbox's address for paired devices")
	// ErrRecord is a pairing record that is not one.
	ErrRecord = errors.New("inboxgrant: a malformed pairing record: not paired")
	// ErrOtherKey is an inbox whose key is not the one of the QR.
	ErrOtherKey = errors.New("inboxgrant: the machine that answered is not the one that showed the QR: not paired")
	// ErrNotSeen is an inbox that took another record than this device's.
	ErrNotSeen = errors.New("inboxgrant: the inbox did not take this device's key: not paired")
	// ErrQR is a text that is no pairing QR of an inbox. It never quotes
	// the text, which may hold a secret.
	ErrQR = errors.New("inboxgrant: that is not an inbox's pairing QR")
)

// proofMessage is what a device signs: this address (its rid and pin) and the
// inbox's challenge (BIND:ig.proof).
func proofMessage(a capaddr.Address, challenge []byte) []byte {
	return slices.Concat([]byte(proofDomain), a.RID[:], a.Pin[:], challenge)
}

// Admit asks the holder of address a for its key and returns the key it
// proved. Whether that key was paired is the caller's to look up.
func Admit(rw io.ReadWriter, a capaddr.Address) (ed25519.PublicKey, error) {
	var ch [challengeSize]byte
	_, _ = rand.Read(ch[:])
	if _, err := rw.Write(append([]byte(Hello), ch[:]...)); err != nil {
		return nil, err
	}
	var b [ed25519.PublicKeySize + ed25519.SignatureSize]byte
	if _, err := io.ReadFull(rw, b[:]); err != nil {
		return nil, err
	}
	key := ed25519.PublicKey(b[:ed25519.PublicKeySize])
	if !ed25519.Verify(key, proofMessage(a, ch[:]), b[ed25519.PublicKeySize:]) {
		return nil, ErrProof
	}
	return key, nil
}

// Prove answers the inbox at address a with key's proof.
func Prove(rw io.ReadWriter, a capaddr.Address, key ed25519.PrivateKey) error {
	var b [len(Hello) + challengeSize]byte
	if _, err := io.ReadFull(rw, b[:len(Hello)]); err != nil {
		return err
	}
	if string(b[:len(Hello)]) != Hello {
		return ErrNotDevices
	}
	if _, err := io.ReadFull(rw, b[len(Hello):]); err != nil {
		return err
	}
	pub := key.Public().(ed25519.PublicKey) //nolint:forcetypeassert // an Ed25519 key's
	_, err := rw.Write(slices.Concat(pub, ed25519.Sign(key, proofMessage(a, b[len(Hello):]))))
	return err
}

// QR is what an inbox shows to be paired with: a pair session at the relay
// Host, its one-time secret, and the fingerprint of the inbox's key.
type QR struct {
	Host        string
	SID, Secret [16]byte
	FP          [32]byte
}

// Fingerprint is the SHA-256 of key's SPKI DER.
func Fingerprint(key ed25519.PublicKey) [32]byte {
	der, _ := x509.MarshalPKIXPublicKey(key) // never fails for an Ed25519 key
	return sha256.Sum256(der)
}

var b64 = base64.RawURLEncoding.Strict()

// URL is the QR's text, all of it but the host in the fragment, which no
// browser sends to a server.
func (q QR) URL() string {
	return "https://" + q.Host + "/d#" + b64.EncodeToString(q.SID[:]) + "." + b64.EncodeToString(q.Secret[:]) + "." + b64.EncodeToString(q.FP[:])
}

// ParseQR is the inverse of URL.
func ParseQR(s string) (QR, error) {
	rest, ok := strings.CutPrefix(s, "https://")
	host, frag, sep := strings.Cut(rest, "/d#")
	if !ok || !sep || host == "" || strings.ContainsFunc(host, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune("/?#@\\%", r) }) {
		return QR{}, ErrQR
	}
	parts := strings.Split(frag, ".")
	if len(parts) != 3 {
		return QR{}, ErrQR
	}
	q := QR{Host: host}
	for i, dst := range [][]byte{q.SID[:], q.Secret[:], q.FP[:]} {
		b, err := b64.DecodeString(parts[i])
		if err != nil || len(b) != len(dst) || b64.EncodeToString(b) != parts[i] { // the decoder skips CR and LF
			return QR{}, ErrQR
		}
		copy(dst, b)
	}
	return q, nil
}

// The pairing's records, in their order.
const (
	recDoor   = "DOOR"
	recDevice = "DEVICE"
	recSeen   = "SEEN"
	recPaired = "PAIRED"
)

// Channel is a session both ends proved the QR's secret on
// (relaycore core/pair.Channel, T its record type).
type Channel[T ~string] interface {
	Send(ctx context.Context, t T, body []byte) error
	Recv(ctx context.Context) (T, []byte, error)
}

// What a device is, as it says itself (Door.Kind, Device.Kind): for its icon
// and its sentences. It decides nothing.
const (
	KindPhone    = "phone"
	KindComputer = "computer"
)

// KindOf is said when this version knows it as a kind, else "": a device of
// which nothing is known, from before kinds or after this version.
func KindOf(said string) string {
	if said == KindPhone || said == KindComputer {
		return said
	}
	return ""
}

// Door is the inbox's word: its address for devices and that address's key.
// Device, when set, is the key this machine itself sends with, for a grant
// in the other direction; a computer's is Key.
type Door struct {
	Name    string            `json:"name"`
	Kind    string            `json:"kind,omitempty"`
	Address string            `json:"address"`
	Key     ed25519.PublicKey `json:"key"`
	Device  ed25519.PublicKey `json:"device,omitempty"`
}

// Device is the device's word: its key, and, when it has an inbox too, that
// inbox's address for devices.
type Device struct {
	Name string            `json:"name"`
	Kind string            `json:"kind,omitempty"`
	Key  ed25519.PublicKey `json:"key"`
	Back string            `json:"back,omitempty"`
}

// Terms are a grant as its holder is told it.
type Terms struct {
	Grant    string `json:"grant"`
	Expires  int64  `json:"expires"` // Unix seconds
	Transfer int64  `json:"transfer"`
	Space    int64  `json:"space"`
	Senders  int    `json:"senders"`
	RelayDay int64  `json:"relay_day"`
	// Buffer is a phone's word that its person's computer keeps files for it
	// (phonebuffer.Notice).
	Buffer []byte `json:"buffer,omitempty"`
}

func send[T ~string](ctx context.Context, ch Channel[T], t string, v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return b, ch.Send(ctx, T(t), b)
}

func recv[T ~string](ctx context.Context, ch Channel[T], want string, v any) ([]byte, error) {
	t, b, err := ch.Recv(ctx)
	if err != nil {
		return nil, err
	}
	if string(t) != want || json.Unmarshal(b, v) != nil {
		return nil, ErrRecord
	}
	return b, nil
}

// seenMessage is what the inbox signs: this session, its own record and the
// whole record it took (BIND:ig.seen).
func seenMessage(sid [16]byte, door, device []byte) []byte {
	d, v := sha256.Sum256(door), sha256.Sum256(device)
	return slices.Concat([]byte(seenDomain), sid[:], d[:], v[:])
}

// CheckName refuses a name that a person could not read as one: a terminal
// shows it beside the question whether to pair.
func CheckName(s string) error {
	if s == "" || len(s) > MaxName || !utf8.ValidString(s) || strings.TrimSpace(s) != s ||
		strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return fmt.Errorf("inboxgrant: a device's name is 1 to %d bytes of printable text", MaxName)
	}
	return nil
}

// Invite is the inbox's half up to the person's decision: it tells door,
// takes one device's record and says so, signed with key, door.Address's. The
// device asks for Enter only after that word. Nothing is paired until the
// caller stores the device and calls Accept.
func Invite[T ~string](ctx context.Context, ch Channel[T], sid [16]byte, door Door, key ed25519.PrivateKey) (Device, error) {
	own, err := send(ctx, ch, recDoor, door)
	if err != nil {
		return Device{}, err
	}
	var d Device
	b, err := recv(ctx, ch, recDevice, &d)
	if err != nil {
		return Device{}, err
	}
	if err := d.check(); err != nil {
		return Device{}, err
	}
	_, err = send(ctx, ch, recSeen, ed25519.Sign(key, seenMessage(sid, own, b)))
	return d, err
}

func (d Device) check() error {
	if len(d.Key) != ed25519.PublicKeySize || CheckName(d.Name) != nil {
		return ErrRecord
	}
	if d.Back != "" {
		if _, err := capaddr.Parse(d.Back); err != nil {
			return ErrRecord
		}
	}
	return nil
}

// CheckSends refuses a key that a machine names as the one it sends with, when
// it is not the key of a, the address that this device was paired with: the way
// back of a pairing from before is for that machine alone (BIND:ig.later).
func CheckSends(a capaddr.Address, key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize {
		return ErrOtherKey
	}
	der, _ := x509.MarshalPKIXPublicKey(key) // never fails for an Ed25519 key
	if a.CheckKey(der) != nil {
		return ErrOtherKey
	}
	return nil
}

// ReadBack is a device's record on a session that proved the key proved, long
// after the pairing: its own address, for the grant of that key and of no other
// (BIND:ig.back). Back is empty where the device takes nothing from here now.
func ReadBack(b []byte, proved ed25519.PublicKey) (Device, error) {
	var d Device
	if json.Unmarshal(b, &d) != nil || d.check() != nil || !d.Key.Equal(proved) {
		return Device{}, ErrRecord
	}
	return d, nil
}

// Accept tells the device the grant that was stored for it.
func Accept[T ~string](ctx context.Context, ch Channel[T], t Terms) error {
	_, err := send(ctx, ch, recPaired, t)
	return err
}

// Met is an inbox whose word was read and proved to be the QR's.
type Met struct {
	Door
	said []byte // the whole record
	sid  [16]byte
}

// Meet takes the word of the inbox of q. Nothing of the device's own was sent
// when it returns, so its person may be asked first.
func Meet[T ~string](ctx context.Context, ch Channel[T], q QR) (Met, error) {
	var d Door
	b, err := recv(ctx, ch, recDoor, &d)
	if err != nil {
		return Met{}, err
	}
	if len(d.Key) != ed25519.PublicKeySize || CheckName(d.Name) != nil || len(d.Device) != 0 && len(d.Device) != ed25519.PublicKeySize {
		return Met{}, ErrRecord
	}
	if fp := Fingerprint(d.Key); !bytes.Equal(fp[:], q.FP[:]) { // BIND:ig.fp
		return Met{}, ErrOtherKey
	}
	a, err := capaddr.Parse(d.Address)
	if err != nil {
		return Met{}, ErrRecord
	}
	der, _ := x509.MarshalPKIXPublicKey(d.Key)
	if a.CheckKey(der) != nil {
		return Met{}, ErrOtherKey
	}
	return Met{d, b, q.SID}, nil
}

// Join is the device's half up to the moment its person is asked to press
// Enter at the inbox: it returns only once the inbox of q took me.
func Join[T ~string](ctx context.Context, ch Channel[T], q QR, me Device) (Door, error) {
	m, err := Meet(ctx, ch, q)
	if err != nil {
		return Door{}, err
	}
	if err := Tell(ctx, ch, m, me); err != nil {
		return Door{}, err
	}
	return m.Door, nil
}

// Tell is Join after Meet.
func Tell[T ~string](ctx context.Context, ch Channel[T], m Met, me Device) error {
	own, err := send(ctx, ch, recDevice, me)
	if err != nil {
		return err
	}
	var sig []byte
	if _, err := recv(ctx, ch, recSeen, &sig); err != nil {
		return err
	}
	if !ed25519.Verify(m.Key, seenMessage(m.sid, m.said, own), sig) {
		return ErrNotSeen
	}
	return nil
}

// Paired waits for the person's Enter at the inbox: the grant it stored. An
// inbox that takes no Enter ends the session, which is ch's error.
func Paired[T ~string](ctx context.Context, ch Channel[T]) (Terms, error) {
	var t Terms
	if _, err := recv(ctx, ch, recPaired, &t); err != nil {
		return Terms{}, err
	}
	if t.Grant == "" {
		return Terms{}, ErrRecord
	}
	return t, nil
}
