// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/send/xfer"
)

// LinkInto is address, an inbox's for whoever has it, as a link.
func LinkInto(address string) (string, error) {
	a, err := capaddr.Parse(address)
	if err != nil {
		return "", err
	}
	return capaddr.Link(capaddr.LinkPut, a)
}

// ErrDownloads is a link the other way: to what an inbox received.
var ErrDownloads = errors.New("that link downloads files from a machine, and takes none: run nfltr-send receive, then paste it")

// ParseLinkInto is the address of a link into an inbox, or of the bare
// address. Its errors are capaddr.ParseLink's and ErrDownloads.
func ParseLinkInto(s string) (capaddr.Address, error) {
	kind, a, err := capaddr.ParseLink(s)
	switch {
	case errors.Is(err, capaddr.ErrNotLink):
		if a, bare := capaddr.Parse(strings.TrimSpace(s)); bare == nil {
			return a, nil
		}
		return capaddr.Address{}, err
	case err != nil:
		return capaddr.Address{}, err
	case kind != capaddr.LinkPut:
		return capaddr.Address{}, ErrDownloads
	}
	return a, nil
}

// Grant is what a sender from outside has: the address of an inbox, and,
// when the inbox knows this device, its key.
type Grant struct {
	Address capaddr.Address
	Device  ed25519.PrivateKey // nil: a link, good for whoever has it
	// Secret is this sender's own, the same at each run: only who has it
	// can name its transfers, so nobody learns whether another sent the
	// same files.
	Secret []byte
}

// Secret is a sender's own 32 bytes, made once and sent nowhere: its key as a
// device and the names of its transfers come from it. Printed, it is no more
// than a word.
type Secret []byte

// NewSecret is a new one.
func NewSecret() Secret {
	s := make(Secret, 32)
	_, _ = rand.Read(s)
	return s
}

func (Secret) String() string   { return "(secret)" }
func (Secret) GoString() string { return "(secret)" }

func (s Secret) derive(what string) []byte {
	h := hmac.New(sha256.New, s)
	h.Write([]byte(what))
	return h.Sum(nil)
}

// Device is the key a paired inbox knows this sender by.
func (s Secret) Device() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(s.derive("nfltr-send device key v1"))
}

// Transfers is Grant.Secret.
func (s Secret) Transfers() []byte { return s.derive("nfltr-send transfer names v1") }

// Buffer is the seed of the key that files kept for this device are sealed to
// (phonebuffer.KEM).
func (s Secret) Buffer() []byte { return s.derive("nfltr-send buffer seal v1") }

// Transfer is the first word of every session that sends m, on k sessions at
// once in this run.
func (g Grant) Transfer(m xfer.Manifest, run [8]byte, k int) (Transfer, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return Transfer{}, err
	}
	h := hmac.New(sha256.New, g.Secret)
	h.Write([]byte("nfltr-inbox-transfer-v1\x00"))
	h.Write(g.Address.RID[:])
	h.Write(g.Address.Pin[:])
	h.Write(b)
	t := Transfer{Run: run, Sessions: byte(k)} // #nosec G115 -- k <= MaxAtOnce
	copy(t.ID[:], h.Sum(nil))
	return t, nil
}

// ErrNotInbox is an address that is no inbox's.
var ErrNotInbox = errors.New("nothing that takes files answers there: the link may be one to receive from (nfltr-send receive)")

// Begin says a session's first words, up to the engine's frames: the device's
// proof when g has a key, and t.
func (g Grant) Begin(rw io.ReadWriter, t Transfer) error {
	if g.Device != nil {
		if err := inboxgrant.Prove(rw, g.Address, g.Device); err != nil {
			if errors.Is(err, inboxgrant.ErrNotDevices) {
				return ErrNotInbox
			}
			return err
		}
	}
	b := make([]byte, len(RecvHello))
	if _, err := io.ReadFull(rw, b); err != nil {
		return err
	}
	if string(b) != RecvHello {
		return ErrNotInbox
	}
	return WriteTransfer(rw, t)
}

// CheckReceipt is whether a, the inbox's OK, says that it has m: an inbox that
// answers with no receipt, or another's, did not take these files.
func CheckReceipt(a xfer.Answer, m xfer.Manifest) (xfer.Receipt, error) {
	if a.Receipt == nil || a.Receipt.ID == "" || len(a.Receipt.ID) > 64 || strings.Trim(a.Receipt.ID, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" { // it goes to a terminal, and one line to a script
		return xfer.Receipt{}, errors.New("the other end gave no receipt: it may not be an inbox of this kind")
	}
	if want := m.Hash(); a.Receipt.Hash != want {
		return xfer.Receipt{}, fmt.Errorf("the receipt %s is not of these files: the inbox has %.64q, these are %s", a.Receipt.ID, a.Receipt.Hash, want)
	}
	return *a.Receipt, nil
}
