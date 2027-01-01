// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/send/xfer"
)

// LookHello is a service's word on a Transfer with Look set, before its About.
const LookHello = "\x00nfltr-look/1\n"

// maxAbout bounds an About on the wire.
const maxAbout = 4 << 10

// About is what an inbox says of a grant to whoever holds it, before they
// choose files: the grant's own
// limits, or why it takes nothing. It never says what is there, nor how much
// room is left.
type About struct {
	// From is the machine's name for itself: its own word.
	From string `json:"from,omitempty"`
	// Kind is what a paired device is told that the machine is
	// (inboxgrant.KindOf), and Device the key that it sends with, when it can:
	// a device that let it do so gives it the way back (Grant.GiveBack).
	Kind     string            `json:"kind,omitempty"`
	Device   ed25519.PublicKey `json:"device,omitempty"`
	Transfer int64             `json:"transfer,omitempty"` // the most bytes of one transfer
	Expires  int64             `json:"expires,omitempty"`  // Unix seconds
	// Refused and Message are xfer.Refusal's.
	Refused string `json:"refused,omitempty"`
	Message string `json:"message,omitempty"`
	// Share is the code of the share that the asker is to send through, at the
	// relay of the inbox's address (Transfer.Share). Empty on that question:
	// the inbox opens none now, and may at the next one.
	Share string `json:"share,omitempty"`
	// Lend, beside a refusal of that question: the relay carries this for free
	// no more, and with a pass it would (Grant.AskSharePass).
	Lend bool `json:"lend,omitempty"`
	// Fetch is Lend's place for FetchID: only a pass that the phone lends opens the
	// share. A phone or a computer from before it keeps the free limits.
	Fetch bool `json:"fetch,omitempty"`
	// Buffer is a phone's word that its person's computer keeps files for it
	// while its app is closed (relay/client/phonebuffer Notice), for the asker
	// alone.
	Buffer []byte `json:"buffer,omitempty"`
}

// ErrNoLook is a service from before the look: it ended the session without a
// word. It may take files all the same.
var ErrNoLook = errors.New("the inbox does not say what it takes: it is older than this")

// Look asks on session rw, which it does not close, what g allows, and offers
// nothing. A grant that is over is an *xfer.Refusal.
func (g Grant) Look(rw io.ReadWriter) (About, error) {
	return g.ask(rw, Transfer{Sessions: 1, Look: true}, nil)
}

// AskShare asks on session rw for a share to send transfer id through, of which
// left bytes are to go, where no direct path to the inbox formed:
// its code, or "" when the inbox opens none
// now. Asked again it names the same share, while that lives. A refusal that is
// ErrMayLend may be asked again by AskSharePass.
func (g Grant) AskShare(rw io.ReadWriter, id [16]byte, left int64) (code string, err error) {
	t := Transfer{ID: id, Sessions: 1, Share: true}
	binary.BigEndian.PutUint64(t.Run[:], uint64(max(left, 0))) // #nosec G115 -- not negative
	a, err := g.ask(rw, t, nil)
	if lend := a.Lend && id != FetchID || a.Fetch; err != nil && lend {
		err = mayLend{err}
	}
	return a.Share, err
}

// FetchID is AskShare's id for no send, but for a phone that fetches what its
// computer keeps for it.
var FetchID = [16]byte{'p', 'h', 'o', 'n', 'e'}

// ErrMayLend is a refusal of AskShare for the relay's free limits, by an inbox
// that opens the share with a pass where there is one.
var ErrMayLend = errors.New("the relay carries no more of this for free")

type mayLend struct{ error }

func (mayLend) Is(t error) bool { return t == ErrMayLend }
func (e mayLend) Unwrap() error { return e.error }

// maxPass bounds a relay pass on the wire.
const maxPass = 1 << 10

// AskSharePass is AskShare once more, after ErrMayLend: pass is lent for this
// transfer (nil: there is none, and the inbox may use its own person's).
func (g Grant) AskSharePass(rw io.ReadWriter, id [16]byte, left int64, pass []byte) (code string, err error) {
	b, err := appendPass(nil, pass)
	if err != nil {
		return "", err
	}
	t := Transfer{ID: id, Sessions: 1, Share: true, Pass: true}
	binary.BigEndian.PutUint64(t.Run[:], uint64(max(left, 0))) // #nosec G115 -- never negative
	a, err := g.ask(rw, t, b)
	return a.Share, err
}

// appendPass appends pass as ReadPass reads it.
func appendPass(b, pass []byte) ([]byte, error) {
	if len(pass) > maxPass {
		return nil, errors.New("push: a pass too long")
	}
	return append(binary.BigEndian.AppendUint16(b, uint16(len(pass))), pass...), nil // #nosec G115 -- at most maxPass
}

// ReadPass reads the pass that follows a Transfer with Pass set, or the size of
// AskBufferSharePass (nil: none).
func ReadPass(r io.Reader) ([]byte, error) {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(n[:]))
	if len(b) > maxPass {
		return nil, fmt.Errorf("%w: a pass too long", xfer.ErrProtocol)
	}
	if _, err := io.ReadFull(r, b); err != nil || len(b) == 0 {
		return nil, err
	}
	return b, nil
}

// GiveBack gives the machine of g the address that it can send to this device
// at: me is this device's record, as in a pairing, with Back, or takes it
// back, with none. nil: it keeps that.
func (g Grant) GiveBack(rw io.ReadWriter, me inboxgrant.Device) error {
	b, err := json.Marshal(me)
	if err != nil {
		return err
	}
	t := Transfer{Sessions: 1, Back: true}
	binary.BigEndian.PutUint64(t.Run[:], uint64(len(b)))
	_, err = g.ask(rw, t, b)
	return err
}

// ReadBack reads the record that t says follows, of the device whose key the
// session proved.
func ReadBack(r io.Reader, t Transfer, proved ed25519.PublicKey) (inboxgrant.Device, error) {
	n := t.AskSize()
	if n > maxAbout {
		return inboxgrant.Device{}, inboxgrant.ErrRecord
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return inboxgrant.Device{}, err
	}
	return inboxgrant.ReadBack(b, proved)
}

func (g Grant) ask(rw io.ReadWriter, t Transfer, body []byte) (About, error) {
	if err := g.Begin(rw, t); err != nil {
		return About{}, err
	}
	if len(body) > 0 {
		if _, err := rw.Write(body); err != nil {
			return About{}, err
		}
	}
	b := make([]byte, len(LookHello)+4)
	if n, err := io.ReadFull(rw, b); n == 0 && err == io.EOF { //nolint:errorlint // the bare value: a clean end, not a cut
		return About{}, ErrNoLook
	} else if err != nil {
		return About{}, err
	}
	n := binary.BigEndian.Uint32(b[len(LookHello):])
	if string(b[:len(LookHello)]) != LookHello || n > maxAbout {
		return About{}, fmt.Errorf("%w: the answer to a look", xfer.ErrProtocol)
	}
	b = make([]byte, n)
	if _, err := io.ReadFull(rw, b); err != nil {
		return About{}, err
	}
	var a About
	if err := json.Unmarshal(b, &a); err != nil {
		return About{}, fmt.Errorf("%w: the answer to a look: %w", xfer.ErrProtocol, err)
	}
	if a.Refused != "" || a.Message != "" {
		return About{Lend: a.Lend, Fetch: a.Fetch}, &xfer.Refusal{Word: a.Refused, Message: a.Message}
	}
	a.From = xfer.Readable(a.From)
	return a, nil
}

// WriteAbout answers a Transfer with Look or Share set.
func WriteAbout(w io.Writer, a About) error {
	j, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if len(j) > maxAbout {
		return errors.New("push: an About too long")
	}
	b := binary.BigEndian.AppendUint32([]byte(LookHello), uint32(len(j))) // #nosec G115 -- at most maxAbout
	_, err = w.Write(append(b, j...))
	return err
}
