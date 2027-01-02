// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
)

// RecvHello is the first bytes a recv service writes. Version 2 runs the
// transfer engine (send/xfer): the client writes a Transfer, then the
// engine's frames.
const RecvHello = "\x00nfltr-recv/2\n"

// LinkHello is a recv service's word on a Transfer with Link set, before
// the engine's frames: it knows what a link is. A service from before
// links ends the session on such a Transfer, with no word.
const LinkHello = "\x00nfltr-link/1\n"

// CodeHello is the same for a Transfer with Code set.
const CodeHello = "\x00nfltr-code/1\n"

// Transfer is what a recv client writes on each session after the hello:
// the transfer's id (TransferID: the same for every cp of the same
// files), the cp's run (random, one per process) and the sessions it runs
// at once (1 to MaxSessions). The service runs one receive per id and
// run: its first session starts it and every later one of this run is
// one more of its sessions (xfer.Receiving.Open); one of another run (a
// cp re-run after a cut) ends it, its stage kept, and starts a new
// receive that resumes from it; once a receive ended, a session of its
// run is told its answer.
type Transfer struct {
	ID       [16]byte
	Run      [8]byte
	Sessions byte
	// Link: the client wants a link to what it sends, in the commit's answer
	// (xfer.Answer.Link); the service answers LinkHello first.
	Link bool
	// Code: a share's code in place of a link; the service answers CodeHello.
	Code bool
	// Once: that link is for one device; only with Link.
	Once bool
	// Look: no files are offered; the service answers LookHello and an About,
	// and the session ends (Grant.Look).
	Look bool
	// Share: no files are offered either: the client found no direct path and
	// asks for a share to send ID through (Grant.AskShare). Run holds how many
	// bytes are left to send (AskSize) in place of a run.
	Share bool
	// Pass, with Share: asked again after a refusal that said it may help
	// (ErrMayLend), with a relay pass to open that share with, or none
	// (ReadPass), which follows.
	Pass bool
	// Back: no files are offered either: a paired device gives the inbox its own
	// address, as a record of AskSize bytes that follows (Grant.GiveBack).
	Back bool
	// Buffer: no files are offered as such either: the session is one of a
	// computer that keeps files for its person's phone. The service answers BufferHello, and the
	// records of relay/client/phonebuffer follow. ID and Run are zero.
	Buffer Buffer
}

// Buffer is what a session at a computer that keeps files for a phone is for.
type Buffer byte

const (
	BufferPut   Buffer = 1 + iota // a sender leaves an item
	BufferFetch                   // the phone asks for what waits for it
	BufferAsk                     // a sender asks what became of what it left
	BufferPay                     // a sender asks again for a share to leave an item through (AskBufferSharePass)
)

// BufferHello is a service's word on a Transfer with Buffer set. A service
// from before that ends the session with no word.
const BufferHello = "\x00nfltr-buffer/1\n"

// ErrBuffer comes from ReadTransfer with a Transfer whose Buffer is set: a
// service that keeps nothing for phones ends the session on it, as on every
// error, as one from before it does.
var ErrBuffer = errors.New("cat recv: a session for files kept for a phone")

// AskSize is what t, with Share set, says is left to send.
func (t Transfer) AskSize() int64 {
	return int64(min(binary.BigEndian.Uint64(t.Run[:]), math.MaxInt64)) // #nosec G115 -- bounded
}

// linkBit is Transfer.Link on the wire: the top bit of the session count.
const linkBit = 0x80

// codeBit is Transfer.Code: a service that knows no codes refuses the count.
const codeBit = 0x20

// onceBit is Transfer.Once, beside linkBit: a service that knows no such
// link refuses the count.
const onceBit = 0x40

// lookBit is Transfer.Look: a service that knows no look refuses the count.
const lookBit = 0x10

// shareBits are Transfer.Share: a look at one device's link, which nothing
// asks for, and whose count a service that knows no such question refuses.
const shareBits = lookBit | onceBit

// passBits are Transfer.Share with Pass: a link and a code at once, which a
// service from before it refuses. Only one that said ErrMayLend is asked so.
const passBits = linkBit | codeBit | lookBit | onceBit

// backBits say that the client gives its own address (Transfer.Back): a look and
// a code at once, which a service from before it refuses.
const backBits = lookBit | codeBit

// putBits, fetchBits, askBits and payBits are Transfer.Buffer: a link for one
// device with no link, with a code, and with a look and a code, and a link for one
// device and a code at once. Nothing asks for any, and a service that knows no such
// session refuses the count.
const (
	putBits   = onceBit
	fetchBits = onceBit | codeBit
	askBits   = onceBit | codeBit | lookBit
	payBits   = onceBit | codeBit | linkBit
)

// bufferBits are the top bits of each Buffer's count.
var bufferBits = [...]byte{BufferPut: putBits, BufferFetch: fetchBits, BufferAsk: askBits, BufferPay: payBits}

// MaxSessions bounds a transfer's sessions at once.
const MaxSessions = 8

// TransferID is the id of the transfer of manifest (an xfer.Manifest's
// JSON).
func TransferID(manifest []byte) (id [16]byte) {
	h := sha256.Sum256(append([]byte("nfltr-cat-cp\x00"), manifest...))
	copy(id[:], h[:])
	return id
}

// WriteTransfer writes t.
func WriteTransfer(w io.Writer, t Transfer) error {
	b := make([]byte, 0, 25)
	n := t.Sessions
	if t.Link {
		n |= linkBit
		if t.Once {
			n |= onceBit
		}
	}
	if t.Code {
		n |= codeBit
	}
	if t.Look {
		n |= lookBit
	}
	if t.Share {
		n |= shareBits
	}
	if t.Pass {
		n |= passBits
	}
	if t.Back {
		n |= backBits
	}
	switch t.Buffer {
	case BufferPut:
		n = t.Sessions | putBits
	case BufferFetch:
		n = t.Sessions | fetchBits
	case BufferAsk:
		n = t.Sessions | askBits
	case BufferPay:
		n = t.Sessions | payBits
	}
	b = append(append(append(b, t.ID[:]...), t.Run[:]...), n)
	_, err := w.Write(b)
	return err
}

// ReadTransfer reads a Transfer; a session count out of bounds is an
// error, and so is Buffer (ErrBuffer).
func ReadTransfer(r io.Reader) (Transfer, error) {
	var b [25]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return Transfer{}, err
	}
	if n, what := b[24]&0x0f, slices.Index(bufferBits[:], b[24]&0xf0); what > 0 && n >= 1 && n <= MaxSessions && [24]byte(b[:24]) == [24]byte{} {
		return Transfer{Sessions: n, Buffer: Buffer(what)}, ErrBuffer // #nosec G115 -- an index of bufferBits
	}
	if b[24]&passBits == passBits {
		t := Transfer{ID: [16]byte(b[:16]), Run: [8]byte(b[16:24]), Sessions: b[24] &^ passBits, Share: true, Pass: true}
		if t.Sessions != 1 {
			return Transfer{}, fmt.Errorf("cat recv: %d sessions at once ask for a share, want 1", t.Sessions)
		}
		return t, nil
	}
	t := Transfer{Sessions: b[24] &^ (linkBit | codeBit | lookBit), Link: b[24]&linkBit != 0, Code: b[24]&codeBit != 0, Look: b[24]&lookBit != 0}
	if t.Link {
		t.Sessions, t.Once = t.Sessions&^onceBit, t.Sessions&onceBit != 0
	} else if t.Look && t.Sessions&onceBit != 0 {
		t.Sessions, t.Look, t.Share = t.Sessions&^onceBit, false, true
	}
	if t.Look && t.Code && !t.Link {
		t.Look, t.Code, t.Back = false, false, true
	}
	copy(t.ID[:], b[:16])
	copy(t.Run[:], b[16:24])
	if t.Link && t.Code {
		return Transfer{}, errors.New("cat recv: a link and a code at once")
	}
	if (t.Look || t.Share) && (t.Link || t.Code) {
		return Transfer{}, errors.New("cat recv: a look asks for a link or a code")
	}
	if t.Sessions < 1 || t.Sessions > MaxSessions {
		return Transfer{}, fmt.Errorf("cat recv: %d sessions at once, want 1 to %d", t.Sessions, MaxSessions)
	}
	return t, nil
}
