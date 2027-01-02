// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/nfltr/nfltr/send/xfer"
)

// ErrNoBuffer is a computer that ended a session for files kept for a phone
// without a word: its nfltr is from before that, or it does not know this
// device. Nothing was left there.
var ErrNoBuffer = errors.New("that computer does not keep files for a phone: its nfltr is older than this, or it does not know this device")

// OpenBuffer says on session rw, which it does not close, what it is for, and
// returns once the computer said that it knows such sessions. Only then do
// records go.
func (g Grant) OpenBuffer(rw io.ReadWriter, what Buffer) error {
	if err := g.Begin(rw, Transfer{Sessions: 1, Buffer: what}); err != nil {
		return err
	}
	b := make([]byte, len(BufferHello))
	if n, err := io.ReadFull(rw, b); n == 0 && err == io.EOF { //nolint:errorlint // the bare value: a clean end, not a cut
		return ErrNoBuffer
	} else if err != nil {
		return err
	}
	if string(b) != BufferHello {
		return fmt.Errorf("%w: the answer to a session for a phone's files", xfer.ErrProtocol)
	}
	return nil
}

// BufferWord is what the computer says after BufferHello: to a sender once it
// read the authorisation and the envelope, and again once it has the item; to
// the phone first of all, and after each of its questions.
type BufferWord struct {
	V  int    `json:"v"`
	No string `json:"no,omitempty"` // why not: one of the words below

	// To a sender. Have is how many of the item's bytes are here: the first one
	// goes on there, and more such words may come before the last. Here: all of
	// them, on the disk, until Ends (Unix seconds). Receipt is the phone's
	// (phonebuffer.Receipt): it has the item.
	Have    int64  `json:"have,omitempty"`
	Here    bool   `json:"here,omitempty"`
	Ends    int64  `json:"ends,omitempty"`
	Receipt []byte `json:"receipt,omitempty"`
	// Share answers a small message that holds the authorisation alone: the code
	// of a share to leave the item through (Transfer.Share).
	Share string `json:"share,omitempty"`
	// Lend, beside a No to that message, is About.Lend.
	Lend bool `json:"lend,omitempty"`

	// To the phone, first: its grant to fetch (phonebuffer.Fetch; none: the
	// computer takes nothing new) and the key of the computer's address.
	Grant []byte `json:"grant,omitempty"`
	Key   []byte `json:"key,omitempty"`
}

// The computer's reasons (BufferWord.No).
const (
	BufferOff    = "off"     // it keeps nothing for phones now
	BufferEnded  = "ended"   // the phone, or the computer's owner, ended the authorisation
	BufferOver   = "over"    // the time of the authorisation or of the item is over
	BufferFull   = "full"    // no room, for this sender or in all
	BufferTooBig = "too_big" // more than one item may be
	BufferBusy   = "busy"    // as many come in now as may
	BufferOther  = "other"   // the envelope does not fit the authorisation: it needs a new one
	BufferAgain  = "again"   // what came is not what the envelope says: all of it goes again
	BufferGone   = "gone"    // to the phone: no such item is here
)

// BufferRefusal is a BufferWord.No as an error.
type BufferRefusal string

func (e BufferRefusal) Error() string {
	return "the computer that keeps files for the phone says: " + string(e)
}

// maxBufferRecord bounds what goes either way: a record of phonebuffer, or a
// BufferWord.
const maxBufferRecord = 3 << 10

// WriteBuffer writes record b, its length first.
func WriteBuffer(w io.Writer, b []byte) error {
	if len(b) > maxBufferRecord {
		return errors.New("push: a record too long")
	}
	_, err := w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)) // #nosec G115 -- bounded
	return err
}

// ReadBuffer reads what WriteBuffer wrote.
func ReadBuffer(r io.Reader) ([]byte, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > maxBufferRecord {
		return nil, fmt.Errorf("%w: a record of a session for a phone's files", xfer.ErrProtocol)
	}
	b := make([]byte, size)
	_, err := io.ReadFull(r, b)
	return b, err
}

// AskBufferShare asks on a small message, which OpenBuffer began, for the code of a
// share to leave an item of left more bytes through, under deposit. A refusal that
// is ErrMayLend may be asked again by AskBufferSharePass.
func AskBufferShare(rw io.ReadWriter, deposit []byte, left int64) (code string, err error) {
	return askBufferShare(rw, deposit, left, nil)
}

// AskBufferSharePass is AskBufferShare once more, after ErrMayLend, on a message
// that OpenBuffer began as BufferPay. pass is AskSharePass's.
func AskBufferSharePass(rw io.ReadWriter, deposit []byte, left int64, pass []byte) (code string, err error) {
	b, err := appendPass(nil, pass)
	if err != nil {
		return "", err
	}
	return askBufferShare(rw, deposit, left, b)
}

func askBufferShare(rw io.ReadWriter, deposit []byte, left int64, pass []byte) (code string, err error) {
	if err := WriteBuffer(rw, deposit); err != nil {
		return "", err
	}
	if _, err := rw.Write(append(binary.BigEndian.AppendUint64(nil, uint64(max(left, 0))), pass...)); err != nil { // #nosec G115 -- bounded
		return "", err
	}
	w, err := ReadBufferWord(rw)
	if err != nil && w.Lend {
		err = mayLend{err}
	}
	return w.Share, err
}

// ReadBufferSize reads the size that AskBufferShare said.
func ReadBufferSize(r io.Reader) (int64, error) {
	var b [8]byte
	_, err := io.ReadFull(r, b[:])
	return int64(min(binary.BigEndian.Uint64(b[:]), math.MaxInt64)), err // #nosec G115 -- bounded
}

// WriteBufferWord writes w.
func WriteBufferWord(c io.Writer, w BufferWord) error {
	w.V = 1
	b, err := json.Marshal(w)
	if err != nil {
		return err
	}
	return WriteBuffer(c, b)
}

// ReadBufferWord reads a BufferWord; one with No is that BufferRefusal too.
func ReadBufferWord(r io.Reader) (w BufferWord, err error) {
	b, err := ReadBuffer(r)
	if err != nil {
		return w, err
	}
	if json.Unmarshal(b, &w) != nil || w.V != 1 || w.Have < 0 {
		return w, fmt.Errorf("%w: the computer's word on a phone's files", xfer.ErrProtocol)
	}
	if w.No != "" {
		return w, BufferRefusal(w.No)
	}
	return w, nil
}
