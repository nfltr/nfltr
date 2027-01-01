// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/send/xfer"
)

// readTransfer149 is ReadTransfer of v2.1.149, copied as it was. Its services
// end the session on an error, with no word.
func readTransfer149(r io.Reader) (Transfer, error) {
	const linkBit, codeBit, onceBit, lookBit, MaxSessions = 0x80, 0x20, 0x40, 0x10, 8
	var b [25]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return Transfer{}, err
	}
	t := Transfer{Sessions: b[24] &^ (linkBit | codeBit | lookBit), Link: b[24]&linkBit != 0, Code: b[24]&codeBit != 0, Look: b[24]&lookBit != 0}
	if t.Link {
		t.Sessions, t.Once = t.Sessions&^onceBit, t.Sessions&onceBit != 0
	} else if t.Look && t.Sessions&onceBit != 0 {
		t.Sessions, t.Look, t.Share = t.Sessions&^onceBit, false, true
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

var buffers = map[Buffer]byte{BufferPut: 0x41, BufferFetch: 0x61, BufferAsk: 0x71, BufferPay: 0xe1}

func TestTransferBuffer(t *testing.T) {
	t.Parallel()
	for what, count := range buffers {
		for n := byte(1); n <= MaxSessions; n++ {
			var b bytes.Buffer
			want := Transfer{Sessions: n, Buffer: what}
			if err := WriteTransfer(&b, want); err != nil {
				t.Fatal(err)
			}
			raw := bytes.Clone(b.Bytes())
			if raw[24] != count+n-1 {
				t.Errorf("the count is %#x, want %#x", raw[24], count+n-1)
			}
			if got, err := ReadTransfer(&b); !errors.Is(err, ErrBuffer) || got != want {
				t.Errorf("%+v, %v, want %+v", got, err, want)
			}
			raw[3] = 1
			if got, err := ReadTransfer(bytes.NewReader(raw)); err == nil || errors.Is(err, ErrBuffer) {
				t.Errorf("with an id: %+v, %v", got, err)
			}
		}
	}
	// What v2.1.149 takes is none of them, and reads as it did.
	for n := range 256 {
		b := append(make([]byte, 24), byte(n))
		was, err := readTransfer149(bytes.NewReader(b))
		if err != nil {
			continue
		}
		if got, err := ReadTransfer(bytes.NewReader(b)); err != nil || got != was {
			t.Errorf("%#x: %+v, %v, was %+v", n, got, err, was)
		}
	}
}

// openAt is OpenBuffer at a service that says hello, reads with read and, when
// that takes the Transfer, says answer. A service that waits for more after it
// took it as a send would hang the test.
func openAt(t *testing.T, what Buffer, read func(io.Reader) (Transfer, error), answer string) error {
	t.Helper()
	mine, theirs := net.Pipe()
	defer mine.Close() //nolint:errcheck
	_ = mine.SetDeadline(time.Now().Add(time.Minute))
	go func() {
		defer theirs.Close() //nolint:errcheck
		_, _ = io.WriteString(theirs, RecvHello)
		tr, err := read(theirs)
		if err != nil && !errors.Is(err, ErrBuffer) {
			return
		}
		if tr.Buffer != what { // a send: its frames come next
			_, _ = io.Copy(io.Discard, theirs)
			return
		}
		_, _ = io.WriteString(theirs, answer)
	}()
	return Grant{}.OpenBuffer(mine, what)
}

func TestAServiceFromBeforeRefusesABuffer(t *testing.T) {
	t.Parallel()
	for what := range buffers {
		if err := openAt(t, what, readTransfer149, ""); !errors.Is(err, ErrNoBuffer) {
			t.Errorf("%d at v2.1.149: %v, want ErrNoBuffer", what, err)
		}
	}
}

func TestOpenBuffer(t *testing.T) {
	t.Parallel()
	for what := range buffers {
		if err := openAt(t, what, ReadTransfer, BufferHello); err != nil {
			t.Errorf("%d: %v", what, err)
		}
		if err := openAt(t, what, ReadTransfer, BufferHello[:5]); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("a cut answer: %v, want a cut", err)
		}
		if err := openAt(t, what, ReadTransfer, strings.Repeat("x", len(BufferHello))); !errors.Is(err, xfer.ErrProtocol) {
			t.Errorf("another protocol: %v", err)
		}
	}
}
