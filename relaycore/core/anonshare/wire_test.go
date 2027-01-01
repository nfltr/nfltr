// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	in := []Frame{{FramePAKE, []byte{1, 2, 3}}, {FrameConfirm, nil}, {FrameWord, bytes.Repeat([]byte{0xa5}, MaxFrame)}, {FrameClose, []byte("done")}, {FrameEnd, []byte("expired")}}
	for _, f := range in {
		if err := WriteFrame(&buf, f); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := buf.Len(), 4*len(in)+3+4+7+MaxFrame; got != want {
		t.Fatalf("encoded %d bytes, want %d (4-byte header, no padding)", got, want)
	}
	for _, want := range in {
		f, err := ReadFrame(&buf)
		if err != nil || f.Kind != want.Kind || !bytes.Equal(f.Body, want.Body) {
			t.Fatalf("got %v %d %v, want %v %d", f.Kind, len(f.Body), err, want.Kind, len(want.Body))
		}
	}
	if _, err := ReadFrame(&buf); err != io.EOF {
		t.Fatalf("after the last frame: %v, want io.EOF", err)
	}
}

func TestFrameRefusals(t *testing.T) {
	t.Parallel()
	if err := WriteFrame(io.Discard, Frame{"BOGUS", nil}); !errors.Is(err, ErrFrame) {
		t.Fatalf("unknown kind: %v", err)
	}
	if err := WriteFrame(io.Discard, Frame{FrameWord, make([]byte, MaxFrame+1)}); !errors.Is(err, ErrFrame) {
		t.Fatalf("long body: %v", err)
	}
	for name, b := range map[string][]byte{
		"kind 0":        {0, 0, 0, 0},
		"kind 255":      {255, 0, 0, 0},
		"kind 3 (REC)":  {3, 0, 0, 1, 0},
		"over MaxFrame": {8, (MaxFrame + 1) >> 16, (MaxFrame + 1) >> 8 & 0xff, (MaxFrame + 1) & 0xff},
		"max length":    {8, 0xff, 0xff, 0xff},
	} {
		if _, err := ReadFrame(bytes.NewReader(b)); !errors.Is(err, ErrFrame) {
			t.Errorf("%s: %v, want ErrFrame", name, err)
		}
	}
	for name, b := range map[string][]byte{"half header": {8, 0}, "short body": {8, 0, 0, 5, 1, 2}} {
		if _, err := ReadFrame(bytes.NewReader(b)); err != io.ErrUnexpectedEOF {
			t.Errorf("%s: %v, want io.ErrUnexpectedEOF", name, err)
		}
	}
}

// TestEndFrameReasons: the relay's END names the reason the client maps
// back to the same error the in-process mailbox returns.
func TestEndFrameReasons(t *testing.T) {
	t.Parallel()
	for _, err := range []error{ErrExpired, ErrBudget, errClosed, ErrPeerGone, errStalled, errFrame, DefaultLimits.cutErr()} {
		f := EndFrame(err)
		if got := endOf(f.Body); f.Kind != FrameEnd || got.Error() != err.Error() || errors.Is(err, ErrBudget) != errors.Is(got, ErrBudget) {
			t.Errorf("%v: END %q maps to %v", err, f.Body, got)
		}
	}
}

func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{1, 0, 0, 1, 9})
	f.Add([]byte{3, 0, 0, 0})
	f.Add([]byte{5, 0, 0, 4, 'c', 'a', 'p', 'x'})
	f.Add([]byte{3, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := ReadFrame(bytes.NewReader(b))
		if err != nil {
			return
		}
		var out bytes.Buffer
		if err := WriteFrame(&out, fr); err != nil {
			t.Fatalf("a frame ReadFrame took is refused by WriteFrame: %v", err)
		}
		if !bytes.Equal(out.Bytes(), b[:out.Len()]) {
			t.Fatalf("re-encoded %x, read from %x", out.Bytes(), b)
		}
	})
}

// TestNoticeUnknownIsUpdate: a notice this client does not know, in an
// END or a refusal, is a newer relay's: it reads as ErrUpdate (the next
// step: update), never as closed or success; a NOTICE frame mid-stream is
// skipped.
func TestNoticeUnknownIsUpdate(t *testing.T) {
	t.Parallel()
	for _, n := range []byte{byte(lastNotice) + 1, 200, 255} {
		if err := endOf([]byte{n, 'x'}); !errors.Is(err, ErrUpdate) || errors.Is(err, errClosed) {
			t.Fatalf("unknown notice %d in an END: %v", n, err)
		}
		if err := errOf(Notice(n), ""); !errors.Is(err, ErrUpdate) {
			t.Fatalf("unknown notice %d in a refusal: %v", n, err)
		}
	}
	if err := endOf([]byte{byte(NoticeClosed)}); !errors.Is(err, errClosed) {
		t.Fatalf("closed: %v", err)
	}
	if err := endOf(nil); !errors.Is(err, errClosed) {
		t.Fatalf("empty END: %v", err)
	}
	if err := endOf(EndFrame(ErrPeerGone).Body); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("peer gone: %v", err)
	}
}

// TestConnConcurrentSendsInOrder (AnonAck.tla Send: a record's dseq is
// taken as it goes on the carrier; mutant send-unordered): the stripes on
