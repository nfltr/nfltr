// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"errors"
	"fmt"
	"io"
)

// The mailbox's binary frame:
//
//	kind (1 byte) | length (3 bytes, big-endian) | body

// The relay's frames; parties never send them. FrameEnd is the last frame
// on a receive stream: the session ended; FrameNotice is advisory and the
// session goes on. The body of both is a notice: its type byte (Notice),
// then its text.
const (
	FrameEnd    FrameKind = "END"
	FrameNotice FrameKind = "NOTICE"
)

// FrameBind is the sender's BIND of its nf1 address's rid to the box,
// only once the box is claimed:
// a carriage set holding carriage.NF1Bind. The relay answers NoticeBound,
// or ends the box (reason "bind"); it is never forwarded. One per box.
const FrameBind FrameKind = "BIND"

// FrameClaimed is the relay's answer to a claim, the first frame on the
// carrier that brought it (claim.go): JSON {sid, token, w[, signal][, quic][,
// drain][, alt]}.
const FrameClaimed FrameKind = "CLAIMED"

// FramePark and FrameBack are an end's words that its phone pauses the app
// and that it is back (spec/SharePark.tla): each a sealed control word like
// a WORD's, under the same key and sequence numbers, forwarded as one. The
// relay reads the kind alone; the other end believes the sealed word alone.
const (
	FramePark FrameKind = "PARK"
	FrameBack FrameKind = "BACK"
)

// MaxFrame is the longest frame body: a sealed WORD (64 KiB).
const MaxFrame = maxWordFrame

// RecordVersion is the open and claim's version ("v"); the relay refuses
// another with notice 8 (update).
const RecordVersion = 1

// ErrFrame is a frame the wire does not carry (unknown kind, too long).
var ErrFrame = errors.New("not an anonymous-share frame (an older or newer nfltr on the other end?); update both and share again")

var kindByte = map[FrameKind]byte{FramePAKE: 1, FrameConfirm: 2, FrameClose: 4, FrameEnd: 5, FrameNotice: 6, FrameAddress: 7, FrameWord: 8, FrameBind: 9, FrameReport: 10, FrameClaimed: 11, FramePark: 12, FrameBack: 13}

// Byte 3 is reserved: it was REC, the deleted record layer's data frame,
// and is never reused.
var byteKind = [...]FrameKind{1: FramePAKE, 2: FrameConfirm, 4: FrameClose, 5: FrameEnd, 6: FrameNotice, 7: FrameAddress, 8: FrameWord, 9: FrameBind, 10: FrameReport, 11: FrameClaimed, 12: FramePark, 13: FrameBack}

// WriteFrame writes f's header, then its body (no copy of the body).
func WriteFrame(w io.Writer, f Frame) error {
	k := kindByte[f.Kind]
	if k == 0 || len(f.Body) > MaxFrame {
		return fmt.Errorf("%w: %q, %d bytes", ErrFrame, f.Kind, len(f.Body))
	}
	n := len(f.Body)
	if _, err := w.Write([]byte{k, byte(n >> 16), byte(n >> 8), byte(n)}); err != nil || n == 0 { // #nosec G115 -- n <= MaxFrame < 1<<24, checked above
		return err
	}
	_, err := w.Write(f.Body)
	return err
}

// ReadFrame reads one frame: io.EOF before its first byte, ErrFrame for an
// unknown kind or a body over MaxFrame (before allocating it).
func ReadFrame(r io.Reader) (Frame, error) {
	k, n, err := readHeader(r)
	if err != nil {
		return Frame{}, err
	}
	return readBody(r, Frame{Kind: k}, n)
}

// readHeader reads a frame's kind and body length.
func readHeader(r io.Reader) (FrameKind, int, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return "", 0, err
	}
	n := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if int(h[0]) >= len(byteKind) || byteKind[h[0]] == "" || n > MaxFrame {
		return "", 0, fmt.Errorf("%w: kind %d, %d bytes", ErrFrame, h[0], n)
	}
	return byteKind[h[0]], n, nil
}

// readBody reads f's n-byte body into f.Body (allocated when f.Body has
// less capacity).
func readBody(r io.Reader, f Frame, n int) (Frame, error) {
	if n == 0 {
		f.Body = nil
		return f, nil
	}
	if cap(f.Body) < n {
		f.Body = make([]byte, n)
	}
	f.Body = f.Body[:n]
	if _, err := io.ReadFull(r, f.Body); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return Frame{}, err
	}
	return f, nil
}

// Notice is a relay notice's type byte: the first byte of an END or
// NOTICE frame's body and the "notice" of every refusal's JSON.
// Notices are advisory: they
// abort or retry, never report success (only the end-to-end ACK does).
type Notice byte

// The notices. One the client does not know, in a refusal or an END, is a
// newer relay's: it reads as ErrUpdate; in a NOTICE frame it is skipped
// (advisory).
const (
	NoticePing       Notice = 0 // NOTICE only: nothing (the idle ping)
	NoticeClosed     Notice = 1
	NoticeExpired    Notice = 2
	NoticeCap        Notice = 3 // the text is the budget's sentence
	NoticePeerGone   Notice = 4
	NoticeNoProgress Notice = 5
	NoticeStalled    Notice = 6
	NoticeFrame      Notice = 7
	NoticeUpdate     Notice = 8
	NoticeUsed       Notice = 9
	NoticeBusy       Notice = 10
	NoticeBroke      Notice = 11
	NoticeStripped   Notice = 12 // a carrier request without Upgrade: a proxy on the path dropped it
	NoticePass       Notice = 13 // open only: the relay refused the Plus pass (the text says why); nothing was opened
	NoticeDrain      Notice = 14 // NOTICE only, the party's: its last frame on this carrier (spec/CarrierDrain.tla)
	NoticeAck        Notice = 15 // NOTICE only, a resumed carrier's (resume.go): the frames read so far, uint64
	NoticeFrom       Notice = 16 // NOTICE only, a resumed carrier's first: the frames before the next one, uint64
	NoticeLost       Notice = 17 // END: a resumed carrier was cut while it held more than either side keeps; the share ends
	NoticePeerUpdate Notice = 18 // claim only: the opener's app is older than the claimer's (spec/WireVersion.tla); nothing was claimed
	NoticeNotHere    Notice = 19 // open only: this relay does not carry the share (ErrNotHere); nothing was opened or spent, the client tries the next listed relay
	NoticeIssuerDown Notice = 20 // open only: the Plus pass issuer did not answer (ErrIssuerDown), or, with a text, another relay holds the share (ErrHeld); nothing was opened, the client keeps the pass
	NoticePaused     Notice = 21 // END: signalling only, relay data refused (ErrPaused: the free relay is paused); the client does not try the next relay
	NoticeMigrate    Notice = 22 // NOTICE only, the relay's, on a carrier asked with SelectHeader: the relay measured the path bad, move to QUIC (spec/AnonCarrier.tla Measure)
	// NOTICE only, the relay's (spec/ShareGone.tla Tell): the other end
	// has no carrier attached / has one again; the party ends after
	// PeerLeftAfter detached (ErrPeerLeft), a re-attach cancels.
	NoticePeerDetached Notice = 23
	NoticePeerAttached Notice = 24
	// NOTICE only, the relay's, to the sender (W2): its BIND holds; told
	// once on each of its carriers from then on.
	NoticeBound Notice = 25
	// NOTICE only, the relay's, to an end that said PARK (spec/SharePark.tla
	// Take): it holds the share for it, or it does not (its source has too
	// many paused shares, or too many words wait for the other end).
	NoticeParked   Notice = 26
	NoticeParkFull Notice = 27
	// NOTICE only, the relay's first on a carrier without the hop's resume:
	// the sealed words it read from this end so far, uint64. The end sends
	// the later ones again, the same bytes (spec/SharePark.tla Attach).
	NoticeWords Notice = 28
	// END: a paused end did not come back within ParkFor.
	NoticePauseOver Notice = 29
	// NoticePeerPaused (NOTICE only, the relay's, before the pairing) tells
	// an end of a claimed share that the other end is paused, with the
	// milliseconds its pause may still last, uint64; 0: it is back.
	NoticePeerPaused Notice = 30
)

// lastNotice is the highest notice this client knows: a new notice takes
// the next byte and moves it (TestNoticeValuesUnique).
const lastNotice = NoticePeerPaused

// noticeOf is err's notice and the text it carries (a budget's sentence).
func noticeOf(err error) (Notice, string) {
	switch {
	case errors.Is(err, ErrExpired):
		return NoticeExpired, ""
	case errors.Is(err, ErrBudget):
		return NoticeCap, err.Error()
	case errors.Is(err, ErrPeerGone):
		return NoticePeerGone, ""
	case errors.Is(err, errNoProgress):
		return NoticeNoProgress, ""
	case errors.Is(err, errStalled):
		return NoticeStalled, ""
	case errors.Is(err, errFrame), errors.Is(err, ErrFrame):
		return NoticeFrame, ""
	case errors.Is(err, ErrPeerUpdate):
		return NoticePeerUpdate, ""
	case errors.Is(err, ErrUpdate):
		return NoticeUpdate, ""
	case errors.Is(err, ErrNotHere):
		return NoticeNotHere, ""
	case errors.Is(err, ErrIssuerDown):
		return NoticeIssuerDown, ""
	case errors.Is(err, ErrHeld): // notice 20 with a text: an older app reads ErrIssuerDown (keep the pass, retry)
		return NoticeIssuerDown, err.Error()
	case errors.Is(err, ErrPausedMonth): // notice 21 with a text: an older app reads ErrPaused
		return NoticePaused, err.Error()
	case errors.Is(err, ErrPaused):
		return NoticePaused, ""
	case errors.Is(err, ErrPass):
		return NoticePass, err.Error()
	case errors.Is(err, ErrUsedOrWrong):
		return NoticeUsed, ""
	case errors.Is(err, ErrAppsFull): // notice 10 with a text: an app that does not know it reads ErrBusy
		return NoticeBusy, err.Error()
	case errors.Is(err, ErrBusy):
		return NoticeBusy, ""
	case errors.Is(err, errStreamBroke):
		return NoticeBroke, ""
	case errors.Is(err, errUpgradeStripped):
		return NoticeStripped, ""
	case errors.Is(err, errHopGap):
		return NoticeLost, ""
	case errors.Is(err, ErrParkFull):
		return NoticeParkFull, ""
	case errors.Is(err, ErrPauseOver):
		return NoticePauseOver, ""
	}
	return NoticeClosed, ""
}

// errOf is the error a notice names.
func errOf(n Notice, text string) error {
	switch n {
	case NoticeExpired:
		return ErrExpired
	case NoticeCap:
		if text != "" {
			return budgetErr(text)
		}
		return ErrBudget
	case NoticePeerGone:
		return ErrPeerGone
	case NoticeNoProgress:
		return errNoProgress
	case NoticeStalled:
		return errStalled
	case NoticeFrame:
		return errFrame
	case NoticeUpdate:
		if text != "" {
			return updateErr(text)
		}
		return ErrUpdate
	case NoticePeerUpdate:
		return ErrPeerUpdate
	case NoticeUsed:
		return ErrUsedOrWrong
	case NoticeBusy:
		if text == ErrAppsFull.Error() {
			return ErrAppsFull
		}
		return ErrBusy
	case NoticeBroke:
		return errStreamBroke
	case NoticeStripped:
		return errUpgradeStripped
	case NoticePass:
		return passErr(errors.New(text))
	case NoticeNotHere:
		return ErrNotHere
	case NoticeIssuerDown:
		if text == ErrHeld.Error() {
			return ErrHeld
		}
		return ErrIssuerDown
	case NoticePaused:
		if text == ErrPausedMonth.Error() {
			return ErrPausedMonth
		}
		return ErrPaused
	case NoticeLost:
		return errHopGap
	case NoticeParkFull:
		return ErrParkFull
	case NoticePauseOver:
		return ErrPauseOver
	}
	if n > lastNotice { // a newer relay's refusal: not a plain close (F2)
		return ErrUpdate
	}
	return errClosed
}

// EndFrame is the relay's END for a mailbox end's error: its notice byte,
// then a budget's sentence; HTTPMailbox.Recv returns it as an error with
// the same text as the in-process mailbox's.
func EndFrame(err error) Frame {
	n, text := noticeOf(err)
	return Frame{Kind: FrameEnd, Body: append([]byte{byte(n)}, text...)}
}

// endOf is the error an END's (or NOTICE's) body names.
func endOf(body []byte) error {
	if len(body) == 0 {
		return errClosed
	}
	return errOf(Notice(body[0]), string(body[1:]))
}
