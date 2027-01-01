// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package anonshare is the anonymous share and pairing session
// (spec/AnonShare.tla,
// spec/proverif/anon_share.pv): CPace (draft-irtf-cfrg-cpace, ristretto255)
// over the relay's rendezvous mailbox, explicit key confirmation with the
// receiver first, then typed AEAD records ending in an authenticated END
// and ACK. The sender runs its PAKE at most once and a receiver never
// retries a code, so a relay in the middle gets one online guess per party
// (two per code, AnonShare.tla OneGuessPerParty); a failed confirmation
// burns the session. The relay side (one claim, expiry, the nf1anon budget
// class) is Rendezvous.
package anonshare

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"sync"
	"time"
)

// Kind is the mailbox path: /s (share) or /p (pair). It is CPace's channel
// identifier, so a share secret never confirms a pair session.
type Kind string

// The kinds.
const (
	KindShare Kind = "s"
	KindPair  Kind = "p"
)

// The session's lives (AnonShare.tla Unclaimed, Claimed). HandshakeWait
// bounds each side's wait for the rest of the handshake from the first
// PAKE, and the sender's wait for the receiver's ACK.
// Claimed is the share's join life: past it a claimed share lives on only
// while it moves (AnonShare.tla QuietDue, CapDue): the relay
// ends it after 2 min with less than 64 KiB written to either
// end, and 24 h after the claim at the latest.
const (
	Unclaimed     = 10 * time.Minute
	Claimed       = time.Hour
	HandshakeWait = 60 * time.Second
	claimedQuiet  = 2 * time.Minute
	claimedLife   = 24 * time.Hour
	movedUnit     = 64 << 10
)

// clockPoll is how often a wait re-reads the injected clock, which may
// step (a test's fake clock, a device's clock change).
const clockPoll = 100 * time.Millisecond

// maxType is a pair word's type's most bytes (Session.Pair).
const maxType = 32

// FrameKind is a mailbox frame's kind; the relay reads only this.
type FrameKind string

// The frames after CLAIM (OPEN and CLAIM are the relay's own calls).
const (
	FramePAKE    FrameKind = "PAKE"
	FrameConfirm FrameKind = "CONFIRM"
	FrameClose   FrameKind = "CLOSE"
	// FrameAddress is the sender's one sealed nf1 address and FrameWord a
	// sealed control word either way (control.go; one-address-share.md
	// W3, W4): forwarded end to end, never parsed by the relay.
	FrameAddress FrameKind = "ADDRESS"
	FrameWord    FrameKind = "WORD"
)

// The CLOSE reasons.
const (
	ReasonDone      = "done"
	ReasonDeclined  = "declined"
	ReasonFailed    = "failed"
	ReasonCancelled = "cancelled"
	ReasonVersion   = "version"
	ReasonPaused    = "paused" // a signalling share (the free relay paused) that cannot go direct: ErrPaused at the peer
	// ReasonSuspended: the phone's system suspends the app (it went to the
	// background): ErrPeerSuspended at the peer.
	ReasonSuspended = "suspended"
)

// Frame is one mailbox frame; Body is opaque to the relay.
type Frame struct {
	Kind FrameKind
	Body []byte
}

// Mailbox is the port to the relay: one party's end of a claimed session.
// Recv blocks until a frame, the session's end or ctx's.
type Mailbox interface {
	Send(ctx context.Context, f Frame) error
	Recv(ctx context.Context) (Frame, error)
}

// The refusals, each naming the next step (design "Errors").
var (
	ErrUsedOrWrong = errors.New("this code was already used or is wrong; ask the sender to share again (nfltr send ...) for a new code")
	ErrExpired     = errors.New("this share expired (10 min unclaimed; once received, 2 min without progress after its first hour, or 24 h); ask the sender to share again")
	ErrWrongGuess  = errors.New("someone tried a wrong code; nothing was sent and the code is burned; run nfltr send ... again")
	ErrBurned      = errors.New("this share already ran its one exchange; run nfltr send ... again for a new code")
	ErrDeclined    = errors.New("the receiver declined; nothing was sent")
	ErrCancelled   = errors.New("the other side cancelled; nothing more will arrive; ask them to share again")
	// ErrPeerSuspended is the peer's CLOSE "suspended": its phone paused the
	// app in the background, so it can move nothing more.
	ErrPeerSuspended = errors.New("the other side's phone paused the app in the background, so the share stopped; ask them to keep it open until the transfer finishes, then share again")
	ErrRecord        = errors.New("a record failed its integrity check; the share is closed; ask the sender to share again")
	// ErrIncomplete is a CLOSE (any reason: the relay can write one) read
	// before xfer's OK settled the share.
	ErrIncomplete = errors.New("the share ended before it was complete; nothing is confirmed: ask the sender to share again")
)

// ErrPeerFailed is the peer's CLOSE "failed" after the handshake: it
// stopped after an error on its side (its file changed, its transfer
// stalled, a word of this side's it could not open), not an integrity
// failure here and not a clean CLOSE: a receiver discards what it kept. It
// is also ErrIncomplete (errors.Is), so check it first.
var ErrPeerFailed error = peerFailed{}

type peerFailed struct{}

func (peerFailed) Error() string {
	return "the other side stopped the share after an error on its side; nothing more will arrive and nothing is confirmed: ask the sender to share again"
}

func (peerFailed) Is(target error) bool { return target == ErrIncomplete }

// Form is the kind of password: a code's words or a pairing QR's 128-bit
// secret. It is bound in CPace's CI, so the two forms
// never confirm each other, and checked before any PAKE.
type Form byte

// The forms.
const (
	FormWords Form = 'w'
	FormQR    Form = 'q'
)

// Secret is what both sides know: the kind, the relay's routing id (SID:
// bound in CPace's CI, never the keys' session id, which is sid_output),
// the password and its form (a share's code words, a pairing QR's secret).
type Secret struct {
	Kind     Kind
	SID      [16]byte
	Password []byte
	Form     Form
}

// errForm is a Secret whose password does not fit its form; no PAKE runs.
var errForm = errors.New("anonshare: the password does not fit its form (three code words, or a 16-byte QR secret)")

func (s Secret) check() error {
	switch {
	case s.Form == FormWords && validWords(string(s.Password)):
	case s.Form == FormQR && len(s.Password) == 16:
	default:
		return errForm
	}
	return nil
}

// generatorInputs is CPace's PRS and CI for version v, the claimer's
// range a and the opener's b: CI = lv_cat(label, kind, form, v, a, b, rid)
// (draft 4.1, 10.5), so a relay that edits a range, the version or the
// routing id fails confirmation. CPace's sid is empty.
func (s Secret) generatorInputs(v byte, a, b Wire) (prs, ci []byte) {
	return s.Password, lvCat([]byte(label), []byte(s.Kind), []byte{byte(s.Form)}, []byte{v}, []byte{byte(a.Lo), byte(a.Hi)}, []byte{byte(b.Lo), byte(b.Hi)}, s.SID[:]) // #nosec G115 -- a range is at most 255 (Wire.valid)
}

// keys is the key schedule: HKDF-SHA256 over ISK with sid_output as salt
// (RFC 5869), each key under its own label: the control session's
// (control.go) "address S->R" key (the ADDRESS frame) and the two
// directions' "control" keys (WORD; one-address-share.md W1). Key
// confirmation is confirmTag's, under mac_key.
type keys struct{ addr, ctlToR, ctlToS []byte }

func schedule(isk, sidOut []byte) (keys, error) {
	var k keys
	for _, x := range []struct {
		dst   *[]byte
		label string
	}{{&k.addr, "address S->R"}, {&k.ctlToR, "control S->R"}, {&k.ctlToS, "control R->S"}} {
		b, err := hkdf.Key(sha256.New, isk, sidOut, label+" "+x.label, 32)
		if err != nil {
			return keys{}, err
		}
		*x.dst = b
	}
	return k, nil
}

// Sender is the side that opened the session. It runs at most one PAKE.
type Sender struct {
	s      Secret
	opened time.Time
	now    func() time.Time
	wire   Wire // the range it opened with (zero: ThisWire); a test plays a later build with it
	mu     sync.Mutex
	ran    bool
}

// NewSender is the sender of the session the relay opened at opened.
// now is the clock (nil: time.Now).
func NewSender(s Secret, opened time.Time, now func() time.Time) *Sender {
	if now == nil {
		now = time.Now
	}
	return &Sender{s: s, opened: opened, now: now}
}

// handshake is a confirmed CPace v4 run: the keyed session id
// sid_output and the key schedule.
type handshake struct {
	sidOut []byte
	k      keys
	parks  bool // the other side knows a pause (adPark)
}

// waitBy is the deadline of a wait of the pairing that began at start and
// lasts d; it stands while a side is paused and starts again with the end of
// the pause (spec/SharePark.tla WaitOver).
func waitBy(mb Mailbox, start time.Time, d time.Duration, now func() time.Time) func() time.Time {
	m := boxOf(mb)
	return func() time.Time {
		if m == nil {
			return start.Add(d)
		}
		from, stands := m.waitedFrom(start, now)
		if stands {
			from = now()
		}
		return from.Add(d)
	}
}

// codeBy is the deadline of an unclaimed share opened at opened. A sender
// back from a pause first reads what waited: a claim may have come in time
// (spec/SharePark.tla CodeOver).
func codeBy(mb Mailbox, opened time.Time, now func() time.Time) func() time.Time {
	m := boxOf(mb)
	return func() time.Time {
		by := opened.Add(Unclaimed)
		if m == nil {
			return by
		}
		awake, stands, ever := m.awakeFor()
		if stands {
			awake, ever = 0, true
		}
		if ever {
			by = latest(by, now().Add(PeerLeftAfter-awake))
		}
		return by
	}
}

// say sends f, a frame of the pairing: none goes while this side is paused.
func say(ctx context.Context, mb Mailbox, f Frame) error {
	if m := boxOf(mb); m != nil {
		return m.sendAwake(ctx, mb, f)
	}
	return mb.Send(ctx, f)
}

// Exchange waits for the receiver's PAKE until the unclaimed life ends,
// answers, checks the receiver's confirmation and returns the control
// Session (control.go). A wrong one closes the session (failed) and
// returns ErrWrongGuess; a second call returns ErrBurned whatever the
// first's outcome (OneGuess, mutant sender-rearm).
func (sd *Sender) Exchange(ctx context.Context, mb Mailbox) (*Session, error) {
	h, err := sd.handshake(ctx, mb)
	if err != nil {
		return nil, err
	}
	return newSession(mb, h, true)
}

// handshake is Exchange's one PAKE run.
func (sd *Sender) handshake(ctx context.Context, mb Mailbox) (handshake, error) {
	sd.mu.Lock()
	ran := sd.ran
	sd.ran = true
	sd.mu.Unlock()
	if ran {
		return handshake{}, ErrBurned
	}
	if err := sd.s.check(); err != nil {
		return handshake{}, err
	}
	// The unclaimed life runs on the injected clock.
	yaMsg, err := expect(ctx, mb, FramePAKE, codeBy(mb, sd.opened, sd.now), sd.now)
	if errors.Is(err, errLate) {
		return handshake{}, ErrExpired
	}
	if err != nil {
		return handshake{}, err
	}
	claimed := sd.now()
	own := sd.wire.orThis()
	v, wa, ya, adA, err := parsePAKEV(yaMsg) // the claimer's pick and range (WireVersion.tla Answer)
	if pick, ok := pickWire(wa, own); err == nil && (!wa.valid() || !ok || pick != v) {
		err = versionErr(wa) // the claimer must pick the highest version both ranges hold
	}
	if errors.Is(err, ErrVersion) {
		_ = mb.Send(ctx, Frame{FrameClose, []byte(ReasonVersion)})
		return handshake{}, err
	}
	adB := adPark(sd.s.Kind) // CPace ADb, bound in ISK
	prs, ci := sd.s.generatorInputs(v, wa, own)
	b := newCPace(nil, generator(prs, ci, nil))
	var isk, sidOut []byte
	if err == nil {
		tr := transcriptIR(ya, adA, b.Y, adB)
		isk, err = b.isk(nil, ya, tr)
		sidOut = sidOutput(tr)
	}
	if err != nil {
		_ = mb.Send(ctx, Frame{FrameClose, []byte(ReasonFailed)})
		return handshake{}, ErrWrongGuess
	}
	k, err := schedule(isk, sidOut)
	if err != nil {
		return handshake{}, err
	}
	mk := macKey(isk)
	if err := say(ctx, mb, Frame{FramePAKE, pakeMsgV(v, own, b.Y, adB)}); err != nil {
		return handshake{}, err
	}
	// a claimer that stops after its PAKE is a wrong guess too (F5)
	macR, err := expect(ctx, mb, FrameConfirm, waitBy(mb, claimed, HandshakeWait, sd.now), sd.now)
	if err != nil && !errors.Is(err, ErrUsedOrWrong) && !errors.Is(err, errLate) {
		return handshake{}, err
	}
	// a wrong frame in place of the confirmation is a wrong one too
	if err != nil || !hmac.Equal(macR, confirmTag(mk, ya, adA)) {
		_ = mb.Send(ctx, Frame{FrameClose, []byte(ReasonFailed)})
		return handshake{}, ErrWrongGuess
	}
	if err := say(ctx, mb, Frame{FrameConfirm, confirmTag(mk, b.Y, adB)}); err != nil {
		return handshake{}, err
	}
	return handshake{sidOut, k, adParks(adA)}, nil
}

// ReceiveSession runs the receiver's side on a claimed mailbox: PAKE
// first, then its confirmation first, ending in a control Session
// (control.go). A wrong password ends in ErrUsedOrWrong.
func ReceiveSession(ctx context.Context, mb Mailbox, s Secret, now func() time.Time) (*Session, error) {
	if now == nil {
		now = time.Now
	}
	h, err := receiveHandshake(ctx, mb, s, now)
	if err != nil {
		return nil, err
	}
	return newSession(mb, h, false)
}

// receiveHandshake is the receiver's one PAKE run (ReceiveSession); now is not nil.
func receiveHandshake(ctx context.Context, mb Mailbox, s Secret, now func() time.Time) (handshake, error) {
	if err := s.check(); err != nil {
		return handshake{}, err
	}
	by := waitBy(mb, now(), HandshakeWait, now) // F5: the sender answers in time or the code is spent
	failed := func() (handshake, error) {
		_ = mb.Send(ctx, Frame{FrameClose, []byte(ReasonFailed)})
		return handshake{}, ErrUsedOrWrong
	}
	// The highest version both speak (WireVersion.tla Claim): the opener's
	// range from the claim's answer; none known, this build's highest.
	// The opener's range goes into CI as the claim answered it: a relay
	// that forged it fails confirmation.
	v, opener := wireVersion, ThisWire
	if pw, ok := mb.(interface{ OpenerWire() Wire }); ok {
		var meet bool
		opener = pw.OpenerWire().orThis()
		if v, meet = pickWire(ThisWire, opener); !meet {
			_ = mb.Send(ctx, Frame{FrameClose, []byte(ReasonVersion)})
			return handshake{}, ErrVersion
		}
	}
	adA := adPark(s.Kind) // CPace ADa, bound in ISK
	prs, ci := s.generatorInputs(v, ThisWire, opener)
	a := newCPace(nil, generator(prs, ci, nil))
	if err := say(ctx, mb, Frame{FramePAKE, pakeMsgV(v, ThisWire, a.Y, adA)}); err != nil {
		return handshake{}, err
	}
	ybMsg, err := expect(ctx, mb, FramePAKE, by, now)
	if errors.Is(err, errLate) {
		return failed()
	}
	if err != nil {
		return handshake{}, err
	}
	vb, _, yb, adB, err := parsePAKEV(ybMsg)
	if errors.Is(err, ErrVersion) || err == nil && vb != v { // the opener answers the version picked
		err = ErrVersion
		_ = mb.Send(ctx, Frame{FrameClose, []byte(ReasonVersion)})
		return handshake{}, err
	}
	var isk, sidOut []byte
	if err == nil {
		tr := transcriptIR(a.Y, adA, yb, adB)
		isk, err = a.isk(nil, yb, tr) // refuses yb == a.Y before any tag: both tags share mac_key
		sidOut = sidOutput(tr)
	}
	if err != nil {
		return failed()
	}
	k, err := schedule(isk, sidOut)
	if err != nil {
		return handshake{}, err
	}
	mk := macKey(isk)
	if err := say(ctx, mb, Frame{FrameConfirm, confirmTag(mk, a.Y, adA)}); err != nil {
		return handshake{}, err
	}
	macS, err := expect(ctx, mb, FrameConfirm, by, now)
	if errors.Is(err, errLate) {
		return failed()
	}
	if err != nil {
		return handshake{}, err
	}
	if !hmac.Equal(macS, confirmTag(mk, yb, adB)) {
		return failed() // F5: the sender is told, not left holding a Session
	}
	return handshake{sidOut, k, adParks(adB)}, nil
}

// errLate is a wait past its deadline on the injected clock.
var errLate = errors.New("anonshare: deadline passed")

// endBy is ctx, ended once by has passed on the clock now. Both are read
// again every clockPoll: the clock may step, and by moves with a pause.
func endBy(ctx context.Context, by func() time.Time, now func() time.Time) (context.Context, context.CancelFunc) {
	wctx, cancel := context.WithCancel(ctx)
	go func() {
		t := time.NewTimer(0)
		defer t.Stop()
		for {
			select {
			case <-wctx.Done():
				return
			case <-t.C:
				left := by().Sub(now())
				if left <= 0 {
					cancel()
					return
				}
				t.Reset(min(left, clockPoll))
			}
		}
	}()
	return wctx, cancel
}

// Within is ctx for a wait of d for the other side's next frame: it ends
// after d, which stands while a side is paused and starts again with the end
// of the pause, as the waits of the pairing do. stop frees it.
func (s *Session) Within(ctx context.Context, d time.Duration) (wait context.Context, stop context.CancelFunc) {
	return endBy(ctx, waitBy(s.mb, time.Now(), d, time.Now), time.Now)
}

// recvBy is mb.Recv until by on the clock now (errLate after it), or ctx's
// end.
func recvBy(ctx context.Context, mb Mailbox, by func() time.Time, now func() time.Time) (Frame, error) {
	wctx, cancel := endBy(ctx, by, now)
	defer cancel()
	f, err := mb.Recv(wctx)
	if err != nil && ctx.Err() == nil && wctx.Err() != nil || err == nil && now().After(by()) {
		return Frame{}, errLate
	}
	return f, err
}

// expect reads one frame of kind want by the deadline by (errLate after it). A
// CLOSE maps to its error; any other frame is a broken session.
func expect(ctx context.Context, mb Mailbox, want FrameKind, by func() time.Time, now func() time.Time) ([]byte, error) {
	f, err := recvBy(ctx, mb, by, now)
	if err != nil {
		return nil, err
	}
	switch f.Kind {
	case want:
		return f.Body, nil
	case FrameClose:
		return nil, closeErr(string(f.Body))
	default:
		return nil, ErrUsedOrWrong
	}
}

// peerCloseErr is a CLOSE read after the handshake (a
// Session's): closeErr's, but "failed" is ErrPeerFailed and "declined"
// ErrIncomplete.
func peerCloseErr(reason string) error {
	err := closeErr(reason)
	switch {
	case errors.Is(err, ErrUsedOrWrong): // "failed": the peer stopped after an error on its side
		return ErrPeerFailed
	case errors.Is(err, ErrDeclined):
		return ErrIncomplete // an authentic decline is a DECLINE record
	}
	return err
}

func closeErr(reason string) error {
	switch reason {
	case ReasonFailed:
		return ErrUsedOrWrong
	case ReasonDeclined:
		return ErrDeclined
	case ReasonDone:
		return ErrIncomplete // a CLOSE is no proof: only xfer's OK is
	case ReasonVersion:
		return ErrVersion
	case ReasonPaused:
		return ErrPaused
	case ReasonSuspended:
		return ErrPeerSuspended
	default:
		return ErrCancelled
	}
}
