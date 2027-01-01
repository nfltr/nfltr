// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// The findings of a break-in attempt as tests
// of the normal suite: each failed once. The relay here is
// the attacker's: two queues and hooks on each side's frames.

// memBox is a relay the attacker wrote: two queues, no rules.
type memBox struct{ in, out chan Frame }

func memPipe() (a, b memBox) {
	x, y := make(chan Frame, 64), make(chan Frame, 64)
	return memBox{x, y}, memBox{y, x}
}

func (c memBox) Send(ctx context.Context, f Frame) error {
	select {
	case c.out <- f:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c memBox) Recv(ctx context.Context) (Frame, error) {
	select {
	case f := <-c.in:
		return f, nil
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	}
}

// tap rewrites the frames one side receives (nil: as is; a zero Frame is
// dropped) and keeps the frames it sends.
type tap struct {
	Mailbox
	recv func(Frame) Frame
	sent chan Frame
	send func(Frame) error // non-nil: Send fails with it, the frame unsent
	// ended, once closed, is the relay's END(closed): the next Recv (woken
	// by any frame) returns errClosed, as HTTPMailbox's does.
	ended chan struct{}
	// wrap (pairUp; nil: none) wraps the tap before the handshake: the
	// Conn's mailbox from the start.
	wrap func(Mailbox) Mailbox
}

func (h tap) over() Mailbox {
	if h.wrap == nil {
		return h
	}
	return h.wrap(h)
}

func (h tap) Recv(ctx context.Context) (Frame, error) {
	for {
		f, err := h.Mailbox.Recv(ctx)
		if h.ended != nil {
			select {
			case <-h.ended:
				return Frame{}, errClosed
			default:
			}
		}
		if err != nil || h.recv == nil {
			return f, err
		}
		if f = h.recv(f); f.Kind != "" {
			return f, nil
		}
	}
}

func (h tap) Send(ctx context.Context, f Frame) error {
	if h.sent != nil {
		h.sent <- f
	}
	if h.send != nil {
		if err := h.send(f); err != nil {
			return err
		}
	}
	return h.Mailbox.Send(ctx, f)
}

// tctx is a test's context: a bound against a hang only, never a wait a
// test passes by (a loaded machine is slower, not wrong: make
// test-under-load).
func tctx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// sleepIn waits d on the clock of the synctest bubble it runs in (never
// outside one: the check reads time.Sleep, not this).
func sleepIn(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// afterIn is time.After on the clock of the synctest bubble it runs in.
func afterIn(d time.Duration) <-chan struct{} {
	c := make(chan struct{})
	time.AfterFunc(d, func() { close(c) })
	return c
}

var testWords = []byte("orbit-velvet-canyon")

// The tests' end of a share, as nfltr's xfer ends one: the sender's last
// record FIN, the receiver's answer OK (xfer's OK: ShareCore.tla XferOK),
// each side's Flush, the sender's CLOSE(done).
const (
	recFin = "FIN"
	recOK  = "OK"
)

// errFin is readToFin's FIN.
var errFin = errors.New("FIN")

// TestSenderHandshakeDeadline (F5, mutant no-handshake-deadline): a claimer that
// sends its PAKE and stops is a wrong guess after HandshakeWait on the
// injected clock; a sender that stops after its PAKE (or confirms wrong)
// is "used or wrong" for the receiver, and the sender is told (CLOSE).
func TestSenderHandshakeDeadline(t *testing.T) {
	t.Parallel()
	t.Run("sender", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// a pipe, not the relay: the relay's own Handshake (45 s) would
			// close the share first (TestHandshakeDeadline); this is the
			// sender's deadline against a relay that does not.
			clk := newClock()
			ctx := tctx(t)
			smb, mb := memPipe()
			sid := NewSecret()
			done := make(chan error, 1)
			go func() {
				_, err := NewSender(Secret{KindShare, sid, testWords, FormWords}, clk.now(), clk.now).Exchange(ctx, smb)
				done <- err
			}()
			g := Secret{KindShare, sid, []byte("abandon-abandon-abandon"), FormWords}
			prs, ci := g.generatorInputs(wireVersion, ThisWire, ThisWire)
			if err := mb.Send(ctx, Frame{FramePAKE, pakeMsg(newCPace(nil, generator(prs, ci, nil)).Y, nil)}); err != nil {
				t.Fatal(err)
			}
			if f, err := mb.Recv(ctx); err != nil || f.Kind != FramePAKE {
				t.Fatal(f.Kind, err)
			}
			clk.add(HandshakeWait + time.Second)
			if err := <-done; !errors.Is(err, ErrWrongGuess) {
				t.Fatalf("sender after a silent claimer: %v, want ErrWrongGuess", err)
			}
			if f, err := mb.Recv(ctx); err != nil || f.Kind != FrameClose || string(f.Body) != ReasonFailed {
				t.Fatalf("the claimer was not told: %v %v", f, err)
			}
		})
	})
	for _, stage := range []string{"pake", "confirm", "bad confirm"} {
		t.Run("receiver "+stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clk := newClock()
				ctx := tctx(t)
				a, b := memPipe()
				sec := Secret{KindShare, NewSecret(), testWords, FormWords}
				done := make(chan error, 1)
				go func() { _, err := ReceiveSession(ctx, b, sec, clk.now); done <- err }()
				ya, _ := a.Recv(ctx)
				if stage != "pake" {
					prs, ci := sec.generatorInputs(wireVersion, ThisWire, ThisWire)
					y := newCPace(nil, generator(prs, ci, nil))
					_ = a.Send(ctx, Frame{FramePAKE, pakeMsg(y.Y, nil)})
					_, _ = a.Recv(ctx) // confirm-R
					if stage == "bad confirm" {
						_ = a.Send(ctx, Frame{FrameConfirm, make([]byte, 32)})
					}
					_ = ya
				}
				if stage != "bad confirm" {
					clk.add(HandshakeWait + time.Second)
				}
				if err := <-done; !errors.Is(err, ErrUsedOrWrong) {
					t.Fatalf("receiver: %v, want ErrUsedOrWrong", err)
				}
				if f, err := a.Recv(ctx); err != nil || f.Kind != FrameClose || string(f.Body) != ReasonFailed {
					t.Fatalf("the sender was not told: %v %v", f, err)
				}
			})
		})
	}
}

// TestSecretFormBound (F13, mutant form-not-in-ci): the same password
// bytes as code words and as a QR secret never confirm each other, and a
// password that does not fit its form runs no PAKE.
func TestSecretFormBound(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := tctx(t)
		a, b := memPipe()
		pw := []byte("acid-pause-wheat") // 16 bytes: fits both forms
		sid := NewSecret()
		sch := make(chan error, 1)
		go func() {
			_, err := NewSender(Secret{KindShare, sid, pw, FormWords}, time.Now(), nil).Exchange(ctx, a)
			sch <- err
		}()
		if _, err := ReceiveSession(ctx, b, Secret{KindShare, sid, pw, FormQR}, nil); !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("QR form against the words form: %v, want ErrUsedOrWrong", err)
		}
		if err := <-sch; !errors.Is(err, ErrWrongGuess) {
			t.Fatalf("sender: %v", err)
		}
		for _, s := range []Secret{
			{KindShare, sid, []byte("a-b-c"), FormWords},
			{KindShare, sid, []byte("orbit-velvet"), FormWords},
			{KindShare, sid, make([]byte, 15), FormQR},
			{KindShare, sid, testWords, 0},
		} {
			if _, err := ReceiveSession(ctx, b, s, nil); !errors.Is(err, errForm) {
				t.Errorf("ReceiveSession(%q, form %q): %v, want errForm", s.Password, s.Form, err)
			}
			if _, err := NewSender(s, time.Now(), nil).Exchange(ctx, a); !errors.Is(err, errForm) {
				t.Errorf("Handshake(%q, form %q): %v, want errForm", s.Password, s.Form, err)
			}
		}
	})
}

// TestShareLinkHostConfusion (F6, mutant link-host-loose): every host
// an attack tried is refused.
func TestShareLinkHostConfusion(t *testing.T) {
	t.Parallel()
	code, _, _ := NewCode("417")
	for _, host := range []string{
		"nfltr.xyz@ferry.nfltr.xyz", "ferry.nfltr.xyz@evil.example", "ferry.nfltr.xyz:443@evil.example",
		"ferry.nfltr.xyz\\@evil.example", "ferry.nfltr.xyz evil.example", "ferry.nfltr.xyz​.evil.example",
		"ferry.nfltr.xyz%2f.evil.example", "FERRY.NFLTR.XYZ", "[::1]:8443", "169.254.169.254", "127.0.0.1",
		"ferry.nfltr.xyz:99999", "ferry.nfltr.xyz:8443", "evil.example", "nfltr.xyz", "xn--ferry.nfltr.xyz",
	} {
		if _, _, err := ParseShareLink("https://" + host + "/s#" + code); err == nil {
			t.Errorf("accepted host %q", host)
		}
	}
}
