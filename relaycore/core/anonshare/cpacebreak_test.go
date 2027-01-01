// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Break-in tests,
// moved into the suite later. Each TestBreak*
// states a property the design claims (it failed while its finding was
// open; each now passes); each TestHeld* is an attack that was tried and
// did not work. F2 (two guesses per code, one per party) is the design's
// accepted bound (docs, AnonShare.tla OneGuessPerParty): its test asserts
// that bound instead.
package anonshare

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func bctx(t *testing.T) context.Context {
	ctx, cancel := stalltest.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// confirmed is an honest confirmed session over the attacker's relay; the
// attacker holds the hooks on each side's Recv and sees each side's Send.
type hook struct {
	Mailbox
	recv func(Frame) Frame
	sent *[]Frame
}

func (h hook) Recv(ctx context.Context) (Frame, error) {
	for {
		f, err := h.Mailbox.Recv(ctx)
		if err == nil && h.recv != nil {
			f = h.recv(f)
		}
		if err != nil || f.Kind != "" { // a zero frame is one the relay dropped
			return f, err
		}
	}
}

func (h hook) Send(ctx context.Context, f Frame) error {
	if h.sent != nil {
		*h.sent = append(*h.sent, f)
	}
	return h.Mailbox.Send(ctx, f)
}

// F2: a relay in the middle gets one guess from each party, two per code:
// the design's accepted bound (one in about 4.3 billion per code;
// AnonShare.tla OneGuessPerParty, mutant receiver-retry). What must hold:
// neither party runs a second PAKE on the same code.
func TestBreakRelayGetsTwoGuessesPerCode(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := bctx(t)
		a, b := pipe()
		sec := Secret{KindShare, NewSecret(), []byte("orbit-velvet-canyon"), FormWords}
		sd := NewSender(sec, time.Now(), nil)
		ch := make(chan error, 1)
		go func() { _, err := sd.Exchange(ctx, a); ch <- err }()
		g := Secret{KindShare, sec.SID, []byte("abandon-abandon-abandon"), FormWords}
		prs, ci := g.generatorInputs(wireVersion, ThisWire, ThisWire)
		_ = b.Send(ctx, Frame{FramePAKE, pakeMsg(newCPace(nil, generator(prs, ci, nil)).Y, nil)})
		_, _ = b.Recv(ctx)
		_ = b.Send(ctx, Frame{FrameConfirm, make([]byte, 32)})
		if err := <-ch; !errors.Is(err, ErrWrongGuess) {
			t.Fatalf("the relay's guess on the sender: %v, want ErrWrongGuess", err)
		}
		if _, err := sd.Exchange(ctx, a); !errors.Is(err, ErrBurned) {
			t.Fatalf("a second guess on the same sender: %v, want ErrBurned", err)
		}
	})
}

// F3: an IPv6 /64 is one source: it opens its hour's shares, and burns no
// more strangers' codes an hour than it may fail claims, whichever channels
// it names.
func TestBreakIPv6Slash64Unlimited(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(DefaultLimits, newClock().now)
	var victims []Opened
	for i := range 3 * DefaultLimits.PerHour {
		victims = append(victims, openAt(t, r, 1+i/DefaultLimits.PerHour))
	}
	addr := func(i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1)) }
	opened, burned := 0, 0
	for i := range 2000 {
		if _, err := r.Open(KindShare, addr(i), 0); err == nil {
			opened++
		}
	}
	for i, v := range victims {
		if _, _, err := r.ClaimChannel(v.Channel, At{}, addr(5000+i)); err == nil {
			burned++
		}
	}
	_, err := r.Open(KindShare, netip.MustParseAddr("203.0.113.9"), 0)
	if opened != DefaultLimits.PerHour || burned != DefaultLimits.FailedClaims || err != nil {
		t.Fatalf("one /64 opened %d sessions (budget %d) and burned %d of %d codes (budget %d), and an honest sender now gets: %v", opened, DefaultLimits.PerHour, burned, len(victims), DefaultLimits.FailedClaims, err)
	}
}

// F3b: pair sessions have no pool and no global bound.
func TestBreakPairSessionsUnbounded(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(DefaultLimits, nil)
	for i := 0; i < 5000; i++ {
		_, _ = r.Open(KindPair, netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", i+1)), 0)
	}
	if n := r.Len(); n > 2*DefaultLimits.Channels {
		t.Fatalf("the relay holds %d pair sessions and as many limiter entries; nothing bounds them", n)
	}
}

// F4: only REC bytes count, and the relay forwards any frame kind of any
// size: the 100 MB cap is bypassed with PAKE (or invented) frames.
func TestBreakCapBypassNonRecFrames(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := bctx(t)
		lim := testLimits
		lim.Cap = 1 << 20
		r := NewRendezvous(lim, nil)
		o, _ := r.Open(KindShare, ipA, 0)
		mb, _, _ := r.ClaimChannel(o.Channel, At{}, ipB)
		blob := make([]byte, 1<<20)
		sent := 0
		for _, kind := range []FrameKind{FramePAKE, FrameConfirm, "TUNNEL"} {
			for i := 0; i < 8; i++ {
				if err := mb.Send(ctx, Frame{kind, blob}); err != nil {
					break
				}
				if f, err := o.Mailbox.Recv(ctx); err == nil {
					sent += len(f.Body)
				}
			}
		}
		if sent > 1<<20 {
			t.Fatalf("relayed %d MiB through a session capped at 1 MiB (frames that are not REC, one of an unknown kind)", sent>>20)
		}
	})
}

// F5: after the claimer's PAKE the sender waits for the confirmation with
// no deadline of its own: a claimer who stops there holds `nfltr send` for
// the relay's hour (for ever with a hostile relay), with no "wrong code".
func TestBreakSenderWaitsForeverForConfirm(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(DefaultLimits, clk.now)
		o, _ := r.Open(KindShare, ipA, 0)
		_, pw, _ := NewCode(numberOf(o))
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := NewSender(Secret{KindShare, o.SID, pw, FormWords}, clk.now(), clk.now).Exchange(ctx, o.Mailbox)
			done <- err
		}()
		mb, sid, _ := r.ClaimChannel(o.Channel, At{}, ipB)
		g := Secret{KindShare, sid, []byte("abandon-abandon-abandon"), FormWords}
		prs, ci := g.generatorInputs(wireVersion, ThisWire, ThisWire)
		_ = mb.Send(ctx, Frame{FramePAKE, pakeMsg(newCPace(nil, generator(prs, ci, nil)).Y, nil)})
		if f, err := mb.Recv(ctx); err != nil || f.Kind != FramePAKE {
			t.Fatal(f.Kind, err)
		}
		clk.add(30 * time.Minute) // half an hour of silence
		if err := <-done; errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("30 min after a PAKE with no confirmation the sender still waits (only the caller's context ended it: %v)", err)
		}
	})
}

// F6: the share link's host is whatever sits before "/s#".
func TestBreakShareURLHostConfusion(t *testing.T) {
	t.Parallel()
	frag := strings.SplitN(ShareLink("417-orbit-velvet-canyon"), "#", 2)[1]
	for _, host := range []string{
		"nfltr.xyz@evil.example",     // userinfo: shows nfltr.xyz, dials evil.example
		"nfltr.xyz:443@evil.example", // the same with a "port"
		"nfltr.xyz\\@evil.example",   // backslash
		"nfltr.xyz evil.example",     // space
		"nfltr.xyz​.evil.example",    // zero width
		"nfltr.xyz%2f.evil.example",  // percent-encoding
		"NFLTR.XYZ",                  // not normalised
		"[::1]:8443",                 // loopback
		"169.254.169.254",            // link-local metadata
		"nfltr.xyz:99999",            // no such port
	} {
		if _, _, err := ParseShareLink("https://" + host + "/s#" + frag); err == nil {
			t.Errorf("accepted host %q", host)
		}
	}
}

// F7: a refused link or code is quoted whole in the error (logs, crash
// reports, terminal scrollback): one stray character and the secret is out.
func TestBreakErrorEchoesSecret(t *testing.T) {
	t.Parallel()
	u := ShareLink("417-tiger-melon-banjo")
	if _, _, err := ParseShareLink(u + "."); err == nil || strings.Contains(err.Error(), "tiger") {
		t.Errorf("link error carries the code's words: %v", err)
	}
	if _, _, err := ParseCode("417 tiger-melon-banjo"); err == nil || strings.Contains(err.Error(), "tiger-melon-banjo") {
		t.Errorf("code error carries the words: %v", err)
	}
}

// F8: ClaimChannel's refusal still returns the sid of a live session, so
// "used" and "no such channel" differ and a burned session's id leaks.
func TestBreakClaimRefusalLeaksSID(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(DefaultLimits, nil)
	o, _ := r.Open(KindShare, ipA, 0)
	_, _, _ = r.ClaimChannel(o.Channel, At{}, ipB)
	_, sid, err := r.ClaimChannel(o.Channel, At{}, netip.MustParseAddr("203.0.113.9"))
	if err == nil || sid != ([16]byte{}) {
		t.Fatalf("refused claim (%v) returned the session id %x", err, sid)
	}
}

// F11: anyone who claims (no password) makes the sender print "update
// nfltr on both sides": one byte, unauthenticated.
func TestBreakClaimerTriggersUpdateAdvice(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := bctx(t)
		r := NewRendezvous(DefaultLimits, nil)
		o, _ := r.Open(KindShare, ipA, 0)
		mb, _, _ := r.ClaimChannel(o.Channel, At{}, ipB)
		_ = mb.Send(ctx, Frame{FramePAKE, append([]byte{2}, make([]byte, 32)...)})
		_, err := NewSender(Secret{KindShare, o.SID, []byte("x"), FormWords}, time.Now(), nil).Exchange(ctx, o.Mailbox)
		if errors.Is(err, ErrVersion) && strings.Contains(err.Error(), "update nfltr") {
			t.Fatalf("an unauthenticated byte from a stranger tells the user: %v", err)
		}
	})
}

// --- attacks that did not work ---

// relayAsSender plays the sender's side to an honest receiver with script.
func relayAsSender(t *testing.T, script func(ctx context.Context, mb Mailbox, ya Frame)) error {
	ctx := bctx(t)
	ra, rb := pipe()
	go func() {
		ya, _ := rb.Recv(ctx)
		script(ctx, rb, ya)
	}()
	_, err := ReceiveSession(ctx, ra, Secret{KindShare, NewSecret(), []byte("orbit-velvet-canyon"), FormWords}, nil)
	return err
}

// Reflection: the relay echoes the receiver's own PAKE and confirmation.
func TestHeldReflection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		err := relayAsSender(t, func(ctx context.Context, mb Mailbox, ya Frame) {
			_ = mb.Send(ctx, ya)
			c, _ := mb.Recv(ctx)
			_ = mb.Send(ctx, c)
		})
		if !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("reflection: %v", err)
		}
	})
}

// Role swap and domain separation: same password, other kind, other sid,
// or two receivers wired to each other, never confirm.
func TestHeldRoleKindSIDSeparation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := bctx(t)
		pw := []byte("orbit-velvet-canyon")
		sid := NewSecret()
		for name, other := range map[string]Secret{"kind": {KindPair, sid, pw, FormWords}, "sid": {KindShare, NewSecret(), pw, FormWords}} {
			a, b := pipe()
			ch := make(chan error, 1)
			go func() {
				_, err := NewSender(Secret{KindShare, sid, pw, FormWords}, time.Now(), nil).Exchange(ctx, a)
				ch <- err
			}()
			_, err := ReceiveSession(ctx, b, other, nil)
			if serr := <-ch; err == nil || serr == nil {
				t.Fatalf("%s: confirmed (%v, %v)", name, err, serr)
			}
		}
		// two receivers, the relay crosses them
		a, b := pipe()
		ch := make(chan error, 1)
		go func() { _, err := ReceiveSession(ctx, a, Secret{KindShare, sid, pw, FormWords}, nil); ch <- err }()
		_, err := ReceiveSession(ctx, b, Secret{KindShare, sid, pw, FormWords}, nil)
		if err == nil || <-ch == nil {
			t.Fatal("two receivers confirmed each other")
		}
	})
}

// A second PAKE (a second guess in one run) or a replayed confirmation is refused.
func TestHeldSenderOneGuessPerRun(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := bctx(t)
		a, b := pipe()
		sec := Secret{KindShare, NewSecret(), []byte("orbit-velvet-canyon"), FormWords}
		sd := NewSender(sec, time.Now(), nil)
		ch := make(chan error, 1)
		go func() { _, err := sd.Exchange(ctx, a); ch <- err }()
		prs, ci := Secret{KindShare, sec.SID, []byte("a-b-c"), FormWords}.generatorInputs(wireVersion, ThisWire, ThisWire)
		g := generator(prs, ci, nil)
		_ = b.Send(ctx, Frame{FramePAKE, pakeMsg(newCPace(nil, g).Y, nil)})
		_, _ = b.Recv(ctx)
		_ = b.Send(ctx, Frame{FramePAKE, pakeMsg(newCPace(nil, g).Y, nil)}) // a second try
		if err := <-ch; !errors.Is(err, ErrWrongGuess) {
			t.Fatal(err)
		}
		if _, err := sd.Exchange(ctx, a); !errors.Is(err, ErrBurned) {
			t.Fatal(err)
		}
	})
}
