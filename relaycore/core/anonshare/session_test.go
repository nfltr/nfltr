// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/core/pair"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

// newClock starts at a fixed date in the past: Sender.Handshake waits the
// unclaimed life on the injected clock (F12), not on the real one.
func newClock() *clock { return &clock{t: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

var ipA, ipB = netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.7")

type res struct {
	c   *Session
	err error
}

// shareByCode opens a share, claims it by the code's channel with the
// receiver's typed words, and runs both handshakes.
func shareByCode(t *testing.T, r *Rendezvous, clk *clock, typed func(code string) string) (*Sender, res, res) {
	t.Helper()
	return shareByCodeOver(t, r, clk, typed, nil, nil)
}

// shareByCodeOver is shareByCode with each side's mailbox wrapped (nil: as
// is) before its handshake: the Conn reads and writes it from the start.
func shareByCodeOver(t *testing.T, r *Rendezvous, clk *clock, typed func(code string) string, wrapS, wrapR func(Mailbox) Mailbox) (*Sender, res, res) {
	t.Helper()
	wrap := func(w func(Mailbox) Mailbox, mb Mailbox) Mailbox {
		if w == nil {
			return mb
		}
		return w(mb)
	}
	o, err := r.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	code, pw, err := NewCode(numberOf(o))
	if err != nil {
		t.Fatal(err)
	}
	sd := NewSender(Secret{KindShare, o.SID, pw, FormWords}, clk.now(), clk.now)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	sch := make(chan res, 1)
	go func() { c, err := sd.Exchange(ctx, wrap(wrapS, o.Mailbox)); sch <- res{c, err} }()
	num, rpw, err := ParseCode(typed(code))
	ch := channelOf(num)
	if err != nil {
		t.Fatal(err)
	}
	mb, sid, err := r.ClaimChannel(ch, At{}, ipB)
	if err != nil {
		t.Fatal(err)
	}
	rc, rerr := ReceiveSession(ctx, wrap(wrapR, mb), Secret{KindShare, sid, rpw, FormWords}, clk.now)
	s := <-sch
	return sd, s, res{rc, rerr}
}

func same(code string) string { return code }

// TestShareCodeHonestRun: the right code confirms both sides; the
// sender's ADDRESS and words in both directions cross, and the sender's
// CLOSE(done) ends the receiver's reads.
func TestShareCodeHonestRun(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(DefaultLimits, clk.now)
		_, s, rv := shareByCode(t, r, clk, func(c string) string { return "  " + strings.ToUpper(c) + "\n" })
		if s.err != nil || rv.err != nil {
			t.Fatalf("handshake: sender %v, receiver %v", s.err, rv.err)
		}
		ctx := context.Background()
		if err := s.c.SendAddress(ctx, []byte("nf1-address")); err != nil {
			t.Fatal(err)
		}
		if a, err := rv.c.RecvAddress(ctx); err != nil || string(a) != "nf1-address" {
			t.Fatalf("receiver got address %q %v", a, err)
		}
		if err := rv.c.SendWord(ctx, []byte("ACCEPT")); err != nil {
			t.Fatal(err)
		}
		if w, err := s.c.RecvWord(ctx); err != nil || string(w) != "ACCEPT" {
			t.Fatalf("sender got %q %v", w, err)
		}
		if err := s.c.Close(ctx, ReasonDone); err != nil {
			t.Fatal(err)
		}
		if w, err := rv.c.RecvWord(ctx); !errors.Is(err, ErrIncomplete) {
			t.Fatalf("after CLOSE(done): %q %v, want ErrIncomplete", w, err)
		}
	})
}

// TestShareWrongGuessBurns: one wrong guess ends the session on both sides
// with the design's texts; the right words after it are refused by the
// relay, and the sender never runs a second PAKE (OneGuess, BurnedStays,
// mutants no-burn and sender-rearm).
func TestShareWrongGuessBurns(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(DefaultLimits, clk.now)
		var right string
		sd, s, rv := shareByCode(t, r, clk, func(c string) string {
			right = c
			w := strings.Split(c, "-")
			w[3] = map[bool]string{true: "abandon", false: "zoo"}[w[3] != "abandon"]
			return strings.Join(w, "-")
		})
		if !errors.Is(s.err, ErrWrongGuess) || !strings.Contains(s.err.Error(), "nfltr send") {
			t.Fatalf("sender: %v, want ErrWrongGuess naming nfltr send", s.err)
		}
		if !errors.Is(rv.err, ErrUsedOrWrong) || !strings.Contains(rv.err.Error(), "nfltr send") {
			t.Fatalf("receiver: %v, want ErrUsedOrWrong naming nfltr send", rv.err)
		}
		num, _, _ := ParseCode(right)
		ch := channelOf(num)
		if _, _, err := r.ClaimChannel(ch, At{}, ipB); !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("right code after a wrong guess: %v, want ErrUsedOrWrong", err)
		}
		over, cancel := context.WithCancel(context.Background())
		cancel() // one that ran anyway ends at once
		mb, _ := pipe()
		if _, err := sd.Exchange(over, mb); !errors.Is(err, ErrBurned) {
			t.Fatalf("second handshake: %v, want ErrBurned", err)
		}
	})
}

// TestShareOneReceiver: after a good claim every other claim is refused,
// by channel and by sid (RelayOneClaim, mutant two-claims).
func TestShareOneReceiver(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(DefaultLimits, clk.now)
	o, err := r.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.ClaimChannel(o.Channel, At{}, ipB); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.ClaimChannel(o.Channel, At{}, ipB); !errors.Is(err, ErrUsedOrWrong) {
		t.Fatalf("second claim by channel: %v", err)
	}
	if _, err := r.ClaimSID(o.SID, ipB); !errors.Is(err, ErrUsedOrWrong) {
		t.Fatalf("a claim of a share by its sid: %v", err)
	}
}

// TestShareLinkHonestRun: the link (and its QR) carries the same code in
// its fragment: one session, one password, claimed by the channel.
func TestShareLinkHonestRun(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(DefaultLimits, clk.now)
		o, err := r.Open(KindShare, ipA, 0)
		if err != nil {
			t.Fatal(err)
		}
		code, pw, err := NewCode(numberOf(o))
		if err != nil {
			t.Fatal(err)
		}
		link := ShareLink(code)
		sd := NewSender(Secret{KindShare, o.SID, pw, FormWords}, clk.now(), clk.now)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sch := make(chan res, 1)
		go func() { c, err := sd.Exchange(ctx, o.Mailbox); sch <- res{c, err} }()
		num, lpw, err := ParseShareLink(link)
		ch := channelOf(num)
		if err != nil || num != numberOf(o) || ch != o.Channel {
			t.Fatal(num, ch, err)
		}
		mb, sid, err := r.ClaimChannel(ch, At{}, ipB)
		if err != nil {
			t.Fatal(err)
		}
		rc, err := ReceiveSession(ctx, mb, Secret{KindShare, sid, lpw, FormWords}, clk.now)
		s := <-sch
		if err != nil || s.err != nil {
			t.Fatalf("receiver %v, sender %v", err, s.err)
		}
		if err := rc.Pair().Send(ctx, pair.RecType("ACCEPT"), nil); err != nil {
			t.Fatal(err)
		}
	})
}

// TestShareKindBound: a share session cannot be claimed as a pair one.
func TestShareKindBound(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(DefaultLimits, nil)
	o, err := r.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.ClaimSID(o.SID, ipB); !errors.Is(err, ErrUsedOrWrong) {
		t.Fatalf("share claimed as pair: %v", err)
	}
}

// TestShareUnclaimedExpires: 10 min unclaimed: the sender stops waiting,
// the relay refuses the claim and frees the channel (UnclaimedEnds,
// RelayFrees, mutant no-expiry).
func TestShareUnclaimedExpires(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(DefaultLimits, clk.now)
	o, err := r.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	opened := clk.now()
	clk.add(Unclaimed + time.Second)
	if _, _, err := r.ClaimChannel(o.Channel, At{}, ipB); !errors.Is(err, ErrUsedOrWrong) {
		t.Fatalf("claim after 10 min: %v", err)
	}
	if n := r.Len(); n != 0 {
		t.Fatalf("relay holds %d sessions after expiry", n)
	}
	if err := o.Mailbox.Send(context.Background(), Frame{FramePAKE, nil}); !errors.Is(err, ErrExpired) {
		t.Fatalf("sender frame after expiry: %v", err)
	}
	sd := NewSender(Secret{Kind: KindShare, SID: o.SID, Password: []byte("orbit-velvet-canyon"), Form: FormWords}, opened.Add(-Unclaimed), time.Now)
	if _, err := sd.Exchange(context.Background(), o.Mailbox); !errors.Is(err, ErrExpired) || !strings.Contains(err.Error(), "share again") {
		t.Fatalf("sender past its own timer: %v", err)
	}
}

type counting struct {
	Mailbox
	n atomic.Int64
}

func (m *counting) Send(ctx context.Context, f Frame) error {
	m.n.Add(1)
	return m.Mailbox.Send(ctx, f)
}

// TestShareRelayCap: the relayed bytes of one session stop at the cap,
// with the text that names the next step.
func TestShareRelayCap(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(Limits{Cap: 3 * MaxFrame, DayBytes: 1 << 30, PerHour: 10, Channels: 9, Sources: 9, Sessions: 99, Queued: 1 << 20}, clk.now)
		_, s, rv := shareByCode(t, r, clk, same)
		if s.err != nil || rv.err != nil {
			t.Fatal(s.err, rv.err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		go func() {
			for {
				if _, _, err := rv.c.Pair().Recv(ctx); err != nil {
					return
				}
			}
		}()
		chunk := make([]byte, MaxFrame-64) // the word's type and AEAD tag fit
		var err error
		for range 4 {
			if err = s.c.Pair().Send(ctx, pair.RecType("DATA"), chunk); err != nil {
				break
			}
		}
		if !errors.Is(err, ErrBudget) || !strings.Contains(err.Error(), "send the rest in parts") {
			t.Fatalf("over the cap: %v, want ErrBudget naming the next step", err)
		}
		if err := s.c.Pair().Send(ctx, pair.RecType("DATA"), []byte("x")); !errors.Is(err, ErrBudget) {
			t.Fatalf("after the cap: %v", err)
		}
	})
}

// TestShareChannelPoolFull: the relay's total of sessions refuses with a
// next step (the code pool itself grows a digit: TestCodeGrowsADigit).
func TestShareChannelPoolFull(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(Limits{Cap: 1, DayBytes: 1, PerHour: 10, Channels: 2, Sources: 9, Sessions: 2, Queued: 1 << 20}, nil)
	for range 2 {
		if _, err := r.Open(KindShare, ipA, 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.Open(KindShare, ipA, 0); !errors.Is(err, ErrBusy) {
		t.Fatalf("full pool: %v", err)
	}
}

// tamper is a hostile relay end: it replays the first REC it forwards.
type tamper struct {
	Mailbox
	first []byte
}

func (m *tamper) Recv(ctx context.Context) (Frame, error) {
	if m.first != nil {
		f := Frame{FrameWord, m.first}
		m.first = nil
		return f, nil
	}
	f, err := m.Mailbox.Recv(ctx)
	if f.Kind == FrameWord {
		m.first = f.Body
	}
	return f, err
}

// badPAKE is every PAKE frame body the decoder must refuse as an invalid
// point (draft-irtf-cfrg-cpace-21 B.3.11; non-canonical encodings as in
// RFC 9496 section 4.3.1: s >= p, s negative, the high bit set).
func badPAKE(t *testing.T) map[string][]byte {
	v := func(h string) []byte { return pakeMsg(unhex(t, h), nil) }
	return map[string][]byte{
		"identity (B.3.11 Y_i2)": v("0000000000000000000000000000000000000000000000000000000000000000"),
		"B.3.11 Y_i1":            v("2b3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c"),
		"s = p":                  v("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"s > p":                  v("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"s negative":             v("0100000000000000000000000000000000000000000000000000000000000000"),
		"high bit":               v("d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0eec482b91d7"),
		"no point":               {wireVersion},
		"short":                  v("d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0eec482b91"),
		"long":                   append(v("d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0eec482b9157"), make([]byte, maxAD+1)...),
	}
}

// TestSenderRefusesBadPoint: an invalid PAKE message burns the session
// (CLOSE failed) before the sender answers.
func TestSenderRefusesBadPoint(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for name, body := range badPAKE(t) {
			s, mb := pipe() // the relay itself refuses a PAKE of the wrong size
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := mb.Send(ctx, Frame{FramePAKE, body}); err != nil {
				t.Fatal(err)
			}
			sd := NewSender(Secret{KindShare, NewSecret(), []byte("orbit-velvet-canyon"), FormWords}, time.Now(), nil)
			if _, err := sd.Exchange(ctx, s); !errors.Is(err, ErrWrongGuess) {
				t.Errorf("%s: sender %v, want ErrWrongGuess", name, err)
			}
			if f, err := mb.Recv(ctx); err != nil || f.Kind != FrameClose || string(f.Body) != ReasonFailed {
				t.Errorf("%s: receiver got %v %q %v, want CLOSE failed", name, f.Kind, f.Body, err)
			}
			cancel()
		}
	})
}

// fakeSender claims a share by channel and runs Receive against a peer
// that answers the receiver's PAKE with body; it returns the first frame
// the receiver sent after and Receive's error.
func fakeSender(t *testing.T, body []byte) (Frame, error) {
	t.Helper()
	s, mb := pipe() // the relay itself refuses a PAKE of the wrong size
	ctx, cancel := stalltest.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		_, err := ReceiveSession(ctx, mb, Secret{KindShare, NewSecret(), []byte("orbit-velvet-canyon"), FormWords}, nil)
		errc <- err
	}()
	if f, err := s.Recv(ctx); err != nil || f.Kind != FramePAKE {
		t.Fatalf("receiver's first frame %v, %v", f.Kind, err)
	}
	if err := s.Send(ctx, Frame{FramePAKE, body}); err != nil {
		t.Fatal(err)
	}
	rerr := <-errc
	f, _ := s.Recv(ctx)
	return f, rerr
}

// TestReceiverRefusesBadPoint: the receiver aborts on an invalid sender
// message (identity, non-canonical, wrong length) without confirming, and
// closes the session (failed).
func TestReceiverRefusesBadPoint(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for name, body := range badPAKE(t) {
			f, err := fakeSender(t, body)
			if !errors.Is(err, ErrUsedOrWrong) {
				t.Errorf("%s: receiver %v, want ErrUsedOrWrong", name, err)
			}
			if f.Kind != FrameClose || string(f.Body) != ReasonFailed {
				t.Errorf("%s: receiver then sent %v %q, want CLOSE failed (never CONFIRM)", name, f.Kind, f.Body)
			}
		}
	})
}

// TestWireVersion: the PAKE frame carries version 1 and the label names
// the draft; another version is refused on both sides with ErrVersion,
// which names the fix (nfltr update), and the peer is told (CLOSE version).
func TestWireVersion(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// Version 1's records and stripes (relay-core v0.25.x and earlier),
		// unreleased version 2's sealed stripe records and version 3's key
		// confirmation and CI differ from this wire's: refused at the PAKE.
		if !strings.Contains(label, "nfltr-anon-v4 cpace-draft-21") || wireVersion != 4 {
			t.Fatalf("label %q version %d: this wire is version 4 (draft-21 CI, sid_output and confirmation)", label, wireVersion)
		}
		if !strings.Contains(ErrVersion.Error(), "nfltr update") {
			t.Fatalf("ErrVersion names no next step: %v", ErrVersion)
		}
		for _, v := range []byte{1, 2, 3, 5} {
			f, err := fakeSender(t, append([]byte{v}, unhex(t, vYa)...))
			if !errors.Is(err, ErrVersion) || f.Kind != FrameClose || string(f.Body) != ReasonVersion {
				t.Fatalf("receiver on v%d: %v, sent %v %q", v, err, f.Kind, f.Body)
			}
		}
		v1 := append([]byte{1}, unhex(t, vYa)...) // a v1 receiver's PAKE
		r := NewRendezvous(DefaultLimits, nil)
		o, err := r.Open(KindShare, ipA, 0)
		if err != nil {
			t.Fatal(err)
		}
		mb, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := mb.Send(ctx, Frame{FramePAKE, v1}); err != nil {
			t.Fatal(err)
		}
		sd := NewSender(Secret{KindShare, o.SID, []byte("orbit-velvet-canyon"), FormWords}, time.Now(), nil)
		if _, err := sd.Exchange(ctx, o.Mailbox); !errors.Is(err, ErrVersion) {
			t.Fatalf("sender on a v1 receiver: %v", err)
		}
		if _, err := expect(ctx, mb, FrameConfirm, at(time.Now().Add(time.Minute)), time.Now); !errors.Is(err, ErrVersion) {
			t.Fatalf("receiver after the sender's CLOSE version: %v, want ErrVersion", err)
		}
		if _, err := sd.Exchange(ctx, o.Mailbox); !errors.Is(err, ErrBurned) {
			t.Fatalf("sender re-run after a version refusal: %v, want ErrBurned", err)
		}
	})
}

func TestCodeParse(t *testing.T) {
	t.Parallel()
	code, pw, err := NewCode("41703")
	num, got, err2 := ParseCode(code)
	if err != nil || err2 != nil || num != "41703" || string(got) != string(pw) || strings.Count(string(pw), "-") != 2 {
		t.Fatalf("round trip %q: %s %q %v %v", code, num, got, err, err2)
	}
	// the number (channel and relay) routes only: it is never part of the password (PRS)
	if _, a, _ := ParseCode("41703-acid-pause-wheat"); string(a) != "acid-pause-wheat" {
		t.Fatalf("the number reached the password: %q", a)
	}
	for _, bad := range []string{"", "x", "7", "0417", "417-", "-417", "3-417", "1-2-3", "abandon", "1234567890123"} {
		if _, _, err := NewCode(bad); err == nil || !strings.Contains(err.Error(), "--relay") {
			t.Errorf("NewCode(%q): %v", bad, err)
		}
	}
	for _, bad := range []string{"", "417", "417-acid-pause", "0-acid-pause-wheat", "7-acid-pause-wheat",
		"0417-acid-pause-wheat", "417-acid-pause-wheatx", "417-acid-pause-wheat-zoo",
		"3-417-acid-pause-wheat", "03-417-acid-pause-wheat", "1-2-417-acid-pause-wheat", "1234567890123-acid-pause-wheat",
		"417-acid-pause-1"} {
		if _, _, err := ParseCode(bad); err == nil || !strings.Contains(err.Error(), "scan the QR") || strings.Contains(err.Error(), "pause") {
			t.Errorf("ParseCode(%q): %v", bad, err)
		}
	}
	if !slices.IsSorted(words) || len(words) != 2048 {
		t.Fatal("the wordlist is not the sorted BIP-39 list")
	}
	for _, w := range words {
		if _, err := strconv.Atoi(w); err == nil {
			t.Fatalf("word %q is numeric: the code grammar would parse two ways", w)
		}
	}
}

// TestShareLinkParse: the link is parsed strictly and an
// error never quotes it (F7).
func TestShareLinkParse(t *testing.T) {
	t.Parallel()
	code, pw, _ := NewCode("41703")
	u := ShareLink(code)
	if u != "https://ferry.nfltr.xyz/s#"+code {
		t.Fatalf("link %q", u)
	}
	num, got, err := ParseShareLink("  " + u + "\n")
	if err != nil || num != "41703" || string(got) != string(pw) {
		t.Fatalf("round trip %q: %s %v", u, num, err)
	}
	frag := "#" + code
	for _, bad := range []string{
		"http://ferry.nfltr.xyz/s" + frag, "https://ferry.nfltr.xyz/S" + frag, "https://ferry.nfltr.xyz/s",
		"https://ferry.nfltr.xyz/s#", "https://ferry.nfltr.xyz/s?x=1" + frag, "https://ferry.nfltr.xyz/s/" + frag,
		"https://ferry.nfltr.xyz/s" + strings.ToUpper(frag), "https://ferry.nfltr.xyz/s#41703-orbit%2dvelvet-canyon",
		"https://ferry.nfltr.xyz:443/s" + frag, "https://ferry.nfltr.xyz./s" + frag, "//ferry.nfltr.xyz/s" + frag,
		"ferry.nfltr.xyz/s" + frag, u + ".", u + "-zoo",
	} {
		if _, _, err := ParseShareLink(bad); err == nil || !strings.Contains(err.Error(), "type its code") || strings.Contains(err.Error(), code) {
			t.Errorf("ParseShareLink(%q): %v", bad, err)
		}
	}
}

// TestPairChannelPort: a pair session over the mailbox carries core/pair's
// typed records (the real port behind pair.Channel).
func TestPairChannelPort(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := NewRendezvous(DefaultLimits, nil)
		o, err := r.Open(KindPair, ipA, 0)
		if err != nil || o.Channel != 0 {
			t.Fatalf("pair open: channel %d, %v", o.Channel, err)
		}
		q := pair.QR{Host: "relay.example", SID: o.SID, Secret: NewSecret()}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sch := make(chan res, 1)
		go func() {
			c, err := NewSender(PairSecret(q), time.Now(), nil).Exchange(ctx, o.Mailbox)
			sch <- res{c, err}
		}()
		scanned, err := pair.ParseURL(q.URL())
		if err != nil {
			t.Fatal(err)
		}
		mb, err := r.ClaimSID(scanned.SID, ipB)
		if err != nil {
			t.Fatal(err)
		}
		phone, err := ReceiveSession(ctx, mb, PairSecret(scanned), nil)
		comp := <-sch
		if err != nil || comp.err != nil {
			t.Fatal(err, comp.err)
		}
		var cp, pp pair.Channel = comp.c.Pair(), phone.Pair()
		if err := cp.Send(ctx, pair.RecOffer, []byte("k")); err != nil {
			t.Fatal(err)
		}
		if typ, b, err := pp.Recv(ctx); err != nil || typ != pair.RecOffer || string(b) != "k" {
			t.Fatalf("phone got %q %q %v", typ, b, err)
		}
	})
}

// confirmTamper rewrites the CONFIRM frames its party sends: flip alters
// the MAC, skip sends a REC in its place.
type confirmTamper struct {
	Mailbox
	skip bool
}

func (m confirmTamper) Send(ctx context.Context, f Frame) error {
	if f.Kind == FrameConfirm {
		if m.skip {
			f = Frame{FrameWord, f.Body}
		} else {
			f.Body = append([]byte{f.Body[0] ^ 1}, f.Body[1:]...)
		}
	}
	return m.Mailbox.Send(ctx, f)
}

// TestConfirmBothKinds: /s and /p each run the explicit key confirmation
// after CPace (anon_share.pv and pair_qr.pv model it): a receiver
// confirmation that is wrong or missing gets no Conn on either side, and a
// wrong sender confirmation gets none at the receiver.
func TestConfirmBothKinds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// lax: a pipe, not the relay (which itself refuses a REC before CONFIRM)
		run := func(kind Kind, wrapS, wrapR func(Mailbox) Mailbox, lax ...bool) (res, res) {
			r := NewRendezvous(DefaultLimits, nil)
			o, err := r.Open(kind, ipA, 0)
			if err != nil {
				t.Fatal(err)
			}
			pw := NewSecret()
			sec := Secret{kind, o.SID, pw[:], FormQR}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var smb, mb Mailbox = o.Mailbox, nil
			if len(lax) > 0 {
				smb, mb = pipe()
			}
			sch := make(chan res, 1)
			go func() { c, err := NewSender(sec, time.Now(), nil).Exchange(ctx, wrapS(smb)); sch <- res{c, err} }()
			if mb == nil {
				if kind == KindShare {
					mb, _, err = r.ClaimChannel(o.Channel, At{}, ipB)
				} else {
					mb, err = r.ClaimSID(o.SID, ipB)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			c, err := ReceiveSession(ctx, wrapR(mb), sec, nil)
			if err != nil {
				// a real receiver closes on its own failure; the sender must not wait for ctx
				_ = mb.Send(ctx, Frame{FrameClose, []byte(ReasonCancelled)})
			}
			s := <-sch
			return s, res{c, err}
		}
		id := func(m Mailbox) Mailbox { return m }
		flip := func(m Mailbox) Mailbox { return confirmTamper{Mailbox: m} }
		skip := func(m Mailbox) Mailbox { return confirmTamper{Mailbox: m, skip: true} }
		for _, kind := range []Kind{KindShare, KindPair} {
			if s, rv := run(kind, id, id); s.err != nil || rv.err != nil {
				t.Fatalf("/%s honest: %v, %v", kind, s.err, rv.err)
			}
			if s, rv := run(kind, id, flip); !errors.Is(s.err, ErrWrongGuess) || rv.c != nil {
				t.Errorf("/%s wrong receiver MAC: sender %v, receiver conn %v", kind, s.err, rv.c != nil)
			}
			// the sender closes (failed), so the receiver ends at once, not at its deadline
			if s, rv := run(kind, id, skip, true); !errors.Is(s.err, ErrWrongGuess) || !errors.Is(rv.err, ErrUsedOrWrong) {
				t.Errorf("/%s receiver skips CONFIRM: sender %v, receiver %v", kind, s.err, rv.err)
			}
			if _, rv := run(kind, flip, id); !errors.Is(rv.err, ErrUsedOrWrong) {
				t.Errorf("/%s wrong sender MAC: receiver %v, want ErrUsedOrWrong", kind, rv.err)
			}
		}
	})
}

// TestShareClaimedExpires: a claimed share with nothing moving ends at the
// relay at its 1 h join life (AnonShare.tla QuietDue).
func TestShareClaimedExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(DefaultLimits, clk.now)
		_, s, rv := shareByCode(t, r, clk, same)
		if s.err != nil || rv.err != nil {
			t.Fatal(s.err, rv.err)
		}
		if err := s.c.SendWord(context.Background(), []byte("x")); err != nil {
			t.Fatal(err)
		}
		clk.add(Claimed + time.Second)
		r.Sweep()
		if n := r.Len(); n != 0 {
			t.Fatalf("relay holds %d quiet sessions 1 h after the claim", n)
		}
	})
}
