// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"testing/synctest"
)

// Wire v4 (spec/proverif/anon_cpace.pv):
// CPace runs with an empty sid; CI carries the version, both ranges and
// the relay's routing id (draft-irtf-cfrg-cpace-21 4.1, 10.5); the keyed
// session id is sid_output (10.6); key confirmation is 10.4. The helpers
// below are that spec in code, checked against the CFRG reference by
// TestCPaceV4Vectors; the handshake tests play one side with them against
// this package's other side.

const labelV4 = "nfltr-anon-v4 cpace-draft-21"

// ciV4 is CI = lv_cat(label, kind, form, v, rangeA, rangeB, rid): A the
// claimer (initiator), B the opener (responder).
func ciV4(kind Kind, form Form, v byte, a, b Wire, rid []byte) []byte {
	return lvCat([]byte(labelV4), []byte(kind), []byte{byte(form)}, []byte{v},
		[]byte{byte(a.Lo), byte(a.Hi)}, []byte{byte(b.Lo), byte(b.Hi)}, rid)
}

func sidOutputV4(transcript []byte) []byte {
	h := sha512.Sum512(append([]byte("CPaceSidOutput"), transcript...))
	return h[:]
}

// macKeyV4 is H("CPaceMac" || sid || ISK) with the empty sid.
func macKeyV4(isk []byte) []byte {
	h := sha512.Sum512(append([]byte("CPaceMac"), isk...))
	return h[:]
}

// tagV4 is MAC(mac_key, lv_cat(Y, AD)) over the message the side sent.
func tagV4(macKey, y, ad []byte) []byte {
	m := hmac.New(sha512.New, macKey)
	m.Write(lvCat(y, ad))
	return m.Sum(nil)
}

func keyV4(t *testing.T, isk, sidOut []byte, name string) []byte {
	t.Helper()
	k, err := hkdf.Key(sha256.New, isk, sidOut, labelV4+" "+name, 32)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// pakeV4 is a v4 PAKE frame: version, the sender's own range, Y, AD.
func pakeV4(v byte, w Wire, y, ad []byte) []byte {
	return append(append([]byte{v, byte(w.Lo), byte(w.Hi)}, y...), ad...)
}

func splitPAKEV4(t *testing.T, b []byte) (v byte, w Wire, y, ad []byte) {
	t.Helper()
	if len(b) < 3+32 {
		t.Fatalf("PAKE frame of %d bytes, want at least 35", len(b))
	}
	return b[0], Wire{int(b[1]), int(b[2])}, b[3:35], b[35:]
}

type v4Case struct {
	Name    string            `json:"name"`
	PRS     string            `json:"prs"`
	Kind    string            `json:"kind"`
	Form    string            `json:"form"`
	V       int               `json:"v"`
	A       [2]int            `json:"a_range"`
	B       [2]int            `json:"b_range"`
	RID     string            `json:"rid"`
	CI      string            `json:"ci"`
	ScalarA string            `json:"ya"`
	ScalarB string            `json:"yb"`
	ADa     string            `json:"ada"`
	ADb     string            `json:"adb"`
	GenStr  string            `json:"generator_string"`
	G       string            `json:"g"`
	Ya      string            `json:"Ya"`
	Yb      string            `json:"Yb"`
	K       string            `json:"K"`
	Tr      string            `json:"transcript_ir"`
	ISK     string            `json:"isk"`
	SidOut  string            `json:"sid_output"`
	MacKey  string            `json:"mac_key"`
	Ta      string            `json:"ta"`
	Tb      string            `json:"tb"`
	Keys    map[string]string `json:"keys"`
}

// TestCPaceV4Vectors checks the v4 helpers and this package's CPace with
// an empty sid against testdata/cpace_v4.json, computed by the CFRG
// reference code (scripts/cpace-diff.sh, scripts/cpacediff/v4.py).
func TestCPaceV4Vectors(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/cpace_v4.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Cases []v4Case }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 6 {
		t.Fatalf("%d cases, want at least 6", len(f.Cases))
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			eq := func(what string, got []byte, want string) {
				t.Helper()
				if w := unhex(t, want); !bytes.Equal(got, w) {
					t.Errorf("%s = %x, want %x", what, got, w)
				}
			}
			prs, ada, adb := unhex(t, c.PRS), unhex(t, c.ADa), unhex(t, c.ADb)
			ci := ciV4(Kind(c.Kind), Form(c.Form[0]), byte(c.V), Wire{c.A[0], c.A[1]}, Wire{c.B[0], c.B[1]}, unhex(t, c.RID))
			eq("CI", ci, c.CI)
			eq("generator_string", generatorString(prs, ci, nil), c.GenStr)
			g := generator(prs, ci, nil)
			eq("g", g.Bytes(), c.G)
			a, b := newCPace(scalar(t, c.ScalarA), g), newCPace(scalar(t, c.ScalarB), g)
			eq("Ya", a.Y, c.Ya)
			eq("Yb", b.Y, c.Yb)
			tr := transcriptIR(a.Y, ada, b.Y, adb)
			eq("transcript_ir", tr, c.Tr)
			k, err := a.k(b.Y)
			if err != nil {
				t.Fatal(err)
			}
			eq("K", k, c.K)
			iskA, errA := a.isk(nil, b.Y, tr)
			iskB, errB := b.isk(nil, a.Y, tr)
			if errA != nil || errB != nil {
				t.Fatal(errA, errB)
			}
			eq("ISK (A)", iskA, c.ISK)
			eq("ISK (B)", iskB, c.ISK)
			so := sidOutputV4(tr)
			eq("sid_output", so, c.SidOut)
			mk := macKeyV4(iskA)
			eq("mac_key", mk, c.MacKey)
			eq("Ta", tagV4(mk, a.Y, ada), c.Ta)
			eq("Tb", tagV4(mk, b.Y, adb), c.Tb)
			for name, want := range c.Keys {
				eq(name, keyV4(t, iskA, so, name), want)
			}
			// This package's own derivations give the same bytes.
			eq("sidOutput", sidOutput(tr), c.SidOut)
			eq("macKey", macKey(iskA), c.MacKey)
			eq("confirmTag Ta", confirmTag(macKey(iskA), a.Y, ada), c.Ta)
			eq("confirmTag Tb", confirmTag(macKey(iskA), b.Y, adb), c.Tb)
			ks, err := schedule(iskA, so)
			if err != nil {
				t.Fatal(err)
			}
			for name, got := range map[string][]byte{"address S->R": ks.addr, "control S->R": ks.ctlToR, "control R->S": ks.ctlToS} {
				eq("schedule "+name, got, c.Keys[name])
			}
			sec := Secret{Kind(c.Kind), [16]byte(unhex(t, c.RID)), prs, Form(c.Form[0])}
			if _, pci := sec.generatorInputs(byte(c.V), Wire{c.A[0], c.A[1]}, Wire{c.B[0], c.B[1]}); !bytes.Equal(pci, ci) {
				t.Errorf("generatorInputs CI = %x, want %x", pci, ci)
			}
		})
	}
}

// v4Box is a memory mailbox whose claim answer names the opener's range.
type v4Box struct {
	memBox
	opener Wire
}

func (b v4Box) OpenerWire() Wire { return b.opener }

func v4Secret() Secret {
	return Secret{KindShare, [16]byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}, testWords, FormWords}
}

// v4Peer is the side a test plays: its CPace over the v4 CI.
type v4Peer struct {
	c   *cpace
	ad  []byte
	sec Secret
}

func newV4Peer(sec Secret, v byte, a, b Wire, ad []byte) *v4Peer {
	ci := ciV4(sec.Kind, sec.Form, v, a, b, sec.SID[:])
	return &v4Peer{c: newCPace(nil, generator(sec.Password, ci, nil)), ad: ad, sec: sec}
}

func recvKind(t *testing.T, ctx context.Context, mb Mailbox, want FrameKind) []byte {
	t.Helper()
	f, err := mb.Recv(ctx)
	if err != nil || f.Kind != want {
		t.Fatalf("got %s %q (%v), want %s", f.Kind, f.Body, err, want)
	}
	return f.Body
}

// TestCPaceV4SenderConforms: a claimer built from the spec helpers
// completes a handshake with this package's Sender; the Sender's tag is
// draft 10.4's Tb over its own Yb and ADb, and its keyed sid is
// sid_output, not the relay's id.
func TestCPaceV4SenderConforms(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := tctx(t)
		clk := newClock()
		sb, pb := memPipe()
		sec := v4Secret()
		ch := make(chan res, 1)
		go func() { c, err := NewSender(sec, clk.now(), clk.now).Exchange(ctx, sb); ch <- res{c, err} }()
		v := byte(ThisWire.Hi)
		a := newV4Peer(sec, v, ThisWire, ThisWire, nil)
		if err := pb.Send(ctx, Frame{FramePAKE, pakeV4(v, ThisWire, a.c.Y, a.ad)}); err != nil {
			t.Fatal(err)
		}
		vb, wb, yb, adb := splitPAKEV4(t, recvKind(t, ctx, pb, FramePAKE))
		if vb != v || wb != ThisWire {
			t.Fatalf("sender's PAKE names version %d range %v, want %d %v", vb, wb, v, ThisWire)
		}
		tr := transcriptIR(a.c.Y, a.ad, yb, adb)
		isk, err := a.c.isk(nil, yb, tr)
		if err != nil {
			t.Fatal(err)
		}
		mk := macKeyV4(isk)
		if err := pb.Send(ctx, Frame{FrameConfirm, tagV4(mk, a.c.Y, a.ad)}); err != nil {
			t.Fatal(err)
		}
		if got := recvKind(t, ctx, pb, FrameConfirm); !hmac.Equal(got, tagV4(mk, yb, adb)) {
			t.Fatalf("sender's tag %x is not Tb", got)
		}
		s := <-ch
		if s.err != nil {
			t.Fatalf("sender: %v", s.err)
		}
		if !bytes.Equal(s.c.sid, sidOutputV4(tr)) {
			t.Fatalf("sender keys sid %x, want sid_output", s.c.sid)
		}
	})
}

// TestCPaceV4ReceiverConforms: an opener built from the spec helpers
// completes a handshake with this package's receiver; the receiver's
// frame names its range, its tag is Ta over its own Ya and ADa, and its
// keyed sid is sid_output.
func TestCPaceV4ReceiverConforms(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := tctx(t)
		clk := newClock()
		rb, pb := memPipe()
		sec := v4Secret()
		ch := make(chan res, 1)
		go func() { c, err := ReceiveSession(ctx, v4Box{rb, ThisWire}, sec, clk.now); ch <- res{c, err} }()
		va, wa, ya, ada := splitPAKEV4(t, recvKind(t, ctx, pb, FramePAKE))
		if va != byte(ThisWire.Hi) || wa != ThisWire {
			t.Fatalf("receiver's PAKE names version %d range %v, want %d %v", va, wa, ThisWire.Hi, ThisWire)
		}
		b := newV4Peer(sec, va, wa, ThisWire, nil)
		if err := pb.Send(ctx, Frame{FramePAKE, pakeV4(va, ThisWire, b.c.Y, b.ad)}); err != nil {
			t.Fatal(err)
		}
		tr := transcriptIR(ya, ada, b.c.Y, b.ad)
		isk, err := b.c.isk(nil, ya, tr)
		if err != nil {
			t.Fatal(err)
		}
		mk := macKeyV4(isk)
		if got := recvKind(t, ctx, pb, FrameConfirm); !hmac.Equal(got, tagV4(mk, ya, ada)) {
			t.Fatalf("receiver's tag %x is not Ta over (Ya, ADa)", got)
		}
		if err := pb.Send(ctx, Frame{FrameConfirm, tagV4(mk, b.c.Y, b.ad)}); err != nil {
			t.Fatal(err)
		}
		r := <-ch
		if r.err != nil {
			t.Fatalf("receiver: %v", r.err)
		}
		if !bytes.Equal(r.c.sid, sidOutputV4(tr)) {
			t.Fatalf("receiver keys sid %x, want sid_output", r.c.sid)
		}
	})
}

// TestCPaceV4ReflectedPointRefused: both tags share one mac_key (draft
// 10.4), so an opener that echoes the claimer's own Ya and ADa would get
// the claimer's Ta back as Tb; the claimer refuses Yb == Ya before it
// sends its tag (anon_cpace.pv mutant no-reflect-check).
func TestCPaceV4ReflectedPointRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := tctx(t)
		clk := newClock()
		rb, pb := memPipe()
		ch := make(chan res, 1)
		go func() { c, err := ReceiveSession(ctx, v4Box{rb, ThisWire}, v4Secret(), clk.now); ch <- res{c, err} }()
		va, _, ya, ada := splitPAKEV4(t, recvKind(t, ctx, pb, FramePAKE))
		reflected := pakeV4(va, ThisWire, ya, ada)
		if _, _, err := parsePAKE(reflected); err != nil {
			t.Fatalf("the reflected frame does not decode (%v): the receiver would refuse it before its reflection check", err)
		}
		if err := pb.Send(ctx, Frame{FramePAKE, reflected}); err != nil {
			t.Fatal(err)
		}
		r := <-ch
		if r.err == nil {
			t.Fatal("the receiver took its own Ya back as Yb")
		}
		for len(pb.in) > 0 {
			if f := <-pb.in; f.Kind == FrameConfirm {
				t.Fatal("the receiver sent its tag on a reflected Ya")
			}
		}
	})
}

// TestCPaceV4TagCoversAD: the receiver refuses a Tb computed over Yb
// without ADb (draft 10.4: the tag covers the message the side sent, AD
// included).
func TestCPaceV4TagCoversAD(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := tctx(t)
		clk := newClock()
		rb, pb := memPipe()
		sec := v4Secret()
		ch := make(chan res, 1)
		go func() { c, err := ReceiveSession(ctx, v4Box{rb, ThisWire}, sec, clk.now); ch <- res{c, err} }()
		va, wa, ya, ada := splitPAKEV4(t, recvKind(t, ctx, pb, FramePAKE))
		b := newV4Peer(sec, va, wa, ThisWire, []byte("ad"))
		if err := pb.Send(ctx, Frame{FramePAKE, pakeV4(va, ThisWire, b.c.Y, b.ad)}); err != nil {
			t.Fatal(err)
		}
		isk, err := b.c.isk(nil, ya, transcriptIR(ya, ada, b.c.Y, b.ad))
		if err != nil {
			t.Fatal(err)
		}
		mk := macKeyV4(isk)
		recvKind(t, ctx, pb, FrameConfirm)
		if err := pb.Send(ctx, Frame{FrameConfirm, tagV4(mk, b.c.Y, nil)}); err != nil {
			t.Fatal(err)
		}
		r := <-ch
		if !errors.Is(r.err, ErrUsedOrWrong) {
			t.Fatalf("receiver took a tag without ADb: %v, want the code spent", r.err)
		}
	})
}

// TestCPaceV4LaterVersionNegotiation: a later CPace change ships as a new
// wire version. A build of
// range 4..5 talks v4 with a 4..4 build and v5 with another 4..5 build; a
// build whose range tops out below the other's minimum, or the relay's,
// is refused with the update message. The version and both ranges are in
// CI, so the two sides of a run agree on them or never confirm.
func TestCPaceV4LaterVersionNegotiation(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name            string
		claimer, opener Wire
		relayMin        int
		want            byte
		err             error
	}{
		{"newer claimer talks v4", Wire{4, 5}, Wire{4, 4}, 4, 4, nil},
		{"newer opener talks v4", Wire{4, 4}, Wire{4, 5}, 4, 4, nil},
		{"both newer talk v5", Wire{4, 5}, Wire{4, 5}, 4, 5, nil},
		{"relay minimum 5, both newer", Wire{4, 5}, Wire{4, 5}, 5, 5, nil},
		{"v5-only claimer, v4 opener", Wire{5, 5}, Wire{4, 4}, 4, 0, ErrPeerUpdate},
		{"v4 claimer, v5-only opener", Wire{4, 4}, Wire{5, 5}, 4, 0, ErrUpdate},
		{"v4 claimer under relay minimum 5", Wire{4, 4}, Wire{4, 5}, 5, 0, ErrUpdate},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := wireMiss(c.claimer, c.opener, c.relayMin)
			if c.err != nil {
				if !errors.Is(err, c.err) || !bytes.Contains([]byte(err.Error()), []byte("update")) {
					t.Fatalf("wireMiss = %v, want %v naming the update", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("wireMiss = %v, want none", err)
			}
			v, ok := pickWire(c.claimer, c.opener)
			if !ok || v != c.want {
				t.Fatalf("pickWire = %d %v, want %d", v, ok, c.want)
			}
			// Both sides build the same CI from the claim answer and the
			// claimer's frame, and confirm; an opener range forged by the
			// relay gives the claimer another generator.
			sec := v4Secret()
			a := newV4Peer(sec, v, c.claimer, c.opener, nil)
			b := newV4Peer(sec, v, c.claimer, c.opener, []byte{1, 0, 64})
			tr := transcriptIR(a.c.Y, a.ad, b.c.Y, b.ad)
			iskA, errA := a.c.isk(nil, b.c.Y, tr)
			iskB, errB := b.c.isk(nil, a.c.Y, tr)
			if errA != nil || errB != nil || !bytes.Equal(iskA, iskB) {
				t.Fatalf("v%d with ranges %v, %v: ISKs differ (%v, %v)", v, c.claimer, c.opener, errA, errB)
			}
			forged := Wire{c.opener.Lo, c.opener.Hi + 1}
			if bytes.Equal(ciV4(sec.Kind, sec.Form, v, c.claimer, forged, sec.SID[:]), ciV4(sec.Kind, sec.Form, v, c.claimer, c.opener, sec.SID[:])) {
				t.Fatal("a forged opener range leaves CI unchanged")
			}
		})
	}
}

// TestCPaceV4NewerPeer: this package against a peer of a later build
// (range Lo..Hi+1): the run is on this build's highest version, with the
// peer's real range in CI; a peer that speaks only Hi+1 is refused with
// the update message before any PAKE answer.
func TestCPaceV4NewerPeer(t *testing.T) {
	t.Parallel()
	newer := Wire{ThisWire.Lo, ThisWire.Hi + 1}
	v := byte(ThisWire.Hi)
	t.Run("newer claimer", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ctx := tctx(t)
			clk := newClock()
			sb, pb := memPipe()
			sec := v4Secret()
			ch := make(chan res, 1)
			go func() { c, err := NewSender(sec, clk.now(), clk.now).Exchange(ctx, sb); ch <- res{c, err} }()
			a := newV4Peer(sec, v, newer, ThisWire, nil)
			if err := pb.Send(ctx, Frame{FramePAKE, pakeV4(v, newer, a.c.Y, nil)}); err != nil {
				t.Fatal(err)
			}
			_, _, yb, adb := splitPAKEV4(t, recvKind(t, ctx, pb, FramePAKE))
			isk, err := a.c.isk(nil, yb, transcriptIR(a.c.Y, nil, yb, adb))
			if err != nil {
				t.Fatal(err)
			}
			mk := macKeyV4(isk)
			if err := pb.Send(ctx, Frame{FrameConfirm, tagV4(mk, a.c.Y, nil)}); err != nil {
				t.Fatal(err)
			}
			if got := recvKind(t, ctx, pb, FrameConfirm); !hmac.Equal(got, tagV4(mk, yb, adb)) {
				t.Fatal("sender's tag is not Tb")
			}
			s := <-ch
			if s.err != nil {
				t.Fatalf("sender refused a newer claimer that speaks v%d: %v", v, s.err)
			}
		})
	})
	t.Run("newer opener", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ctx := tctx(t)
			clk := newClock()
			rb, pb := memPipe()
			sec := v4Secret()
			ch := make(chan res, 1)
			go func() { c, err := ReceiveSession(ctx, v4Box{rb, newer}, sec, clk.now); ch <- res{c, err} }()
			va, wa, ya, ada := splitPAKEV4(t, recvKind(t, ctx, pb, FramePAKE))
			if va != v {
				t.Fatalf("receiver picked v%d, want v%d", va, v)
			}
			b := newV4Peer(sec, va, wa, newer, nil)
			if err := pb.Send(ctx, Frame{FramePAKE, pakeV4(va, newer, b.c.Y, nil)}); err != nil {
				t.Fatal(err)
			}
			isk, err := b.c.isk(nil, ya, transcriptIR(ya, ada, b.c.Y, nil))
			if err != nil {
				t.Fatal(err)
			}
			mk := macKeyV4(isk)
			recvKind(t, ctx, pb, FrameConfirm)
			if err := pb.Send(ctx, Frame{FrameConfirm, tagV4(mk, b.c.Y, nil)}); err != nil {
				t.Fatal(err)
			}
			r := <-ch
			if r.err != nil {
				t.Fatalf("receiver refused a newer opener that speaks v%d: %v", v, r.err)
			}
		})
	})
	t.Run("later-only claimer", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ctx := tctx(t)
			clk := newClock()
			sb, pb := memPipe()
			sec := v4Secret()
			ch := make(chan res, 1)
			go func() { c, err := NewSender(sec, clk.now(), clk.now).Exchange(ctx, sb); ch <- res{c, err} }()
			only := Wire{ThisWire.Hi + 1, ThisWire.Hi + 1}
			a := newV4Peer(sec, byte(only.Hi), only, ThisWire, nil)
			if err := pb.Send(ctx, Frame{FramePAKE, pakeV4(byte(only.Hi), only, a.c.Y, nil)}); err != nil {
				t.Fatal(err)
			}
			if got := recvKind(t, ctx, pb, FrameClose); string(got) != ReasonVersion {
				t.Fatalf("CLOSE %q, want %q", got, ReasonVersion)
			}
			s := <-ch
			want := fmt.Sprintf("%d..%d", only.Lo, only.Hi)
			if !errors.Is(s.err, ErrVersion) || !strings.Contains(s.err.Error(), want) {
				t.Fatalf("sender: %v, want ErrVersion (the update message) naming the claimer's range %s", s.err, want)
			}
		})
	})
}

// TestCPaceV4DowngradeRefused: the relay's claim answer names an opener
// range other than the opener's (anon_cpace.pv queries 5-6); the ranges
// are in CI, so neither side completes. And a claimer frame whose
// version is not pick(its range, the opener's) is refused before the
// sender answers with a PAKE.
func TestCPaceV4DowngradeRefused(t *testing.T) {
	t.Parallel()
	t.Run("forged opener range", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ctx := tctx(t)
			clk := newClock()
			sb, rb := memPipe()
			sec := v4Secret()
			ch := make(chan res, 1)
			go func() { c, err := NewSender(sec, clk.now(), clk.now).Exchange(ctx, sb); ch <- res{c, err} }()
			forged := Wire{ThisWire.Lo, ThisWire.Hi + 1} // the same pick, another range
			_, rerr := ReceiveSession(ctx, v4Box{rb, forged}, sec, clk.now)
			s := <-ch
			if rerr == nil || s.err == nil {
				t.Fatalf("a forged opener range completed: receiver %v, sender %v", rerr, s.err)
			}
			if !errors.Is(s.err, ErrWrongGuess) {
				t.Fatalf("sender: %v, want ErrWrongGuess", s.err)
			}
		})
	})
	t.Run("version not the pick", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ctx := tctx(t)
			clk := newClock()
			sb, pb := memPipe()
			sec := v4Secret()
			ch := make(chan res, 1)
			go func() { c, err := NewSender(sec, clk.now(), clk.now).Exchange(ctx, sb); ch <- res{c, err} }()
			v := byte(ThisWire.Hi)
			claimer := Wire{ThisWire.Hi + 1, ThisWire.Hi + 1} // no overlap: pick fails, yet the frame says v
			a := newV4Peer(sec, v, claimer, ThisWire, nil)
			if err := pb.Send(ctx, Frame{FramePAKE, pakeV4(v, claimer, a.c.Y, nil)}); err != nil {
				t.Fatal(err)
			}
			if got := recvKind(t, ctx, pb, FrameClose); string(got) != ReasonVersion {
				t.Fatalf("CLOSE %q, want %q: the frame was refused before its version was checked", got, ReasonVersion)
			}
			s := <-ch
			if !errors.Is(s.err, ErrVersion) {
				t.Fatalf("sender: %v, want ErrVersion for a version that is not the pick", s.err)
			}
		})
	})
}

// TestCPaceV4ReflectedPointRefused: both tags share one mac_key (draft
