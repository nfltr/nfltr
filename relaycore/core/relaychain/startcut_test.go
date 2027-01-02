// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaychain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// cutAt cuts a party's connection once, at the nth read that brings bytes
// or write of its connections: those bytes are lost and the connection is
// gone. The party's next connections are whole.
type cutAt struct {
	net.Conn // of one connection (dial)
	n        *cutCount
}

type cutCount struct {
	mu   sync.Mutex
	left int
	fell bool
}

func (k *cutCount) falls() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.left--
	k.fell = k.fell || k.left == 0
	return k.left == 0
}

func (k *cutCount) done() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.fell
}

func (c cutAt) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.n.falls() {
		_ = c.Conn.Close()
		return 0, net.ErrClosed
	}
	return n, err
}

func (c cutAt) Write(b []byte) (int, error) {
	if c.n.falls() {
		_ = c.Conn.Close()
		return len(b), nil // the network took them: the party learns of the cut later
	}
	return c.Conn.Write(b)
}

// TestChainStartSurvivesACut: a receiver that claimed through another relay
// loses its connection at each read and write of the start (its TLS
// handshake, the claim, its answer, each frame of the pairing, the address
// and the offer), with the bytes on it. It comes back to the code's relay as
// the same receiver, by its claim's id or the token it had, and the share
// starts soon; home paired one claim, and anybody else is told the code is
// used (spec/AnonChain ChainClaim.tla AlwaysStarts, OneGuess, OnlyItsOwn). A
// frame lost with the connection was never written again: the start ended
// after 45 s, as a used code, or not at all.
func TestChainStartSurvivesACut(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	for _, r := range rs {
		r.rv.Drain = true // the released relay's default
	}
	const cuts = 26 // past the start's end: the last ones fall on nothing
	fell := make([]bool, cuts+1)
	t.Run("cut", func(t *testing.T) {
		for n := 1; n <= cuts; n++ {
			t.Run(fmt.Sprint(n), func(t *testing.T) {
				t.Parallel()
				k := &cutCount{left: n}
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				err := startThrough(ctx, rs[0], rs[1], k)
				fell[n] = k.done()
				if err != nil {
					t.Errorf("cut at %d (fell: %v): %v, want the share started", n, fell[n], err)
				}
			})
		}
	})
	if !fell[1] || !fell[12] || fell[cuts] {
		t.Errorf("the cuts fell %v: want them over the whole start", fell[1:])
	}
	if n := rs[1].claimed.Load(); n > cuts {
		t.Errorf("home paired %d chained claims for %d codes", n, cuts)
	}
}

// startThrough runs one share's start at home, its receiver claiming through
// entry on connections k cuts, and then another device's claim of its code.
func startThrough(ctx context.Context, entry, home *testRelay, k *cutCount) error {
	o, err := home.cl.Open(ctx, anonshare.KindShare, 0)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	smb := o.Mailbox.(*anonshare.HTTPMailbox)
	defer smb.Close()
	num, _ := relaylist.List{CodeRelayDigits: 1, Relays: []relaylist.Relay{{ID: home.id}}}.Number(home.id, o.Channel)
	_, pw, _ := anonshare.NewCode(num)
	secret := func(sid [16]byte) anonshare.Secret {
		return anonshare.Secret{Kind: anonshare.KindShare, SID: sid, Password: pw, Form: anonshare.FormWords}
	}
	sent := make(chan error, 1)
	go func() {
		s, err := anonshare.NewSender(secret(o.SID), time.Now(), nil).Exchange(ctx, smb)
		if err == nil {
			err = s.SendAddress(ctx, []byte("nf1-address"))
		}
		if err == nil {
			err = s.SendWord(ctx, []byte("the offer"))
		}
		if err == nil {
			_, err = s.RecvWord(ctx)
		}
		sent <- err
	}()
	fail := func(what string, err error) error {
		_ = smb.Close()
		return fmt.Errorf("%s: %w (the sender: %w)", what, err, <-sent)
	}
	tr := entry.cl.HTTP.Transport.(*http.Transport).Clone()
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return cutAt{c, k}, nil
	}
	cl := &anonshare.Client{HTTP: &http.Client{Transport: tr}, Base: entry.cl.Base, At: at(home.id), HomeBase: home.srv.URL, ClaimID: anonshare.NewClaimID()}
	rmb, sid, err := cl.ClaimVia(ctx, o.Channel)
	if err != nil { // the claimer's way: the code's relay itself, with the same id
		cl.Base = home.cl.Base
		if rmb, sid, err = cl.ClaimChannel(ctx, o.Channel); err != nil {
			return fail("claim", err)
		}
	}
	defer rmb.Close()
	r, err := anonshare.ReceiveSession(ctx, rmb, secret(sid), nil)
	if err != nil {
		return fail("pairing", err)
	}
	if a, err := r.RecvAddress(ctx); err != nil || string(a) != "nf1-address" {
		return fail(fmt.Sprintf("the address %q", a), err)
	}
	if w, err := r.RecvWord(ctx); err != nil || string(w) != "the offer" {
		return fail(fmt.Sprintf("the offer %q", w), err)
	}
	if _, _, err := home.cl.ClaimChannel(ctx, o.Channel); !errors.Is(err, anonshare.ErrUsedOrWrong) {
		return fail("another device's claim", err)
	}
	if err := r.SendWord(ctx, []byte("yes")); err != nil {
		return fail("the receiver's word", err)
	}
	return <-sent
}

// TestChainResumesOnlyWhatBothKnow: home keeps a chained receiver's frames
// only for an app that asks in its claim, and says so in the answer. An app
// from before sends Carrier-Resume with every claim and reads no such answer:
// its frames go as they went. A home that does not drain carriers resumes
// none (spec/AnonChain ChainClaim.tla, ChainClaimOlder.cfg; mutant
// home-silent).
func TestChainResumesOnlyWhatBothKnow(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	entry, home := rs[0], rs[1]
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, c := range []struct {
		name         string
		asks, drains bool
	}{{"an app from before", false, true}, {"a home that does not drain", true, false}, {"both know", true, true}} {
		home.rv.Drain = c.drains
		o, err := home.cl.Open(ctx, anonshare.KindShare, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Mailbox.(*anonshare.HTTPMailbox).Close()
		b, _ := json.Marshal(map[string]any{"v": anonshare.RecordVersion, "w": anonshare.ThisWire, "id": make([]byte, 16), "channel": o.Channel, "relay": home.id, "digits": 1, "resume": c.asks})
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, entry.srv.URL+"/s/v1/chain", nil)
		req.Header = claimRequest(b).Header
		req.Header.Set(anonshare.ResumeHeader, "1")
		resp, err := entry.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Resume bool `json:"resume"`
		}
		if f, err := anonshare.ReadFrame(resp.Body); err != nil || f.Kind != anonshare.FrameClaimed || json.Unmarshal(f.Body, &out) != nil {
			t.Fatalf("%s: the claim's answer %v %v", c.name, f, err)
		}
		if want := c.asks && c.drains; out.Resume != want {
			t.Errorf("%s: home's answer says resume %v, want %v", c.name, out.Resume, want)
		}
		conn := resp.Body.(io.ReadWriter)
		if out.Resume { // FROM(0) first, both ways
			if err := anonshare.WriteFrame(conn, anonshare.Frame{Kind: anonshare.FrameNotice, Body: append([]byte{byte(anonshare.NoticeFrom)}, make([]byte, 8)...)}); err != nil {
				t.Fatal(err)
			}
			if f, err := anonshare.ReadFrame(resp.Body); err != nil || f.Kind != anonshare.FrameNotice || len(f.Body) != 9 {
				t.Errorf("%s: home's first frame %v %v, want its FROM", c.name, f, err)
			}
		}
		if err := anonshare.WriteFrame(conn, anonshare.Frame{Kind: anonshare.FramePAKE, Body: make([]byte, 33)}); err != nil {
			t.Fatal(err)
		}
		if f, err := o.Mailbox.Recv(ctx); err != nil || f.Kind != anonshare.FramePAKE {
			t.Errorf("%s: the sender read %v %v, want the receiver's PAKE", c.name, f.Kind, err)
		}
	}
}
