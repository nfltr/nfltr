// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaychain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/link/peerlink"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// Two versions on a chain: a receiver that claims the old way
// (anonshare.OldClaim, which these tests' first half goes with), and a relay
// from before a claim had an id on either end of the legs.

// oldAnswer is what an old claim is answered.
type oldAnswer struct {
	Token  string
	Notice anonshare.Notice
}

// postChain claims channel of home through entry as an app in the stores does.
func postChain(t *testing.T, entry *testRelay, home, channel int) (code int, out oldAnswer) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"v": anonshare.RecordVersion, "w": anonshare.ThisWire, "channel": channel, "relay": home, "digits": 1})
	resp, err := entry.srv.Client().Post(entry.srv.URL+"/s/v1/chain", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

// carrierAt opens the carrier of tok at r.
func carrierAt(t *testing.T, r *testRelay, tok string) io.ReadWriteCloser {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, r.srv.URL+"/s/v1/carrier", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", anonshare.CarrierProto)
	resp, err := r.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("the carrier: %s", resp.Status)
	}
	c := resp.Body.(io.ReadWriteCloser)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// swapped: a frame each way between the sender's mailbox and the receiver's
// carrier, whole.
func swapped(t *testing.T, ctx context.Context, smb anonshare.Mailbox, c io.ReadWriter) {
	t.Helper()
	up, down := bytes.Repeat([]byte{1}, 33), bytes.Repeat([]byte{2}, 33)
	if err := anonshare.WriteFrame(c, anonshare.Frame{Kind: anonshare.FramePAKE, Body: up}); err != nil {
		t.Fatal(err)
	}
	if f, err := smb.Recv(ctx); err != nil || f.Kind != anonshare.FramePAKE || !bytes.Equal(f.Body, up) {
		t.Fatalf("the sender got %v %x, %v", f.Kind, f.Body, err)
	}
	if err := smb.Send(ctx, anonshare.Frame{Kind: anonshare.FramePAKE, Body: down}); err != nil {
		t.Fatal(err)
	}
	for {
		f, err := anonshare.ReadFrame(c)
		if err != nil {
			t.Fatal(err)
		}
		if f.Kind == anonshare.FrameNotice { // the relay's pings
			continue
		}
		if f.Kind != anonshare.FramePAKE || !bytes.Equal(f.Body, down) {
			t.Fatalf("the receiver got %v %x", f.Kind, f.Body)
		}
		return
	}
}

// TestChainOldAndNew (ClaimCarrier.tla TakeOld): an old and a new claim of
// one code through relays that chain, either first and both at once, the old
// one through the entry and the new one through the entry or at home: one has
// the code, its frames cross both ways, and the other is told it is used.
func TestChainOldAndNew(t *testing.T) {
	t.Parallel()
	for name, first := range map[string]int{"the old one first": 0, "the new one first": 1, "at once": -1} {
		for where, newAt := range map[string]int{"both through the entry": 0, "the new one at home": 1} {
			t.Run(name+"/"+where, func(t *testing.T) {
				t.Parallel()
				rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				o, err := rs[1].cl.Open(ctx, anonshare.KindShare, 0)
				if err != nil {
					t.Fatal(err)
				}
				smb := o.Mailbox.(*anonshare.HTTPMailbox)
				defer smb.Close()
				var old oldAnswer
				var code int
				var mb *anonshare.HTTPMailbox
				var nerr error
				claims := []func(){
					func() { code, old = postChain(t, rs[0], 2, o.Channel) },
					func() {
						if newAt == 0 {
							mb, _, nerr = via(rs[0], 2).ClaimVia(ctx, o.Channel)
						} else {
							mb, _, nerr = rs[1].cl.ClaimChannel(ctx, o.Channel)
						}
					},
				}
				if first < 0 {
					var wg sync.WaitGroup
					for _, f := range claims {
						wg.Go(f)
					}
					wg.Wait()
				} else {
					claims[first]()
					claims[1-first]()
				}
				switch {
				case code == http.StatusOK && first != 1:
					if !errors.Is(nerr, anonshare.ErrUsedOrWrong) || errors.Is(nerr, anonshare.ErrClaimLost) {
						t.Fatalf("the old claim has the code, the new one: %v, want used", nerr)
					}
					if !strings.HasPrefix(old.Token, "2.") {
						t.Fatalf("token %q names no home", old.Token)
					}
					swapped(t, ctx, smb, carrierAt(t, rs[0], old.Token))
				case nerr == nil && first != 0:
					defer mb.Close()
					if code == http.StatusOK || old.Token != "" || old.Notice != usedNotice(t) {
						t.Fatalf("the new claim has the code, the old one: HTTP %d %+v, want used", code, old)
					}
					want := bytes.Repeat([]byte{3}, 33)
					if err := mb.Send(ctx, anonshare.Frame{Kind: anonshare.FramePAKE, Body: want}); err != nil {
						t.Fatal(err)
					}
					if f, err := smb.Recv(ctx); err != nil || !bytes.Equal(f.Body, want) {
						t.Fatalf("the sender got %x, %v", f.Body, err)
					}
				default:
					t.Fatalf("old HTTP %d %+v, new %v: want the first to have the code", code, old, nerr)
				}
				if n := rs[1].rv.Len(); n != 1 {
					t.Fatalf("home holds %d sessions, want the one", n)
				}
			})
		}
	}
}

// usedNotice is the notice of a used code.
func usedNotice(t *testing.T) anonshare.Notice {
	t.Helper()
	rec := &recorder{h: http.Header{}}
	anonshare.WriteError(rec, anonshare.ErrUsedOrWrong)
	var out oldAnswer
	if err := json.Unmarshal(rec.body, &out); err != nil || out.Notice == 0 {
		t.Fatalf("%s: %v", rec.body, err)
	}
	return out.Notice
}

// TestChainOldClaimSharesTheBudget: wrong codes of another relay, claimed
// the old way and the new one in turn, spend the caller's one budget at the
// entry; past it a live code is refused both ways and stays unused.
func TestChainOldClaimSharesTheBudget(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.FailedClaims = 4
	rs, _ := testRelays(t, 2, lim, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	o, err := rs[1].cl.Open(ctx, anonshare.KindShare, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Mailbox.(*anonshare.HTTPMailbox).Close()
	wrong := lim.Channels + 1 // no code has it
	for i := range lim.FailedClaims {
		if i%2 == 0 {
			if code, out := postChain(t, rs[0], 2, wrong+i); out.Notice != usedNotice(t) {
				t.Fatalf("wrong code %d the old way: HTTP %d %+v", i+1, code, out)
			}
		} else if _, _, err := via(rs[0], 2).ClaimVia(ctx, wrong+i); !errors.Is(err, anonshare.ErrUsedOrWrong) {
			t.Fatalf("wrong code %d: %v", i+1, err)
		}
	}
	if code, out := postChain(t, rs[0], 2, o.Channel); code != http.StatusTooManyRequests || out.Token != "" {
		t.Errorf("an old claim past the budget: HTTP %d %+v, want 429", code, out)
	}
	if _, _, err := via(rs[0], 2).ClaimVia(ctx, o.Channel); !errors.Is(err, anonshare.ErrBudget) {
		t.Errorf("a new claim past the budget: %v, want ErrBudget", err)
	}
	if mb, _, err := rs[1].cl.ClaimChannel(ctx, o.Channel); err != nil {
		t.Errorf("the refused claims used the code: %v", err)
	} else {
		_ = mb.Close()
	}
}

// TestChainLegOfAnOlderRelay: a relay from before a claim had an id sends
// its legs without one and passes home's switch on to the party; it reads
// from a newer relay the leg it always read. Both ways the code is claimed
// once (mutant leg-needs-id).
func TestChainLegOfAnOlderRelay(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	o, err := rs[1].cl.Open(ctx, anonshare.KindShare, 0)
	if err != nil {
		t.Fatal(err)
	}
	smb := o.Mailbox.(*anonshare.HTTPMailbox)
	defer smb.Close()
	// the leg as v2.1.131 writes and reads it
	type oldHeader struct {
		Op      string         `json:"op"`
		Home    int            `json:"home"`
		Channel int            `json:"channel,omitempty"`
		At      anonshare.At   `json:"at,omitzero"`
		W       anonshare.Wire `json:"w,omitzero"`
		Token   string         `json:"token,omitempty"`
	}
	claim := oldHeader{Op: "claim", Home: 2, Channel: o.Channel, At: at(2), W: anonshare.ThisWire}
	var read oldHeader
	b, _ := json.Marshal(header{Op: "claim", Home: 2, Channel: o.Channel, At: at(2), W: anonshare.ThisWire, ID: make([]byte, 16)})
	if err := json.Unmarshal(b, &read); err != nil || read != claim {
		t.Fatalf("an older home reads %s as %+v (%v), want %+v", b, read, err, claim)
	}
	leg := func(h oldHeader) peerlink.ChainSession {
		raw, _ := json.Marshal(h)
		s, err := rs[0].ch.node.Open(ctx, "2", raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		if err := s.(peerlink.ChainSession).Answered(ctx); err != nil {
			t.Fatal(err)
		}
		return s.(peerlink.ChainSession)
	}
	ask := func() (rep reply, tok string) {
		s := leg(claim)
		_ = stalltest.SetReadDeadline(s, 10*time.Second)
		if err := json.NewDecoder(s).Decode(&rep); err != nil {
			t.Fatalf("home's answer: %v", err)
		}
		var out oldAnswer
		_ = json.Unmarshal(rep.Body, &out)
		return rep, strings.TrimPrefix(out.Token, "2.")
	}
	rep, tok := ask()
	if rep.Status != http.StatusOK || tok == "" {
		t.Fatalf("a claim leg without an id: %+v", rep)
	}
	if rep, tok := ask(); rep.Status == http.StatusOK || tok != "" {
		t.Fatalf("a second claim without an id has the code too: %+v", rep)
	}
	var c net.Conn = leg(oldHeader{Op: "carrier", Home: 2, Token: tok})
	const sw = "HTTP/1.1 101 Switching Protocols\r\n"
	head := make([]byte, 0, 256)
	for one := make([]byte, 1); !bytes.HasSuffix(head, []byte("\r\n\r\n")); head = append(head, one[0]) {
		if _, err := c.Read(one); err != nil {
			t.Fatalf("home's switch after %q: %v", head, err)
		}
	}
	if !strings.HasPrefix(string(head), sw) {
		t.Fatalf("home began its carrier with %q, want the switch the older relay passes on", head)
	}
	swapped(t, ctx, smb, c)
}
