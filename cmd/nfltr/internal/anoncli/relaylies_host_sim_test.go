// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/proto/wire/carriage"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/share"
)

// TestPeerCannotNameTheHostARelayOnlyReceiverDials: a changed sender seals
// an address at a host of its own. A receiver that dialled it would show
// that host its IP address, which "Relay only (hide my IP)" promises never
// happens. It dials nothing but the share's relay, relay only or not, and
// says why the share ended.
func TestPeerCannotNameTheHostARelayOnlyReceiverDials(t *testing.T) {
	t.Parallel()
	for _, relayOnly := range []bool{true, false} {
		t.Run(map[bool]string{true: "relay only", false: "direct allowed"}[relayOnly], func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				const evil = "owned-by-the-sender.example"
				l := newNF1Lab(t)
				te := tenv(t)
				var mu sync.Mutex
				var dialled []string
				real := te.nf1Relay
				te.nf1Relay = func(host string) nfnet.Config {
					c := real(host)
					dial := c.DialRelay
					c.DialRelay = func(ctx context.Context, addr string) (net.Conn, error) {
						mu.Lock()
						dialled = append(dialled, addr)
						mu.Unlock()
						return dial(ctx, addr)
					}
					return c
				}
				o, err := Share(l.ctx, "", []string{tree(t)})
				must(t, err)
				sent := make(chan error, 1)
				go func() { // the changed sender: its own host in the sealed address, then an offer
					s, err := o.sd.Exchange(l.ctx, o.mb)
					if err != nil {
						sent <- err
						return
					}
					a := o.addr.Address()
					a.Relay = evil
					text, err := capaddr.Format(a)
					if err == nil {
						var body []byte
						if body, err = carriage.Encode([]carriage.Token{{Type: carriage.NF1Address, Bytes: []byte(text)}}); err == nil {
							err = s.SendAddress(l.ctx, body)
						}
					}
					if err == nil {
						b, _ := json.Marshal(offer{Names: []string{"photos"}, Files: 1, Bytes: 1, Manifest: strings.Repeat("ab", 32)})
						_ = s.Pair().Send(l.ctx, recOffer, b) // the receiver may have ended the share by now
					}
					sent <- err
				}()
				tg, err := ParseTarget("", o.Code)
				must(t, err)
				tg.RelayOnly = relayOnly
				in, err := Claim(l.ctx, tg)
				if err == nil {
					_, err = in.Accept(l.ctx, t.TempDir(), func(int64) {})
				}
				must(t, <-sent)
				o.Close()
				mu.Lock()
				defer mu.Unlock()
				for _, a := range dialled {
					if strings.Contains(a, evil) {
						t.Errorf("the receiver dialled %s, a host the sender chose", a)
					}
				}
				if !errors.Is(err, share.ErrForeignRelay) || !strings.Contains(err.Error(), "ask the sender for a new code") {
					t.Errorf("the receive ended %v, want ErrForeignRelay and its next step", err)
				}
			})
		})
	}
}

// TestShareRelays: a share is carried at the relay it was claimed at or the
// listed one its number names (a claim chained through the receiver's own
// relay), and no other listed one.
func TestShareRelays(t *testing.T) {
	t.Parallel()
	l := relaylist.List{CodeRelayDigits: 2, Relays: []relaylist.Relay{{ID: 3, URL: "https://r3.example"}, {ID: 4, URL: "https://r4.example"}}}
	tenv(t).useList(l)
	got := shareRelays(tctx(t), "r4.example", "22503")
	for want, in := range map[string]bool{"r4.example": true, "r3.example": true, "r5.example": false} {
		if has := strings.Contains(" "+strings.Join(got, " ")+" ", " "+want+" "); has != in {
			t.Errorf("relays %v: %s in it %v, want %v", got, want, has, in)
		}
	}
	if got := shareRelays(tctx(t), "lab.example:8443", "22599"); len(got) != 1 || got[0] != "lab.example:8443" {
		t.Errorf("a self-hosted relay's share: %v, want that relay alone", got)
	}
}
