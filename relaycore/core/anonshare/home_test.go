// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// A chained claim's carrier moves, when the entry relay's breaks, to the
// relay the caller's own list names as the code's, whatever URL the answer
// that came through the entry named; and that relay is sent the end's token
// only once it proved the key the list pins.
func TestChainedCarrierMovesToTheListedRelay(t *testing.T) {
	t.Parallel()
	for name, wrongPin := range map[string]bool{"proves its key": false, "another key": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				n := memnettest.NewNet(1)
				serve := func(addr string, h http.Handler) *httptest.Server {
					ln, err := n.Listen(addr)
					if err != nil {
						t.Fatal(err)
					}
					srv := httptest.NewUnstartedServer(h)
					_ = srv.Listener.Close()
					srv.Listener = ln
					srv.StartTLS()
					t.Cleanup(srv.Close)
					return srv
				}
				var mu sync.Mutex
				got := map[string]int{} // carriers sent the token, by who got them
				count := func(who string) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						mu.Lock()
						if r.Header.Get("Authorization") == "Bearer 7.token" {
							got[who]++
						}
						mu.Unlock()
						http.Error(w, "no", http.StatusNotFound)
					})
				}
				pub, id, _ := ed25519.GenerateKey(nil)
				homePub, homeID, _ := ed25519.GenerateKey(nil)
				if wrongPin {
					homePub = pub
				}
				serve("127.0.0.1:8443", count("offered"))
				home := serve("127.0.0.1:9443", Prove(homeID, count("listed")))
				entry := serve("127.0.0.1:443", Prove(id, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if !strings.HasSuffix(r.URL.Path, "/chain") {
						panic(http.ErrAbortHandler) // the carrier breaks
					}
					claimThenBreak(w, r, map[string]any{"sid": make([]byte, 16), "token": "7.token", "w": ThisWire,
						"alt": []AltPath{{Kind: AltRelay, URL: "https://127.0.0.1:8443"}}})
				})))
				entry.Client().Transport.(*http.Transport).DialContext = n.Dial

				cl := &Client{HTTP: entry.Client(), Base: entry.URL, Pin: relaylist.PinOf(pub), HomeBase: home.URL, HomePin: relaylist.PinOf(homePub),
					Dial: DialUpgrade, At: At{Relay: 7, Digits: 2}, tune: &tune{ping: 200 * time.Millisecond, retryFirst: 10 * time.Second}}
				m, _, err := cl.ClaimVia(ctx, 1234)
				if err != nil {
					t.Fatalf("the chained claim: %v", err)
				}
				rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
				_, _ = m.Recv(rctx)
				rcancel()
				_ = m.Close()
				synctest.Wait()
				mu.Lock()
				defer mu.Unlock()
				if got["offered"] != 0 || (got["listed"] > 0) == wrongPin {
					t.Fatalf("the token was sent %v; want it at the listed relay only, and only on its own key (another key: %v)", got, wrongPin)
				}
			})
		})
	}
}

// claimThenBreak answers a claim with answer, as a relay does, and cuts its
// carrier.
func claimThenBreak(w http.ResponseWriter, r *http.Request, answer map[string]any) {
	conn, _, _ := ForwardClaim(w, r, func(*Claim) (io.Closer, Frame) {
		f, _ := ClaimedFrame(answer)
		return io.NopCloser(nil), f
	})
	if conn != nil {
		_ = conn.Close()
	}
}
