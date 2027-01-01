// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"crypto/ed25519"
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

// TestRelayCannotSendTheCarrierToAHostItNames: a chained claim's answer
// offers "the code's relay itself" as a URL (AltRelay, client.go homeOf),
// and the mailbox dials it with the end's token as soon as its carrier
// breaks, without the pin (homeOf: "no Pin"). The entry relay writes that
// URL: a pinned client must not carry its token to a host that is on no
// list and proved no key, because the relay it claimed through said so.
func TestRelayCannotSendTheCarrierToAHostItNames(t *testing.T) {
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

		// the host the relay names: on no relay list, proves nothing
		var mu sync.Mutex
		var got []string
		serve("127.0.0.1:8443", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			got = append(got, r.Method+" "+r.URL.Path+" Authorization="+r.Header.Get("Authorization"))
			mu.Unlock()
			http.Error(w, "not a relay", http.StatusNotFound)
		}))

		// the entry relay: proves its key, answers the chained claim with
		// its own "home", and cuts every carrier
		pub, id, _ := ed25519.GenerateKey(nil)
		entry := serve("127.0.0.1:443", Prove(id, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/chain") {
				panic(http.ErrAbortHandler) // the carrier breaks
			}
			claimThenBreak(w, r, map[string]any{
				"sid": make([]byte, 16), "token": "7.the-end's-token", "w": ThisWire,
				"alt": []AltPath{{Kind: AltRelay, URL: "https://127.0.0.1:8443"}},
			})
		})))
		entry.Client().Transport.(*http.Transport).DialContext = n.Dial

		cl := &Client{HTTP: entry.Client(), Base: entry.URL, Pin: relaylist.PinOf(pub), Dial: DialUpgrade, At: At{Relay: 7, Digits: 2},
			tune: &tune{ping: 200 * time.Millisecond, retryFirst: 10 * time.Second}}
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
		if len(got) != 0 {
			t.Fatalf("the entry relay's answer made the pinned client send %d request(s), with the end's token and no proof asked, to 127.0.0.1:8443, a host the relay named: %s",
				len(got), strings.Join(got, "; "))
		}
	})
}
