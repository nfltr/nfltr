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

// TestRelayCannotRedirectTheClientToAnotherHost: a share relay is the
// host the client chose (Client.Base) and, pinned, the one that proved
// its identity key on the connection (proof.go: "no request, token or
// pass reaches a relay that does not prove its key"). A relay that
// answers open, claim or the carrier request with an HTTP redirect must
// not make the client send a request anywhere else: here to a plain-HTTP
// service on the client's own loopback, which proves nothing.
func TestRelayCannotRedirectTheClientToAnotherHost(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"open", "claim", "carrier"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				n := memnettest.NewNet(1)

				// the client's own loopback service: no TLS, no proof
				var mu sync.Mutex
				var got []string
				lln, err := n.Listen("127.0.0.1:8080")
				if err != nil {
					t.Fatal(err)
				}
				local := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					b, _ := io.ReadAll(io.LimitReader(r.Body, 4<<10))
					mu.Lock()
					got = append(got, r.Method+" "+r.URL.RequestURI()+" body="+string(b))
					mu.Unlock()
					_, _ = io.WriteString(w, "ok")
				})}
				go func() { _ = local.Serve(lln) }()
				t.Cleanup(func() { _ = local.Close() })

				// the relay: proves its key, then redirects every request
				pub, id, _ := ed25519.GenerateKey(nil)
				rln, err := n.Listen("127.0.0.1:443")
				if err != nil {
					t.Fatal(err)
				}
				srv := httptest.NewUnstartedServer(Prove(id, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, "http://127.0.0.1:8080/admin/factory-reset?confirm=1", http.StatusTemporaryRedirect)
				})))
				_ = srv.Listener.Close()
				srv.Listener = rln
				srv.StartTLS()
				t.Cleanup(srv.Close)
				srv.Client().Transport.(*http.Transport).DialContext = n.Dial

				cl := &Client{HTTP: srv.Client(), Base: srv.URL, Pin: relaylist.PinOf(pub), Dial: DialUpgrade, tune: &tune{ping: 200 * time.Millisecond, retryFirst: 10 * time.Second}}
				switch op {
				case "open":
					_, _ = cl.Open(ctx, KindShare, 0)
				case "claim":
					_, _, _ = cl.ClaimChannel(ctx, 1234)
				case "carrier":
					m := cl.mailbox(KindShare, "the-end's-token", 0, false)
					rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
					_, _ = m.Recv(rctx)
					rcancel()
					_ = m.Close()
				}
				synctest.Wait()
				mu.Lock()
				defer mu.Unlock()
				if len(got) != 0 {
					t.Fatalf("the relay's redirect of %s made the pinned client send %d request(s) to 127.0.0.1:8080, a host that proved no key and that the relay chose: %s",
						op, len(got), strings.Join(got, "; "))
				}
			})
		})
	}
}
