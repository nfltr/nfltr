// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relayoutage

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"google.golang.org/grpc/test/bufconn"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// The share client trusts a private relay's pinned certificate, as the
// gRPC connection does, and does not keep its connection: a share is issued
// once per agent, and an idle keep-alive connection held relay memory (2
// goroutines and about 16 KiB) for every agent until the relay's idle
// timeout.
func TestShareClientTrustsThePinAndClosesItsConnection(t *testing.T) {
	//serial: sets the relay pin in the process environment (relaytrust.PinEnv)
	synctest.Test(t, func(t *testing.T) {
		var closed atomic.Int32
		lis := bufconn.Listen(1 << 16)
		srv := &httptest.Server{
			Listener: lis,
			Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"url":"https://swift-bay.example.com/"}`))
			})},
		}
		srv.EnableHTTP2 = true
		srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
			if s == http.StateClosed {
				closed.Add(1)
			}
		}
		srv.StartTLS() // a certificate no system root signs: only the pin makes it trusted
		defer srv.Close()

		t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))

		dial := func(ctx context.Context, _, _ string) (net.Conn, error) { return lis.DialContext(ctx) }
		resp, err := shareClient(dial).Post("https://127.0.0.1/api/v1/share", "", nil)
		if err != nil {
			t.Fatalf("share request to the pinned relay: %v", err)
		}
		_ = resp.Body.Close()
		synctest.Wait() // the client and the relay are done with the connection
		if closed.Load() != 1 {
			t.Fatal("the share request's connection stayed open after the share was issued")
		}
	})
}
