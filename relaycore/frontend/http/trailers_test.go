// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package httpingress

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/chunking"
	"github.com/nfltr/nfltr/relaycore/broker"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/frontend/internal/pipenet"
	"github.com/spf13/viper"
)

// TestAgentHTTPLinkPassesTrailers: a service's trailers reach the visitor
// over an agent's link session.
func TestAgentHTTPLinkPassesTrailers(t *testing.T) {
	t.Parallel()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trailer", "X-Sum")
		_, _ = io.WriteString(w, "body")
		_ = http.NewResponseController(w).Flush()
		w.Header().Set("X-Sum", "abc")
		w.Header().Set(http.TrailerPrefix+"X-Late", "1")
	}))
	t.Cleanup(backend.Close)
	_, url := startAgentHTTPLink(t, backend.URL)
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(body) != "body" || resp.Trailer.Get("X-Sum") != "abc" || resp.Trailer.Get("X-Late") != "1" {
		t.Errorf("%q, trailers %v, %v", body, resp.Trailer, err)
	}
}

// TestProxyPassesTrailers: a service's trailers reach the visitor over the
// gRPC stream, in whatever order its chunks come; one that may be no trailer
// does not; and an agent that sends none is answered as ever.
func TestProxyPassesTrailers(t *testing.T) {
	t.Parallel()
	const one = -1 // the whole response in one message
	for name, c := range map[string]struct {
		order []int
		old   bool // an agent that does not know the field
	}{
		"one message": {order: []int{one}}, "in order": {order: []int{0, 1, 2}},
		"last chunk first": {order: []int{2, 0, 1}}, "all before the first": {order: []int{2, 1, 0}}, "an older agent": {order: []int{one}, old: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				cfg := viper.New()
				cfg.Set("http.server.producers.cache_size", 10)
				cfg.Set("http.server.producers.cache_expiry", time.Minute)
				cfg.Set("default.request.timeout", 30*time.Second)
				b := broker.NewInMemoryMessageBroker()
				_ = b.SetTopicAutoCreation("ns", true)
				standInAgent(t, b, "agent-t")
				proxy := newProxy(t.Context(), testLogger(), b, testRelayCookie, cfg)
				ln := pipenet.Listen()
				srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r.Header.Set(session.AgentIDKey, "agent-t")
					r.Header.Set(session.RequestAtProxyHeader, fmt.Sprintf("%d", time.Now().UnixMilli()))
					r.Header.Set(session.TransactionIDHeader, "txn-t")
					proxy.ServeHTTP(w, r)
				})}
				served := make(chan struct{})
				go func() { defer close(served); _ = srv.Serve(ln) }()
				defer func() { _ = srv.Close(); <-served }()
				client := &http.Client{Transport: &http.Transport{DialContext: ln.DialContext}}
				defer client.CloseIdleConnections()

				want := ""
				for range c.order {
					want += "body"
				}
				go func() {
					for _, i := range c.order {
						synctest.Wait() // ServeHTTP waits for the next message
						r := &pb.HTTPResponse{TransactionId: "txn-t", StatusCode: 200, Payload: []byte("body"), Headers: map[string]*pb.HeaderValueList{}}
						last := i == one || i == len(c.order)-1
						if i != one {
							chunking.SetChunkHeaders(r.Headers, i, last)
						}
						if last && !c.old {
							r.Trailers = map[string]*pb.HeaderValueList{"X-Sum": {HeaderValues: []string{"abc"}}, "Content-Length": {HeaderValues: []string{"1"}}}
						}
						_ = proxy.fanoutResponse(&testBrokerMessage{raw: &pb.HTTPProxyResponse{Response: r, Routing: &pb.RoutingInfo{AgentId: "agent-t"}, Timestamps: &pb.Timestamps{}}}, time.Now())
					}
				}()
				resp, err := client.Get("http://relay/")
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || string(body) != want {
					t.Fatalf("%q, %v, want %q", body, err, want)
				}
				if c.old {
					if len(resp.Trailer) > 0 || resp.ContentLength != 4 {
						t.Errorf("trailers %v, length %d, want none and 4", resp.Trailer, resp.ContentLength)
					}
				} else if !maps.EqualFunc(resp.Trailer, http.Header{"X-Sum": {"abc"}}, func(a, b []string) bool { return len(a) == 1 && a[0] == b[0] }) {
					t.Errorf("trailers %v, want X-Sum alone", resp.Trailer)
				}
			})
		})
	}
}
