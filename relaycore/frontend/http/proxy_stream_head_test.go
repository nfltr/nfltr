// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package httpingress

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/chunking"
	"github.com/nfltr/nfltr/relaycore/broker"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/frontend/internal/pipenet"
	"github.com/nfltr/nfltr/relaycore/platform/metrics"
	"github.com/nfltr/nfltr/relaycore/platform/util"
	"github.com/spf13/viper"
)

// TestProxyStreamedHeadReachesClientBeforeBody: a streamed response (SSE,
// a long poll) whose agent sent its head as chunk 0 with no body reaches
// the client at once on the gRPC proxy path, through the writers the
// relay wraps it in (the header policy, the front's, the metering one).
// The body never comes here: a head held until the body never arrives.
func TestProxyStreamedHeadReachesClientBeforeBody(t *testing.T) {
	t.Parallel()
	synctest.Test(t, proxyStreamedHeadReachesClientBeforeBody)
}

func proxyStreamedHeadReachesClientBeforeBody(t *testing.T) {
	cfg := viper.New()
	cfg.Set("http.server.producers.cache_size", 10)
	cfg.Set("http.server.producers.cache_expiry", time.Minute)
	cfg.Set("default.request.timeout", 30*time.Second)
	b := broker.NewInMemoryMessageBroker()
	_ = b.SetTopicAutoCreation("ns", true)
	standInAgent(t, b, "agent-head")
	proxy := newProxy(t.Context(), testLogger(), b, testRelayCookie, cfg)
	policy := &headerPolicy{addResponseHeaders: map[string]string{"X-Policy": "on"}}

	ln := pipenet.Listen()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(session.AgentIDKey, "agent-head")
		r.Header.Set(session.RequestAtProxyHeader, fmt.Sprintf("%d", time.Now().UnixMilli()))
		r.Header.Set(session.TransactionIDHeader, "txn-head")
		w = metrics.CountHTTP(w, r, metrics.PathHTTPGRPC, metrics.OpenMeter(metrics.PathHTTPGRPC, "", ""), time.Now())
		w = util.NewResponseWriter(w, nil)
		headerRewriteMiddleware(policy, proxy).ServeHTTP(w, r)
	})}
	served := make(chan struct{})
	go func() { defer close(served); _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close(); <-served }()
	client := &http.Client{Transport: &http.Transport{DialContext: ln.DialContext}}
	defer client.CloseIdleConnections()

	go func() {
		synctest.Wait() // ServeHTTP registered the transaction and waits
		h := map[string]*pb.HeaderValueList{"Content-Type": {HeaderValues: []string{"text/event-stream"}}}
		chunking.SetChunkHeaders(h, 0, false)
		_ = proxy.fanoutResponse(&testBrokerMessage{raw: &pb.HTTPProxyResponse{
			Response:   &pb.HTTPResponse{TransactionId: "txn-head", StatusCode: 200, Headers: h},
			Routing:    &pb.RoutingInfo{AgentId: "agent-head"},
			Timestamps: &pb.Timestamps{},
		}}, time.Now())
	}()

	ctx, cancel := stalltest.WithTimeout(context.Background(), 5*time.Second) // only a hang bound
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://relay/", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("no head before the body: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("X-Policy") != "on" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
}
