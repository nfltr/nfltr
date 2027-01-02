// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package httpingress

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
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

// TestProxyFirstChunkMarkedLastEndsTheResponse: a response in chunks whose
// first one is marked last is whole: the client gets its end and its trailers at
// once, no mark of the chunks, and an upgraded connection is closed.
func TestProxyFirstChunkMarkedLastEndsTheResponse(t *testing.T) {
	t.Parallel()
	for name, status := range map[string]int32{"response": 200, "upgrade": 101} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { proxyFirstChunkMarkedLast(t, status) })
		})
	}
}

func proxyFirstChunkMarkedLast(t *testing.T, status int32) {
	const wait = 30 * time.Second
	cfg := viper.New()
	cfg.Set("http.server.producers.cache_size", 10)
	cfg.Set("http.server.producers.cache_expiry", time.Minute)
	cfg.Set("default.request.timeout", wait)
	b := broker.NewInMemoryMessageBroker()
	_ = b.SetTopicAutoCreation("ns", true)
	standInAgent(t, b, "agent-one")
	proxy := newProxy(t.Context(), testLogger(), b, testRelayCookie, cfg)
	ln := pipenet.Listen()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(session.AgentIDKey, "agent-one")
		r.Header.Set(session.RequestAtProxyHeader, fmt.Sprintf("%d", time.Now().UnixMilli()))
		r.Header.Set(session.TransactionIDHeader, "txn-one")
		proxy.ServeHTTP(w, r)
	})}
	served := make(chan struct{})
	go func() { defer close(served); _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close(); <-served }()

	conn, err := ln.DialContext(context.Background(), "tcp", "relay")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	go func() {
		synctest.Wait() // ServeHTTP registered the transaction and waits
		h := map[string]*pb.HeaderValueList{"X-App": {HeaderValues: []string{"1"}}}
		if status == http.StatusSwitchingProtocols {
			h["Connection"] = &pb.HeaderValueList{HeaderValues: []string{"Upgrade"}}
			h["Upgrade"] = &pb.HeaderValueList{HeaderValues: []string{"echo"}}
		}
		chunking.SetChunkHeaders(h, 0, true)
		_ = proxy.fanoutResponse(&testBrokerMessage{raw: &pb.HTTPProxyResponse{
			Response: &pb.HTTPResponse{
				TransactionId: "txn-one", StatusCode: status, Headers: h, Payload: []byte("whole"),
				Trailers: map[string]*pb.HeaderValueList{"X-Sum": {HeaderValues: []string{"7"}}},
			},
			Routing:    &pb.RoutingInfo{AgentId: "agent-one"},
			Timestamps: &pb.Timestamps{},
		}}, time.Now())
	}()

	began := time.Now()
	ask := "GET / HTTP/1.1\r\nHost: relay\r\n"
	if status == http.StatusSwitchingProtocols {
		ask += "Connection: Upgrade\r\nUpgrade: echo\r\n"
	}
	if _, err := io.WriteString(conn, ask+"\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * wait)) // only a hang bound
	in := bufio.NewReader(conn)
	resp, err := http.ReadResponse(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := io.Reader(resp.Body)
	if status == http.StatusSwitchingProtocols {
		body = in
	}
	got, err := io.ReadAll(body)
	if err != nil || string(got) != "whole" {
		t.Errorf("the body: %q, %v", got, err)
	}
	if d := time.Since(began); d > time.Second {
		t.Errorf("it ended after %v", d)
	}
	if resp.StatusCode != int(status) || resp.Header.Get("X-App") != "1" || resp.Header.Get(chunking.HeaderLast) != "" || resp.Header.Get(chunking.HeaderIndex) != "" {
		t.Errorf("%d %v", resp.StatusCode, resp.Header)
	}
	if status == http.StatusOK && resp.Trailer.Get("X-Sum") != "7" {
		t.Errorf("trailers %v", resp.Trailer)
	}
}
