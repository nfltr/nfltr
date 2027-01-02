// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"log/slog"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/chunking"
)

// TestProcessStreamFullSlotsDoNotHoldTheReceiveLoop guards the HTTP
// tunnel's sibling of the stuck-client rule: with every handler slot taken,
// the receive loop refuses the next request at once and keeps reading, so
// the frames that free a slot (a cancel here; an ack for a streamed
// response) still arrive.
func TestProcessStreamFullSlotsDoNotHoldTheReceiveLoop(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		backend := memHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/slow" {
				<-r.Context().Done() // holds its slot until cancelled
				return
			}
			_, _ = w.Write([]byte("fast"))
		}))
		routes, err := parseRoutes([]Route{{Backend: "http://backend"}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		stream := &blockingStream{ctx: ctx, requests: make(chan *pb.HTTPProxyRequest, 8), sent: make(chan *pb.HTTPProxyResponse, 64)}
		done := make(chan error, 1)
		go func() {
			done <- processStream(ctx, stream, "agent", routes, Config{RequestTimeout: 60, Concurrency: 1}, backend.client(Config{RequestTimeout: 60, Concurrency: 1}), slog.New(slog.DiscardHandler), nil, nil, nil)
		}()
		defer func() { cancel(); <-done }()

		slow := newTestProxyRequest(http.MethodGet, "/slow")
		slow.Request.TransactionId = "slow"
		fast := newTestProxyRequest(http.MethodGet, "/fast")
		fast.Request.TransactionId = "fast"
		status := func() int32 { // of fast, sent now
			stream.requests <- fast
			for {
				select {
				case m := <-stream.sent:
					if m.GetResponse().GetTransactionId() == "fast" {
						return m.GetResponse().GetStatusCode()
					}
				case <-bubbleAfter(5 * time.Second): // well within the request timeout
					t.Fatal("no answer beside a full slot: the receive loop waits for the slot")
				}
			}
		}
		stream.requests <- slow // takes the one slot
		synctest.Wait()
		if got := status(); got != http.StatusTooManyRequests {
			t.Fatalf("a request past the last slot: %d, want 429", got)
		}
		stream.requests <- chunking.CancelRequest("agent", "slow")
		synctest.Wait()
		if got := status(); got != http.StatusOK {
			t.Fatalf("after the slot is free: %d, want 200", got)
		}
	})
}
