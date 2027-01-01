// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package httpingress

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/chunking"
	"github.com/nfltr/nfltr/relaycore/broker"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/spf13/viper"
	"google.golang.org/protobuf/proto"
)

// A hostile agent against the gRPC proxy path: the agent answers a
// visitor's request with any response frames it likes (it knows the
// transaction id: the request carried it). The dispatcher has already
// given each frame its routing and timestamps (processHTTPInput).

// agentAnswers serves one visitor request on the proxy and answers it with
// frames, as the dispatcher publishes an agent's: the handler's panic
// value ("" for none or http.ErrAbortHandler, the proxy's own cut).
func agentAnswers(t *testing.T, frames []*pb.HTTPResponse) (panicked string) {
	cfg := viper.New()
	cfg.Set("http.server.producers.cache_size", 10)
	cfg.Set("http.server.producers.cache_expiry", time.Minute)
	cfg.Set("default.request.timeout", 30*time.Second)
	b := broker.NewInMemoryMessageBroker()
	t.Cleanup(b.Close)
	_ = b.SetTopicAutoCreation("ns", true)
	standInAgent(t, b, "agent-f")
	proxy := newProxy(t.Context(), testLogger(), b, testRelayCookie, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://relay/", nil)
	r.Header.Set(session.AgentIDKey, "agent-f")
	r.Header.Set(session.RequestAtProxyHeader, fmt.Sprintf("%d", time.Now().UnixMilli()))
	r.Header.Set(session.TransactionIDHeader, "txn-f")
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if v := recover(); v != nil && v != http.ErrAbortHandler {
				panicked = fmt.Sprint(v)
			}
		}()
		proxy.ServeHTTP(httptest.NewRecorder(), r)
	}()
	for _, f := range frames {
		synctest.Wait() // the handler waits for the agent
		f.TransactionId = "txn-f"
		_ = proxy.fanoutResponse(&testBrokerMessage{raw: &pb.HTTPProxyResponse{
			Response: f, Routing: &pb.RoutingInfo{AgentId: "agent-f"}, Timestamps: &pb.Timestamps{},
		}}, time.Now())
	}
	synctest.Wait()
	cancel() // the visitor leaves
	<-done
	return panicked
}

// An agent's response with a status code net/http refuses (below 100 or
// above 999) is answered 502, as status 0 is, never passed to WriteHeader,
// which panics.
func TestHostileProxyAgentStatusCode(t *testing.T) {
	t.Parallel()
	for _, code := range []int32{1, 99, 1000, -1} {
		t.Run(fmt.Sprintf("whole/%d", code), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				if p := agentAnswers(t, []*pb.HTTPResponse{{StatusCode: code}}); p != "" {
					t.Errorf("an agent's response with status %d panics the visitor's handler: %s", code, p)
				}
			})
		})
		t.Run(fmt.Sprintf("chunked/%d", code), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				h := map[string]*pb.HeaderValueList{}
				chunking.SetChunkHeaders(h, 0, false)
				if p := agentAnswers(t, []*pb.HTTPResponse{{StatusCode: code, Headers: h}}); p != "" {
					t.Errorf("an agent's chunked response with status %d panics the visitor's handler: %s", code, p)
				}
			})
		})
	}
}

// FuzzProxyAgentResponse: up to three response frames of the agent's
// choosing for one visitor request. The handler must end (the bubble
// fails a test whose handler never does) and must not panic, but for its
// own cut of a truncated response.
func FuzzProxyAgentResponse(f *testing.F) {
	chunk := func(i int, last bool, code int32, payload string) []byte {
		h := map[string]*pb.HeaderValueList{"Content-Type": {HeaderValues: []string{"text/plain"}}}
		chunking.SetChunkHeaders(h, i, last)
		b, _ := proto.Marshal(&pb.HTTPResponse{StatusCode: code, Headers: h, Payload: []byte(payload)})
		return b
	}
	plain, _ := proto.Marshal(&pb.HTTPResponse{StatusCode: 200, Payload: []byte("ok"), Headers: map[string]*pb.HeaderValueList{"Location": {HeaderValues: []string{"/x"}}, "Content-Length": {HeaderValues: []string{"9"}}}})
	f.Add(plain, []byte{}, []byte{})
	f.Add(chunk(0, false, 200, "a"), chunk(1, false, 0, "b"), chunk(2, true, 0, "c"))
	f.Add(chunk(2, true, 0, "c"), chunk(1, false, 0, "b"), chunk(0, false, 200, "a"))
	f.Add(chunk(0, false, 101, ""), chunk(1, false, 0, "b"), chunk(-1, true, 0, "c"))
	f.Add(chunk(0, true, 204, "body"), chunk(0, true, 304, "body"), chunk(0, false, 100, ""))
	f.Fuzz(func(t *testing.T, a, b, c []byte) {
		var frames []*pb.HTTPResponse
		for _, wire := range [][]byte{a, b, c} {
			m := &pb.HTTPResponse{}
			if len(wire) > 0 && proto.Unmarshal(wire, m) == nil {
				frames = append(frames, m)
			}
		}
		synctest.Test(t, func(t *testing.T) {
			if p := agentAnswers(t, frames); p != "" {
				t.Fatalf("the agent's response panics the visitor's handler: %s", p)
			}
		})
	})
}
