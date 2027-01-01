// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"google.golang.org/grpc/metadata"
)

// hostileHTTPStream is a ConnectHTTP stream whose relay sends what the
// test queues and records the transactions the agent answered.
type hostileHTTPStream struct {
	ctx      context.Context
	requests chan *pb.HTTPProxyRequest
	mu       sync.Mutex
	answered map[string]int32
	headers  map[string]map[string]*pb.HeaderValueList
}

func (s *hostileHTTPStream) Recv() (*pb.HTTPProxyRequest, error) {
	select {
	case req := <-s.requests:
		return req, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (s *hostileHTTPStream) Send(msg *pb.HTTPProxyResponse) error {
	if r := msg.GetResponse(); r.GetStatusCode() != 0 {
		s.mu.Lock()
		s.answered[r.GetTransactionId()] = r.GetStatusCode()
		if s.headers == nil {
			s.headers = map[string]map[string]*pb.HeaderValueList{}
		}
		s.headers[r.GetTransactionId()] = r.GetHeaders()
		s.mu.Unlock()
	}
	return nil
}

func (s *hostileHTTPStream) status(txn string) int32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.answered[txn]
}

func (s *hostileHTTPStream) header(txn, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if vs := s.headers[txn][name].GetHeaderValues(); len(vs) > 0 {
		return vs[0]
	}
	return ""
}

func (s *hostileHTTPStream) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.answered)
}

func (s *hostileHTTPStream) CloseSend() error             { return nil }
func (s *hostileHTTPStream) Header() (metadata.MD, error) { return nil, nil }
func (s *hostileHTTPStream) Trailer() metadata.MD         { return nil }
func (s *hostileHTTPStream) Context() context.Context     { return s.ctx }
func (s *hostileHTTPStream) SendMsg(any) error            { return nil }
func (s *hostileHTTPStream) RecvMsg(any) error            { return nil }

// TestHostileStalledUploadsStarveTheAgentsRequests: 20 uploads whose bodies
// stop coming must not keep another visitor's request (and 2,000 more,
// 64 KiB each) unanswered for an hour.
func TestHostileStalledUploadsStarveTheAgentsRequests(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		backend := memHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			_, _ = io.WriteString(w, "ok")
		}))
		routes, err := parseRoutes([]Route{{Backend: "http://backend"}})
		if err != nil {
			t.Fatal(err)
		}
		cfg := Config{HeartbeatRecvThreshold: -1}
		applyDefaults(&cfg)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stream := &hostileHTTPStream{ctx: ctx, requests: make(chan *pb.HTTPProxyRequest), answered: map[string]int32{}}
		done := make(chan error, 1)
		go func() {
			done <- processStream(ctx, stream, "agent", routes, cfg, backend.client(cfg), slog.New(slog.DiscardHandler), nil, nil, nil)
		}()

		// the hostile visitor: Concurrency uploads, each its first chunk only
		for i := range cfg.Concurrency {
			stream.requests <- uploadChunkRequest(fmt.Sprintf("stalled-%d", i), 0, false, "a")
		}
		synctest.Wait()

		// another visitor's plain request
		victim := newTestProxyRequest(http.MethodGet, "/ok")
		victim.Request.TransactionId = "victim"
		stream.requests <- victim
		// and many more, each with a payload the agent holds while it waits
		const more, payload = 2000, 64 << 10
		for i := range more {
			r := newTestProxyRequest(http.MethodPost, "/ok")
			r.Request.TransactionId = fmt.Sprintf("waiting-%d", i)
			r.Request.Payload = make([]byte, payload)
			stream.requests <- r
		}
		const waited = time.Hour
		bubbleSleep(waited)
		synctest.Wait()
		if got := stream.status("victim"); got == 0 {
			t.Errorf("%d uploads that never end hold every slot (Concurrency %d): another visitor's request has no answer after %v; %d of %d later requests answered, the rest wait holding %d MiB and a goroutine each",
				cfg.Concurrency, cfg.Concurrency, waited, stream.count(), more+1, (more*payload)>>20)
		}
		later := newTestProxyRequest(http.MethodGet, "/ok")
		later.Request.TransactionId = "later"
		stream.requests <- later
		synctest.Wait()
		if got := stream.status("later"); got != http.StatusOK {
			t.Errorf("a request %v after the uploads stopped coming: %d, want 200: they still hold their slots", waited, got)
		}
		cancel()
		<-done
		bubbleSleep(5 * time.Second) // the backend's connections end (net/http's close wait)
	})
}

// TestHostileSlowReadersHoldRewrittenBodies: a text response (HTML, CSS,
// JavaScript, JSON, XML) is read whole to rewrite its URLs before its first
// chunk goes out, then sent four chunks ahead of the relay's acks. Visitors
// that ask for a large one and read slowly must not make the agent hold them
// all: past the budget (rewriteBudget) a body goes on as it comes. Here
// 20 x 16 MiB.
func TestHostileSlowReadersHoldRewrittenBodies(t *testing.T) {
	//serial: measures the process's heap
	synctest.Test(t, func(t *testing.T) {
		const size = 16 << 20
		block := make([]byte, 64<<10)
		for i := range block {
			block[i] = 'a'
		}
		backend := memHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(size)) // a body with a length: one without is streamed, never buffered
			for n := 0; n < size; n += len(block) {
				if _, err := w.Write(block); err != nil {
					return
				}
			}
		}))
		routes, err := parseRoutes([]Route{{Backend: "http://backend"}})
		if err != nil {
			t.Fatal(err)
		}
		cfg := Config{HeartbeatRecvThreshold: -1}
		applyDefaults(&cfg)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stream := &hostileHTTPStream{ctx: ctx, requests: make(chan *pb.HTTPProxyRequest), answered: map[string]int32{}}
		done := make(chan error, 1)
		before := heapHeld()
		go func() {
			done <- processStream(ctx, stream, "agent", routes, cfg, backend.client(cfg), slog.New(slog.DiscardHandler), nil, nil, nil)
		}()
		for i := range cfg.Concurrency {
			r := newTestProxyRequest(http.MethodGet, "/big.json")
			r.Request.TransactionId = fmt.Sprintf("slow-%d", i)
			stream.requests <- r
		}
		// the relay acks nothing: its visitor reads nothing
		const waited = ackStallTimeout - time.Minute // past the bound they are given up, and hold nothing
		bubbleSleep(waited)
		synctest.Wait()
		held := int64(heapHeld()) - int64(before)
		const limit = 64 << 20
		if held > limit {
			t.Errorf("%d requests for a %d MiB JSON body whose visitor reads nothing: the agent holds %d MiB %v later (want under %d MiB: a few chunks each)",
				cfg.Concurrency, size>>20, held>>20, waited, limit>>20)
		}
		cancel()
		<-done
		bubbleSleep(5 * time.Second) // the backend's connections end (net/http's close wait)
	})
}
