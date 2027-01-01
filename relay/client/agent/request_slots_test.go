// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/chunking"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/grpc/metadata"
)

// One visitor runs three quarters of the slots, all of them the rest; one
// more is refused at once with what to raise, and a slot given back is free.
func TestRequestSlots(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		r := newRequestSlots(4, slog.New(slog.NewTextHandler(&log, nil)))
		var a []func()
		for i := range 5 {
			done, refusal := r.admit("a")
			if (done != nil) != (i < 3) {
				t.Fatalf("a's request %d: refused %q", i, refusal)
			}
			if done == nil {
				if !strings.Contains(refusal, "3 at once from each") || !strings.Contains(refusal, "raise CONCURRENCY (now 4)") {
					t.Errorf("a visitor over its limit is told %q", refusal)
				}
				continue
			}
			a = append(a, done)
		}
		b, _ := r.admit("b")
		if b == nil {
			t.Fatal("another visitor's request is refused for a's")
		}
		for _, source := range []string{"b", ""} {
			if done, refusal := r.admit(source); done != nil || !strings.Contains(refusal, "4 at once in all") || !strings.Contains(refusal, "raise CONCURRENCY (now 4)") {
				t.Errorf("a fifth request on four slots, of %q: %q", source, refusal)
			}
		}
		if n := strings.Count(log.String(), "\n"); n != 1 || !strings.Contains(log.String(), "CONCURRENCY") || !strings.Contains(log.String(), "address=a") {
			t.Errorf("four refusals at once log %d lines, want 1 that names the address and the fix:\n%s", n, &log)
		}
		bubbleSleep(refusalLogEvery)
		_, _ = r.admit("b")
		if !strings.Contains(log.String(), "refused=4") {
			t.Errorf("the next line does not count the refusals since the last:\n%s", &log)
		}
		for _, done := range append(a, b) {
			done()
		}
		if r.running != 0 || len(r.bySource) != 0 {
			t.Fatalf("left: %d running, %v", r.running, r.bySource)
		}
		for range 4 { // no visitor named: only the limit of all
			if done, refusal := r.admit(""); done == nil {
				t.Fatal(refusal)
			}
		}
	})
}

// slotsRig is processStream before a backend that reads each body and
// answers its length.
func slotsRig(t *testing.T) (*hostileHTTPStream, func()) {
	t.Helper()
	backend := memHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			w.Header().Set("Content-Length", strconv.Itoa(8*chunking.MaxPayload))
			_, _ = w.Write(make([]byte, 8*chunking.MaxPayload))
			return
		}
		n, _ := io.Copy(io.Discard, r.Body)
		w.WriteHeader(200 + int(n))
	}))
	routes, err := parseRoutes([]Route{{Backend: "http://backend"}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{HeartbeatRecvThreshold: -1}
	applyDefaults(&cfg)
	ctx, cancel := context.WithCancel(context.Background())
	stream := &hostileHTTPStream{ctx: ctx, requests: make(chan *pb.HTTPProxyRequest), answered: map[string]int32{}}
	done := make(chan error, 1)
	go func() {
		done <- processStream(ctx, stream, "agent", routes, cfg, backend.client(cfg), slog.New(slog.DiscardHandler), nil, nil, nil)
	}()
	return stream, func() {
		cancel()
		<-done
		bubbleSleep(5 * time.Second) // the backend's connections end (net/http's close wait)
	}
}

func from(r *pb.HTTPProxyRequest, visitor string) *pb.HTTPProxyRequest {
	r.Request.Headers["X-Forwarded-For"] = &pb.HeaderValueList{HeaderValues: []string{visitor}}
	return r
}

// One visitor's stalled uploads leave slots for another's requests at once,
// and end at the body's bound with a 408.
func TestStalledUploadsOfOneVisitorLeaveSlots(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		stream, end := slotsRig(t)
		defer end()
		for i := range 40 {
			stream.requests <- from(uploadChunkRequest(fmt.Sprintf("stalled-%d", i), 0, false, "a"), "192.0.2.1")
		}
		get := newTestProxyRequest(http.MethodGet, "/ok")
		get.Request.TransactionId = "other"
		stream.requests <- from(get, "192.0.2.2")
		synctest.Wait()
		if got := stream.status("other"); got != http.StatusOK {
			t.Fatalf("another visitor's request: %d at once, want 200", got)
		}
		limit := newRequestSlots(20, nil).ofSource
		for i := range 40 { // one over its visitor's limit is not queued
			want := int32(0)
			if i >= limit {
				want = http.StatusTooManyRequests
			}
			if got := stream.status(fmt.Sprintf("stalled-%d", i)); got != want {
				t.Fatalf("upload %d of 40, %d allowed: %d at once, want %d", i, limit, got, want)
			}
		}
		if got := stream.header("stalled-39", "Retry-After"); got != refusedRetryAfter {
			t.Errorf("Retry-After %q", got)
		}
		bubbleSleep(bodyStallTimeout + time.Second)
		if got := stream.status("stalled-0"); got != http.StatusRequestTimeout {
			t.Errorf("a stalled upload: %d, want 408", got)
		}
	})
}

// An upload that pauses, each time for less than the bound, is whole after
// hours; a download whose visitor pauses goes on when it reads again, and
// frees its slot when it never does.
func TestSlowTransfersKeepTheirSlots(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		stream, end := slotsRig(t)
		defer end()
		const pieces = 40
		for i := range pieces {
			stream.requests <- uploadChunkRequest("up", i, i == pieces-1, "x")
			bubbleSleep(bodyStallTimeout - time.Second)
		}
		if got := stream.status("up"); got != 200+pieces {
			t.Errorf("the slow upload: %d, want %d", got, 200+pieces)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		acks := make(chan struct{}, 1)
		go func() {
			bubbleSleep(ackStallTimeout - time.Second)
			acks <- struct{}{}
		}()
		if err := awaitAck(t.Context(), acks, chunking.ResponseWindow, false); err != nil {
			t.Errorf("an ack just inside the bound: %v", err)
		}
		start := time.Now()
		if err := awaitAck(t.Context(), acks, chunking.ResponseWindow, false); err == nil || time.Since(start) != ackStallTimeout {
			t.Errorf("an ack that never comes: %v after %v", err, time.Since(start))
		}
		go func() {
			bubbleSleep(24 * time.Hour)
			acks <- struct{}{}
		}()
		if err := awaitAck(t.Context(), acks, chunking.ResponseWindow, true); err != nil {
			t.Errorf("a switched connection's ack after a day: %v", err)
		}
	})
}

// A relay may ask for a connection of its own for every session that lost
// its direct path, up to maxFreshConns; one that ended makes room, and a
// frame that names none asks for nothing.
func TestFreshConnectionsHeld(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		md := metadata.Pairs(tcpBindHeader, testLinkToken, dataplane.AgentLinkHeader, "tcp")
		ctx, cancel := context.WithCancel(context.Background())
		ls := &linkSessions{ctx: ctx, logger: slog.New(slog.DiscardHandler), growth: &tcpStreamGrowth{}}
		fail := make(chan struct{})
		dial := RelayDialer{Data: func(ctx context.Context) (net.Conn, error) {
			select {
			case <-fail:
			case <-ctx.Done():
			}
			return nil, io.ErrClosedPipe
		}, Liveness: link.LivenessFast}
		z := newLazyLink(ctx, dial, func() (metadata.MD, error) { return md, nil }, ls, slog.New(slog.DiscardHandler))
		held := func() int {
			synctest.Wait()
			z.mu.Lock()
			defer z.mu.Unlock()
			return len(z.fresh)
		}
		ask := func(kind string) { z.control(linkDialFresh + linkFreshSuffix + kind) }
		ask(strings.Repeat("9", 1<<10))
		if n := held(); n != 0 {
			t.Fatalf("a name longer than any the relay makes: %d held", n)
		}
		for i := range maxFreshConns + 100 {
			ask(strconv.Itoa(i))
		}
		if n := held(); n != maxFreshConns {
			t.Fatalf("%d connections held, want %d", n, maxFreshConns)
		}
		close(fail) // each dial fails, once: its connection ends
		bubbleSleep(time.Minute)
		if n := held(); n != 0 {
			t.Fatalf("%d held after every one ended", n)
		}
		cancel()
		z.end()
	})
}
