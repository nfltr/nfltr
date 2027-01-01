// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fullRelay refuses every agent for now, as a relay whose places are taken.
type fullRelay struct {
	pb.UnimplementedDispatcherServer
	code codes.Code
}

func (r fullRelay) ConnectHTTP(grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]) error {
	return status.Error(r.code, "your network keeps its most addresses")
}

// TestRedialIsTold: why each attempt fails that the agent makes again reaches
// WithRedial, on the first connection and on a later one, and nothing does while
// the connection holds.
func TestRedialIsTold(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		n, f := &relayNet{}, &fakeRelay{connected: make(chan struct{}, 100)}
		var told atomic.Int64
		var last atomic.Pointer[string]
		a := newMemAgent(n, Config{AgentID: "x", Token: "k", Retries: 1000, RetryWait: 1, Logger: slog.New(slog.DiscardHandler)},
			WithRedial(func(err error) { s := err.Error(); last.Store(&s); told.Add(1) }))
		defer a.Close()
		wants := func(when, text string) {
			t.Helper()
			told.Store(0)
			wait := 3 * time.Minute
			if text == "" {
				wait = 10 * time.Second // the fake relay sends no heartbeat, so its connections end
			}
			pause(wait)
			switch s := last.Load(); {
			case text == "" && told.Load() != 0:
				t.Errorf("%s: told %q", when, *s)
			case text != "" && (told.Load() == 0 || !strings.Contains(*s, text)):
				t.Errorf("%s: told %d times, last %v, want %q", when, told.Load(), s, text)
			}
		}
		joins := func(when string) {
			t.Helper()
			select {
			case <-f.connected:
			case <-bubbleAfter(2 * time.Minute):
				t.Fatalf("%s: no connection", when)
			}
		}
		go func() { _ = a.Connect(t.Context()) }()
		wants("no relay at the start", "refused")
		stop := startMemRelay(n, f)
		joins("the relay came")
		wants("connected", "")
		stop()
		wants("the relay is gone", "refused")
		stop = startMemRelay(n, fullRelay{code: codes.ResourceExhausted})
		wants("the relay is back and full", "keeps its most addresses")
		stop()
		defer startMemRelay(n, f)()
		joins("there is a place again")
		wants("connected again", "")
	})
}

// TestRedialIsToldBeforeTheFirst: so does an end of the first connection before
// the relay accepted it.
func TestRedialIsToldBeforeTheFirst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		n, told := &relayNet{}, make(chan error, 100)
		defer startMemRelay(n, fullRelay{code: codes.Unavailable})()
		a := newMemAgent(n, Config{AgentID: "x", Token: "k", Retries: 1000, RetryWait: 1, Logger: slog.New(slog.DiscardHandler)},
			WithRedial(func(err error) { told <- err }))
		defer a.Close()
		go func() { _ = a.Connect(t.Context()) }()
		select {
		case err := <-told:
			if status.Code(err) != codes.Unavailable {
				t.Errorf("told %v", err)
			}
		case <-bubbleAfter(10 * time.Second):
			t.Error("told nothing")
		}
	})
}
