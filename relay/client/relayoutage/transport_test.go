// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relayoutage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/internal/tcprig"
)

// A relay restart (deploy window) refuses connections for seconds. A request
// that never reached the relay is safe to resend whatever its method, so the
// relay client rides the outage out instead of failing the dispatch, record or
// status call. The restarting relay is a port the test holds (every dial to
// it refused), then, after two refusals, the relay that is back: never a
// port probed free, closed and listened on again, which another process may
// take in between.
func TestTransportRidesOutRefusedConnections(t *testing.T) {
	t.Parallel()
	got := make(chan string, 1)
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	t.Cleanup(back.Close)
	down := tcprig.RefusedAddr(t).String()
	var refusals atomic.Int32
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		if refusals.Load() >= 2 {
			return (&net.Dialer{}).DialContext(ctx, network, back.Listener.Addr().String())
		}
		c, err := (&net.Dialer{}).DialContext(ctx, network, down)
		if err == nil {
			_ = c.Close()
			return nil, errors.New("the held port accepted a dial")
		}
		refusals.Add(1)
		return nil, err
	}

	client := &http.Client{Transport: Transport(base)}
	ctx, cancel := stalltest.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://relay.test/api/v1/orchestration/dispatch", bytes.NewReader([]byte(`{"task_id":"t1"}`)))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed instead of riding out the outage: %v", err)
	}
	_ = resp.Body.Close()
	if body := <-got; body != `{"task_id":"t1"}` {
		t.Fatalf("relay received %q, want the full original body", body)
	}
}

// The ride-out is bounded by the caller's context: a relay that never comes
// back still fails with the dial error once the deadline passes.
func TestTransportHonoursCallerDeadline(t *testing.T) {
	t.Parallel()
	client := &http.Client{Transport: Transport(http.DefaultTransport)}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+tcprig.RefusedAddr(t).String()+"/api/v1/orchestration/tasks/t1", nil)
	start, clock := time.Now(), stalltest.Start(t)
	_, err := client.Do(req)
	if err == nil {
		t.Fatal("request to an absent relay succeeded")
	}
	if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("error = %v, want the deadline or the dial error", err)
	}
	if elapsed := time.Since(start); elapsed < 400*time.Millisecond || clock.Ran() > 3*time.Second {
		t.Fatalf("returned after %v, want about the caller deadline", elapsed)
	}
}

// Budget bounds the ride-out of a caller that sets no deadline: 2 minutes
// (faq "clients ride out the gap for up to 2 minutes"), then the dial
// error.
func TestTransportGivesUpAfterBudget(t *testing.T) {
	t.Parallel()
	if Budget != 2*time.Minute {
		t.Fatalf("Budget %v, want the documented 2 minutes", Budget)
	}
	synctest.Test(t, func(t *testing.T) {
		// The relay that never comes back: every dial refused.
		base := http.DefaultTransport.(*http.Transport).Clone()
		base.DialContext = func(_ context.Context, network, _ string) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
		}
		client := &http.Client{Transport: relayOutageTransport{base: base, budget: 300 * time.Millisecond}}
		req, _ := http.NewRequest(http.MethodGet, "http://relay.test/", nil)
		done := make(chan error, 1)
		go func() {
			resp, err := client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			done <- err
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "connection refused") {
				t.Fatalf("error = %v, want the dial error", err)
			}
		case <-ctx.Done():
			t.Fatal("still waiting 30 s into a 300 ms Budget")
		}
	})
}
