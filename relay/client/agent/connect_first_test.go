// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestFirstConnectionIsTriedAgain: Connect's first stream that ends before
// the relay accepted it, because the connection broke or the relay asks for
// another, is opened again, paced, Config.Retries times at most and not past
// the caller's end; a refusal is Connect's error at once.
func TestFirstConnectionIsTriedAgain(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		code    codes.Code
		refused int32 // the first streams refused with it
		retries int
		stop    time.Duration
		dials   int32
		ok      bool
	}{
		"cut twice":       {codes.Unavailable, 2, 5, 0, 3, true},
		"retries spent":   {codes.Unavailable, 9, 3, 0, 3, false},
		"caller's end":    {codes.Unavailable, 1 << 20, 1 << 30, 10 * time.Second, 0, false},
		"over a limit":    {codes.ResourceExhausted, 1, 5, 0, 1, false},
		"not let in":      {codes.PermissionDenied, 1, 5, 0, 1, false},
		"another's name":  {codes.AlreadyExists, 1, 5, 0, 1, false},
		"unfamiliar word": {codes.Unknown, 1, 5, 0, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				held := make(chan struct{}) // an accepted stream stays up
				defer close(held)
				s := &scriptedRelay{next: func() error { <-held; return nil }, admit: func(n int32) error {
					if n <= c.refused {
						return status.Error(c.code, "no stream")
					}
					return nil
				}}
				n := &relayNet{}
				t.Cleanup(startMemRelay(n, s))
				ctx, cancel := context.WithCancel(context.Background())
				if c.stop > 0 {
					ctx, cancel = context.WithTimeout(context.Background(), c.stop)
				}
				defer cancel()
				a := newMemAgent(n, Config{AgentID: "first", Retries: c.retries, Logger: slog.New(slog.DiscardHandler)})
				t0 := time.Now()
				err := a.Connect(ctx)
				took := time.Since(t0)
				if (err == nil) != c.ok || err != nil && status.Code(err) != c.code {
					t.Errorf("Connect: %v, want connected %v, else code %v", err, c.ok, c.code)
				}
				synctest.Wait() // the relay counts a stream it took after its answer
				d := s.dials.Load()
				if c.dials > 0 && d != c.dials || d > 60 {
					t.Errorf("%d streams, want %d, and 60 at most (paced)", d, c.dials)
				}
				if c.stop > 0 && took != c.stop || c.stop == 0 && took > time.Duration(d)*time.Second {
					t.Errorf("Connect returned after %v", took)
				}
				cancel()
				<-a.Done()
			})
		})
	}
}
