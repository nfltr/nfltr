// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"log/slog"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/nfltr/nfltr/relaycore/core/session/sessiontest/fake"
)

// TestReplacedSessionsRunForTheStatedDrain (spec/ReplacedDrain.tla
// WithinCapKept, Bounded, OldPair): the sessions open on a connection that
// another process replaced run on for the 30 s its agent may take to be
// told to stop, then for the drain it stated, 10 minutes of it at most, and
// the relay answers with that. An agent that states none gets no answer and
// the 30 s. Once the last session ends, so does the connection.
func TestReplacedSessionsRunForTheStatedDrain(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		states string        // DrainForHeader; "": none
		ends   time.Duration // the session ends by itself, after the takeover; 0: never
		want   time.Duration // how long the connection stays
		answer time.Duration // 0: none
	}{
		"none stated":     {"", 0, 30 * time.Second, 0},
		"2 minutes":       {"120000", 0, 150 * time.Second, 150 * time.Second},
		"past the bound":  {"3600000", 0, 630 * time.Second, 630 * time.Second},
		"past any number": {"99999999999999999999", 0, 30 * time.Second, 0},
		"negative":        {"-120000", 0, 30 * time.Second, 0},
		"it ends itself":  {"120000", 40 * time.Second, 40 * time.Second, 150 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var taken atomic.Bool // another process holds the agent's record
				d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
				d.ConfigureRenew(time.Second, func(string, directory.Session) error {
					if taken.Load() {
						return directory.ErrSuperseded
					}
					return nil
				}, nil)
				ctx := makeGRPCContext("rolls")
				if tc.states != "" {
					md, _ := metadata.FromIncomingContext(ctx)
					ctx = metadata.NewIncomingContext(ctx, metadata.Join(md, metadata.Pairs(dataplane.DrainForHeader, tc.states)))
				}
				st := &fake.EndableStream{End: make(chan struct{}), Ctx: ctx}
				defer close(st.End)
				done := make(chan error, 1)
				go func() { done <- d.RegisterStream("rolls", st, directory.Session{}, nil) }()
				synctest.Wait()
				as := d.agentStream("rolls")
				if as == nil || !as.addSession("s1", newTCPSession()) {
					t.Fatal("the agent took no session")
				}
				var answer []string
				if tc.answer > 0 {
					answer = []string{strconv.FormatInt(tc.answer.Milliseconds(), 10)}
				}
				if got := st.SentHeader().Get(dataplane.DrainForHeader); len(got) != len(answer) || len(got) > 0 && got[0] != answer[0] {
					t.Errorf("the relay answered it keeps them %v ms, want %v", got, answer)
				}
				taken.Store(true)
				at := time.Now()
				if tc.ends > 0 {
					time.AfterFunc(tc.ends, func() { as.removeSession("s1") })
				}
				select {
				case err := <-done:
					if status.Code(err) != status.Code(errReplacedSessionStatus) {
						t.Errorf("the connection ended with %v", err)
					}
				case <-time.After(time.Hour):
					t.Fatal("the replaced connection was still here after an hour")
				}
				if d := time.Since(at); d < tc.want || d > tc.want+2*time.Second { // a renewal and a check
					t.Errorf("the relay kept the replaced connection %s, want %s", d, tc.want)
				}
			})
		})
	}
}
