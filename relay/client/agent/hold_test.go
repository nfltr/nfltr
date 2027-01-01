// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestRelaySaysTheHolderIsGone: a session whose relayed stream was cut
// asks the relay for the process that told its instance inside the
// session's own TLS, and for no other. That it has none is the relay's
// word, not the machine's: for three seconds the client asks again, since
// a process that finishes its sessions may dial the relay again, then the
// session ends, with that reason and never as the machine's own refusal
// (relay-core spec/Takeover.tla GiveUp; mutants gone-final, gone-stalls,
// holder-unnamed, gone-as-forgotten).
func TestRelaySaysTheHolderIsGone(t *testing.T) {
	t.Parallel()
	gone := dataplane.Refusal(relayv1.ErrorReason_ERROR_REASON_INSTANCE_GONE, "gone")
	for kind, start := range map[string]func(*testing.T, *gate) *restarting{"organisation": orgRestarting, "nf1": nf1Restarting} {
		for name, back := range map[string]time.Duration{"for good": 0, "for two seconds": 2 * time.Second} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					settleAtEnd(t)
					g := &gate{}
					g.shut.Store(true)
					s := start(t, g)
					waitPath(t, s.events, PathRelayed)
					s.ping(t)
					g.answer.Store(gone)
					g.bare.Store(false)
					began := time.Now()
					s.cut()
					if back > 0 {
						pause(back)
						g.shut.Store(false)
						g.answer.Store(nil)
						s.ping(t)
						if i := s.holder(); i.IsZero() || *g.named.Load() != i || g.bare.Load() { // the control session's open names it too
							t.Fatal("the re-attach did not name the process that holds the session")
						}
						if err := s.ds.Err(); err != nil {
							t.Fatalf("the session goes on with an end's reason: %v", err)
						}
						return
					}
					<-s.ds.Done()
					if d := time.Since(began); d < holderGrace || d > holderGrace+2*time.Second {
						t.Errorf("the session ended %s after the relay lost its process, want %s and a try", d, holderGrace)
					}
					if err := s.ds.Err(); !errors.Is(err, ErrHolderGone) || errors.Is(err, ErrSessionForgotten) {
						t.Errorf("the session ended with %v, want the relay's word %v", err, ErrHolderGone)
					}
				})
			})
		}
	}
}

// TestDrainingProcessStaysInReach: a process whose agent another took over
// ends its cycle with that word whatever ended its connection first, so it
// never dials again under the agent's name; while it holds sessions it
// serves them on connections of their own, the next soon after a
// loss, until the last ended, the cycle ends or the relay refuses it
// (relay-core spec/Takeover.tla Redial, NameStaysWithNewest).
func TestDrainingProcessStaysInReach(t *testing.T) {
	t.Parallel()
	replaced := status.Error(codes.FailedPrecondition, "this session was replaced by a newer one with the same agent ID and key")
	lost := status.Error(codes.Unavailable, "the connection was lost")
	for _, tc := range []struct {
		name             string
		replaced, stops  bool
		sessions         bool
		serve            error
		want             error
		dialled, atLeast int
	}{
		{name: "a live agent's lost connection", sessions: true, want: lost},
		{name: "replaced, nothing held", replaced: true, want: replaced},
		{name: "replaced, sessions held", replaced: true, sessions: true, serve: lost, want: replaced, atLeast: 10},
		{name: "stopping, sessions held", stops: true, sessions: true, serve: lost, want: lost, atLeast: 10},
		{name: "refused for good", replaced: true, sessions: true, serve: status.Error(codes.Unauthenticated, "no"), want: replaced, dialled: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &drainHold{ds: &directServer{sessions: map[*directSession]struct{}{}}}
				if tc.sessions {
					h.ds.sessions[&directSession{}] = struct{}{}
				}
				if tc.replaced {
					h.takenOver(replaced)
				}
				var dials []time.Time
				ended := make(chan error, 1)
				go func() {
					ended <- h.tunnelEnded(t.Context(), tc.stops, lost, func(context.Context) error {
						dials = append(dials, time.Now())
						return tc.serve
					}, slog.New(slog.DiscardHandler))
				}()
				pause(12 * time.Second)
				h.end()
				if err := <-ended; !errors.Is(err, tc.want) {
					t.Errorf("the cycle ended with %v, want %v", err, tc.want)
				}
				if n := len(dials); n < tc.atLeast || tc.atLeast == 0 && n != tc.dialled {
					t.Errorf("%d connections for the held sessions, want %d (at least %d)", n, tc.dialled, tc.atLeast)
				}
				for i := 1; i < len(dials); i++ {
					if d := dials[i].Sub(dials[i-1]); d > holdRedialMax*3/2 { // with the jitter
						t.Errorf("connection %d came %s after the last, want within %s", i+1, d, holdRedialMax)
					}
				}
			})
		})
	}
}

// holder is the process that serves s now, as its server knows itself.
func (s *restarting) holder() dataplane.Instance { return s.serving().targets.services.direct.instance }
