// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
)

// An agent that takes a session and never answers it holds its visitor for
// answerTimeout, not for as long as both stay connected: the visitor is told,
// the agent's session ends, and what the open held is released.
func TestChainSilentAgentTimesOut(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		visitor, hopIn := chainPair(t)
		out, agent := chainPair(t)
		released := make(chan struct{})
		began := time.Now()
		go Forward(slog.New(slog.DiscardHandler), chainReplica, hopIn, func(context.Context) (peerlink.Session, func(), error) {
			return out, func() { close(released) }, nil
		})
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		err := visitor.Answered(ctx)
		var ab *link.Abort
		if !errors.As(err, &ab) || ab.Code != link.CodeTimeout {
			t.Errorf("after %v: %v, want the relay's timeout", time.Since(began), err)
		}
		if d := time.Since(began); d < 45*time.Second || d > 2*time.Minute {
			t.Errorf("answered after %v", d)
		}
		if ab != nil {
			<-released
			<-agent.Done()
		}
	})
}
