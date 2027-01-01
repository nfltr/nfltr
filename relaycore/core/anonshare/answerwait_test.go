// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// answerLate is how late a starved relay answers a QUIC carrier request
// in these tests (past quicDialBound, well inside Abandon).
const answerLate = quicDialBound + 2*time.Second

// TestFirstByteAnswerLate: a relay whose QUIC carrier answers come late
// (UDP passes, its QUIC side starved) gets the share's first frame no
// later than quicDialBound past a relay with UDP blocked.
func TestFirstByteAnswerLate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		first := func(qr *quicRelay) time.Duration {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			t0 := time.Now()
			pairOverHTTP(t, qr.cl) // the handshake's frames both ways
			_ = ctx
			return time.Since(t0)
		}
		blocked := first(newQUICRelay(t, false))
		late := newQUICRelay(t, true)
		late.slowQUIC.Store(int64(answerLate))
		got := first(late)
		t.Logf("first frame: %v with UDP blocked, %v with QUIC answers %v late", blocked.Round(time.Millisecond), got.Round(time.Millisecond), answerLate)
		if got > blocked+quicDialBound {
			t.Errorf("first frame after %v with late QUIC answers, %v with UDP blocked: the late answer delays it past quicDialBound", got.Round(time.Millisecond), blocked.Round(time.Millisecond))
		}
	})
}
