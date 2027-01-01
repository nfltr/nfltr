// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/connend"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// An account whose prepaid balance is exhausted is refused typed: the
// loop prints the actionable line once per outage and keeps redialing on
// its bounded backoff (never the bad-key stop), so `nfltr up` comes back
// by itself after a top-up.
func TestRetryLoopKeepsRedialingOnBalanceExhausted(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	st, err := status.New(codes.FailedPrecondition, "balance exhausted: top up on the dashboard to continue").
		WithDetails(&errdetails.ErrorInfo{Reason: relayv1.ErrorReason_ERROR_REASON_BALANCE_EXHAUSTED.String(), Domain: "relay.nfltr.xyz"})
	if err != nil {
		t.Fatal(err)
	}
	if _, fatal := FatalClassOf(st.Err()); fatal {
		t.Fatal("a balance refusal is fatal")
	}
	calls := 0
	err = RetryLoop(context.Background(), 10*time.Millisecond, func(context.Context) error {
		if calls++; calls <= 3 {
			return st.Err() // suspended
		}
		return nil // topped up
	})
	if err != nil || calls != 4 {
		t.Fatalf("RetryLoop = %v after %d calls, want it back after the top-up", err, calls)
	}
	if n := strings.Count(logs.String(), connend.BalanceExhaustedHint); n != 1 {
		t.Fatalf("the hint printed %d times, want once per outage:\n%s", n, logs.String())
	}
}
