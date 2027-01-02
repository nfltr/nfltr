// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestParseRoutes_Empty(t *testing.T) {
	rm := parseRoutes("http://localhost:8080")
	if len(rm) != 1 {
		t.Fatalf("expected 1 route (default), got %d", len(rm))
	}
	if rm[""] == nil {
		t.Fatal("expected default route")
	}
	if rm[""].String() != "http://localhost:8080" {
		t.Fatalf("default route: got %q, want %q", rm[""].String(), "http://localhost:8080")
	}
}

func TestParseRoutes_SingleRoute(t *testing.T) {
	rm := parseRoutes("http://localhost:8080,fossil=http://localhost:9090")
	if len(rm) != 2 {
		t.Fatalf("expected 2 routes, got %d", len(rm))
	}
	if rm["fossil"] == nil {
		t.Fatal("expected 'fossil' route")
	}
	if rm["fossil"].String() != "http://localhost:9090" {
		t.Fatalf("fossil route: got %q", rm["fossil"].String())
	}
}

func TestParseRoutes_MultipleRoutes(t *testing.T) {
	rm := parseRoutes("http://default:80,fossil=http://localhost:8080,gitea=http://localhost:3000,portainer=http://localhost:9000")
	if len(rm) != 4 { // 3 explicit + 1 default
		t.Fatalf("expected 4 routes, got %d", len(rm))
	}
	for _, name := range []string{"fossil", "gitea", "portainer"} {
		if rm[name] == nil {
			t.Errorf("missing route %q", name)
		}
	}
}

func TestParseRoutes_SkipsInvalid(t *testing.T) {
	rm := parseRoutes("http://default:80,good=http://localhost:1234,bad-no-equals")
	if rm["good"] == nil {
		t.Fatal("expected 'good' route")
	}
	if len(rm) != 2 { // good + default
		t.Fatalf("expected 2 routes, got %d", len(rm))
	}
}

func TestParseRoutes_TrimSpaces(t *testing.T) {
	rm := parseRoutes("http://default:80 ,  fossil = http://localhost:8080 , gitea = http://localhost:3000 ")
	if rm["fossil"] == nil {
		t.Fatal("expected 'fossil' route")
	}
	if rm["gitea"] == nil {
		t.Fatal("expected 'gitea' route")
	}
}

func TestParseRoutes_LeadingSlash(t *testing.T) {
	rm := parseRoutes("/svc1=http://backend-1:8060,/svc2=http://backend-2:8060")
	if len(rm) != 2 {
		t.Fatalf("expected 2 routes, got %d", len(rm))
	}
	if rm["svc1"] == nil {
		t.Fatal("expected 'svc1' route (leading slash stripped)")
	}
	if rm["svc2"] == nil {
		t.Fatal("expected 'svc2' route (leading slash stripped)")
	}
}

func TestRetryLoop_RetryableThenSuccess(t *testing.T) {
	ctx := t.Context()

	attempts := 0
	err := retryLoop(ctx, 1*time.Millisecond, func(ctx context.Context) error {
		attempts++
		if attempts < 3 {
			return status.Error(codes.Canceled, "transient stream cancel")
		}
		return nil
	})

	if err != nil {
		t.Fatalf("retryLoop returned unexpected error: %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
}

func TestRetryLoop_NonRetryableStopsImmediately(t *testing.T) {
	ctx := t.Context()

	nonRetryable := status.Error(codes.PermissionDenied, "forbidden")
	attempts := 0
	err := retryLoop(ctx, 1*time.Millisecond, func(ctx context.Context) error {
		attempts++
		return nonRetryable
	})

	if got := status.Code(err); got != codes.PermissionDenied {
		t.Fatalf("retryLoop error code = %v, want %v", got, codes.PermissionDenied)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
}

func TestRetryLoop_LogsAttemptCounter(t *testing.T) {
	ctx := t.Context()

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	callCount := 0
	err := retryLoop(ctx, 1*time.Millisecond, func(ctx context.Context) error {
		callCount++
		if callCount < 3 {
			return status.Error(codes.Unavailable, "transient error")
		}
		return nil
	})

	if err != nil {
		t.Fatalf("retryLoop returned unexpected error: %v", err)
	}
	if callCount != 3 {
		t.Fatalf("expected 3 calls, got %d", callCount)
	}

	output := buf.String()
	if !strings.Contains(output, "attempt 1") {
		t.Errorf("expected 'attempt 1' in log output, got: %s", output)
	}
	if !strings.Contains(output, "attempt 2") {
		t.Errorf("expected 'attempt 2' in log output, got: %s", output)
	}
}

func TestRetryLoop_ResetsBackoffAfterStableConnection(t *testing.T) {
	ctx := t.Context()

	origStableAfter := cliutil.RetryLoopStableConnectionAfter
	cliutil.RetryLoopStableConnectionAfter = time.Millisecond
	defer func() { cliutil.RetryLoopStableConnectionAfter = origStableAfter }()

	t.Setenv("NFLTR_RETRY_MAX_BACKOFF", "8ns")

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	callCount := 0
	err := retryLoop(ctx, time.Nanosecond, func(ctx context.Context) error {
		callCount++
		switch callCount {
		case 1, 2, 3, 4:
			return status.Error(codes.Unavailable, "rapid dial failure")
		case 5:
			time.Sleep(2 * time.Millisecond)
			return status.Error(codes.Unavailable, "stable stream eof")
		default:
			return nil
		}
	})

	if err != nil {
		t.Fatalf("retryLoop returned unexpected error: %v", err)
	}
	output := buf.String()
	if !strings.Contains(output, "attempt 4") {
		t.Fatalf("expected rapid failures to increase attempt counter, got:\n%s", output)
	}
	var stableLine string
	for line := range strings.SplitSeq(output, "\n") {
		if strings.Contains(line, "stable stream eof") {
			stableLine = line
			break
		}
	}
	if stableLine == "" {
		t.Fatalf("expected stable stream failure log, got:\n%s", output)
	}
	if !strings.Contains(stableLine, "attempt 1") {
		t.Fatalf("expected stable stream failure to reset attempt counter, got line:\n%s", stableLine)
	}
	if !strings.Contains(stableLine, "next retry in 1ns") {
		t.Fatalf("expected stable stream failure to retry at base delay, got line:\n%s", stableLine)
	}
}

// TestGrpcKeepalive_EnvOverridesDefaults pins the env-driven path:
// NFLTR_KEEPALIVE_TIME / NFLTR_KEEPALIVE_TIMEOUT in the shell should
// override the rpcclient defaults for share/http/serve/wg commands
// without a per-command flag.
// TestGrpcKeepalive_NoEnv_UsesDefaults asserts the legacy behavior:
// no env vars => rpcclient defaults unchanged.
