// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/machinecred"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func quietLoop(t *testing.T) {
	t.Helper()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
}

// The reconnect rule (docs/spec/failure-model.md): a long-lived connection
// loop redials on every error except the closed fatal list.
func TestRetryLoopRedialsOnAnUnknownError(t *testing.T) {
	quietLoop(t)
	for _, unknown := range []error{
		errors.New("something new"),
		fmt.Errorf("rpcclient: no frame from the relay for 1m0s: connection lost"),
		status.Error(codes.Unknown, "boom"),
		status.Error(codes.NotFound, "no such thing"),
		fmt.Errorf("wrapped: %w", errors.New("opaque")),
	} {
		calls := 0
		err := RetryLoop(context.Background(), time.Millisecond, func(context.Context) error {
			if calls++; calls < 3 {
				return unknown
			}
			return nil
		})
		if err != nil || calls != 3 {
			t.Errorf("%v: err=%v calls=%d; want a redial until success", unknown, err, calls)
		}
	}
}

func TestRetryLoopExitsOnEachFatalClassWithAnActionableMessage(t *testing.T) {
	quietLoop(t)
	cases := []struct {
		name    string
		err     error
		class   FatalClass
		mention string
	}{
		{"unauthenticated", status.Error(codes.Unauthenticated, "bad key"), FatalAuth, "nfltr login"},
		{"permission denied", fmt.Errorf("recv error: %w", status.Error(codes.PermissionDenied, "nope")), FatalAuth, "nfltr login"},
		{"generation too old", status.Error(codes.FailedPrecondition, agentwire.ClientGenerationTooOld), FatalVersion, "nfltr update"},
		{"relay too old", status.Error(codes.FailedPrecondition, agentwire.RelayTooOld), FatalVersion, "update the relay"},
		{"invalid argument", status.Error(codes.InvalidArgument, "bad label"), FatalConfig, "configuration"},
		{"typed config", InvalidConfig(errors.New("--max-agents is required")), FatalConfig, "--max-agents"},
		{"typed, wrapped", fmt.Errorf("node: %w", Fatal(FatalAuth, errors.New("x"))), FatalAuth, "nfltr login"},
	}
	for _, c := range cases {
		calls := 0
		err := RetryLoop(context.Background(), time.Millisecond, func(context.Context) error {
			calls++
			return c.err
		})
		if calls != 1 {
			t.Errorf("%s: fn ran %d times; a fatal error must not redial", c.name, calls)
		}
		got, ok := FatalClassOf(err)
		if err == nil || !ok || got != c.class || !strings.Contains(err.Error(), c.mention) {
			t.Errorf("%s: err=%v class=%v; want class %v with %q in the message", c.name, err, got, c.class, c.mention)
		}
	}
}

func TestRetryLoopSessionReplacedIsFatal(t *testing.T) {
	quietLoop(t)
	err := RetryLoop(context.Background(), time.Millisecond, func(context.Context) error {
		return status.Error(codes.FailedPrecondition, "session was replaced by a newer connection")
	})
	if got, ok := FatalClassOf(err); !ok || got != FatalReplaced || !strings.Contains(err.Error(), "one") {
		t.Fatalf("err=%v class=%v", err, got)
	}
}

func TestRetryLoopContextCancelExitsCleanly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		quietLoop(t)
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		err := RetryLoop(ctx, time.Hour, func(context.Context) error {
			calls++
			cancel()
			return errors.New("connection lost")
		})
		if !errors.Is(err, context.Canceled) || calls != 1 {
			t.Fatalf("err=%v calls=%d; want context.Canceled after one call", err, calls)
		}
		if _, fatal := FatalClassOf(err); fatal {
			t.Fatalf("a cancelled process is not a fatal connection error: %v", err)
		}
		// Cancelled while waiting to redial.
		ctx, cancel = context.WithCancel(context.Background())
		go func() { time.Sleep(30 * time.Millisecond); cancel() }()
		err = RetryLoop(ctx, time.Hour, func(context.Context) error { return errors.New("x") })
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err=%v; want context.Canceled from the backoff wait", err)
		}
	})
}

// A down relay costs one dial per backoff step, never a spin.
func TestRetryLoopDoesNotSpinWhileTheRelayIsDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		quietLoop(t)
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancel()
		calls := 0
		_ = RetryLoop(ctx, 5*time.Second, func(context.Context) error { calls++; return errors.New("connection refused") })
		if calls > 6 {
			t.Fatalf("%d dials in 600ms; the jittered fast schedule allows a handful", calls)
		}
	})
}

// A refused machine's error names its way out (machinecred's refusal,
// with the relay in use's sign-in command): the auth class adds no second
// command (nfltr up used to name two).
func TestFatalAuthOfARefusedMachineIsTheRefusal(t *testing.T) {
	refusal := fmt.Errorf("%w: sign in again: nfltr login --relay relay.lan:443", machinecred.ErrRefused)
	if got := Fatal(FatalAuth, refusal).Error(); got != refusal.Error() {
		t.Fatalf("fatal auth of a refusal: %q, want %q", got, refusal)
	}
	if got := Fatal(FatalAuth, errors.New("denied")).Error(); !strings.Contains(got, "nfltr login") {
		t.Fatalf("another auth error lost its hint: %q", got)
	}
}

// The version refusals' whole messages: which side to
// update, and no word "generation".
func TestVersionRefusalsInPlainWords(t *testing.T) {
	for in, want := range map[error]string{
		status.Error(codes.FailedPrecondition, agentwire.ClientGenerationTooOld): "this nfltr is too old for the service: nfltr update",
		status.Error(codes.FailedPrecondition, agentwire.RelayTooOld):            "the relay is too old for this nfltr: update the relay (a relay you run: install the release matching this nfltr)",
	} {
		err := AsFatal(in)
		if err == nil || err.Error() != want {
			t.Errorf("%v: %v, want %q", in, err, want)
		}
	}
}
