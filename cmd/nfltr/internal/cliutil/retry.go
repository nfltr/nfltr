// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/connend"
	"github.com/nfltr/nfltr/relay/client/relayoutage"
	"github.com/nfltr/nfltr/relay/client/rpcclient"
)

// CountdownWait waits d, showing a countdown on stderr for waits of a second
// or more, e.g. "retrying in 3s… 2s… 1s…". Returns nil when the wait
// completes, or ctx.Err() if cancelled.
func CountdownWait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	remaining := int(d.Seconds())
	var tick <-chan time.Time
	if remaining > 0 {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		tick = ticker.C
		fmt.Fprintf(os.Stderr, "\r%s %ds… ", Yellow("Retrying in"), remaining)
		defer fmt.Fprint(os.Stderr, "\r\033[K") // clear line
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		case <-tick:
			if remaining--; remaining > 0 {
				fmt.Fprintf(os.Stderr, "\r%s %ds… ", Yellow("Retrying in"), remaining)
			}
		}
	}
}

// RetryWaitUsage is the --retry-wait help for commands whose value is the
// relayoutage.RedialDelay ceiling (pkg/agent Config.RetryWait).
const RetryWaitUsage = "longest wait in `seconds` between connection attempts, before jitter (a second at most in an outage's first minute)"

// RetryLoopWaitUsage is the --retry-wait help for commands that also pass the
// value to RetryLoop, where it starts the backoff after the fast window.
const RetryLoopWaitUsage = "`seconds` between connection attempts once an outage passes a minute, doubling on repeated failures (a second at most before that)"

// RetryMaxBackoff returns the maximum backoff cap for RetryLoop. It defaults
// to rpcclient.DefaultReconnectMax but can be overridden via
// NFLTR_RETRY_MAX_BACKOFF (e.g. "5s", "30s").
func RetryMaxBackoff() time.Duration {
	if v := os.Getenv("NFLTR_RETRY_MAX_BACKOFF"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return rpcclient.DefaultReconnectMax
}

// RetryLoopStableConnectionAfter is exposed as a var so tests can override it.
var RetryLoopStableConnectionAfter = 5 * time.Second

// Right after start, and after a stable connection drops (the relay was
// reachable moments ago; a restart or deploy typically brings it back within
// seconds), RetryLoop redials on a short schedule — fastReconnectBase doubling to
// fastReconnectMax, never above the caller's initial wait, each delay plus
// 0–50% jitter so a fleet does not redial in lockstep — for
// FastReconnectWindow, then falls back to the normal backoff. A connected
// client stays dormant; a relay that stays down costs a few cheap dials.
const (
	fastReconnectBase   = relayoutage.RedialBase
	fastReconnectMax    = relayoutage.FastRedialMax
	FastReconnectWindow = relayoutage.FastRedialWindow
)

// FastReconnectDelay is the jittered delay before fast redial n (1-based).
func FastReconnectDelay(n int, initialWait time.Duration) time.Duration {
	ceiling := fastReconnectMax
	if initialWait > 0 {
		ceiling = min(ceiling, initialWait)
	}
	return relayoutage.RedialDelay(n, time.Now(), ceiling)
}

// RetryLoop wraps a long-running function with automatic reconnection on
// every error except the closed fatal list (FatalClassOf), which returns at
// once as a *FatalError with an actionable message; an unrecognised error
// redials. It uses exponential backoff starting at initialWait, doubling
// each attempt up to maxBackoff, jittered; after a stable connection drops it
// first redials fast (see fastReconnectBase). Cancellation of ctx returns
// ctx.Err() at once.
func RetryLoop(ctx context.Context, initialWait time.Duration, fn func(ctx context.Context) error) error {
	return retryLoop(ctx, initialWait, fn, func(error) bool { return true })
}

func retryLoop(ctx context.Context, initialWait time.Duration, fn func(ctx context.Context) error, redial func(error) bool) error {
	rb := rpcclient.NewReconnectBackoff(
		initialWait,
		rpcclient.WithReconnectMax(RetryMaxBackoff()),
	)
	attempt := 1
	// A client that just started was pointed at a relay it expects to be up.
	fastUntil := time.Now().Add(FastReconnectWindow)
	fastRedials := 0
	balanceSaid := false // this outage's balance refusal was printed

	for {
		startedAt := time.Now()
		err := fn(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if fatal := AsFatal(err); fatal != nil {
			return fatal
		}
		if !redial(err) {
			return err
		}

		if stableAfter := RetryLoopStableConnectionAfter; stableAfter > 0 && time.Since(startedAt) >= stableAfter {
			rb.Reset()
			attempt = 1
			fastUntil, fastRedials = time.Now().Add(FastReconnectWindow), 0
			balanceSaid = false
		}
		balance := connend.IsBalanceExhausted(err)
		if balance && !balanceSaid {
			// One actionable line per outage; the account comes back with
			// a top-up, so the loop keeps redialing on the slow schedule.
			log.Print(connend.BalanceExhaustedHint)
			balanceSaid = true
		}
		var wait time.Duration
		if time.Now().Before(fastUntil) && !balance {
			fastRedials++
			wait = FastReconnectDelay(fastRedials, initialWait)
		} else {
			wait = rb.DelayAfterFailure()
		}
		// log.Printf, not fmt.Fprintf(os.Stderr): this is a connection-lifecycle
		// event, so it carries the log package's timestamp prefix and stays
		// redirectable/mutable via log.SetOutput. d5554926f swapped it to a raw
		// stderr write while extracting this function, under a "No behavior
		// change" commit message; that silently removed both properties.
		// The countdown progress writes above are deliberately raw \r-updating
		// terminal output and stay on os.Stderr.
		log.Printf("Connection lost (attempt %d, next retry in %s): %v", attempt, wait, err)

		if err := CountdownWait(ctx, wait); err != nil {
			return err
		}

		attempt++
	}
}

// GRPCKeepalive returns the standard gRPC keepalive parameters used by all
// ConnectHTTP-based commands (share, http, serve, tunnel, wg, etc.). Defaults
// come from rpcclient.DefaultKeepaliveParams (60s/20s) and are overridable
// via NFLTR_KEEPALIVE_TIME / NFLTR_KEEPALIVE_TIMEOUT env vars so operators on
// flaky networks (home WiFi NAT evictions, ISP hiccups) can opt in to faster
// recovery without recompiling.
func GRPCKeepalive() rpcclient.KeepaliveParams {
	params := rpcclient.DefaultKeepaliveParams()
	if v := EnvOrDuration("NFLTR_KEEPALIVE_TIME", 0); v > 0 {
		params.Time = v
	}
	if v := EnvOrDuration("NFLTR_KEEPALIVE_TIMEOUT", 0); v > 0 {
		params.Timeout = v
	}
	return params
}

// Transient5xxCodes are the HTTP status codes that indicate transient
// upstream failures from Cloudflare/CDN/proxy layers and are safe to retry.
var Transient5xxCodes = []string{"502", "503", "520", "521", "522", "523", "524"}

// IsTransient5xxError returns true when the error string contains one of the
// retryable 5xx status codes. The MCP/gRPC relay surfaces these as
// plain-text error messages that include the numeric code.
func IsTransient5xxError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, code := range Transient5xxCodes {
		if strings.Contains(msg, code) {
			return true
		}
	}
	return false
}
