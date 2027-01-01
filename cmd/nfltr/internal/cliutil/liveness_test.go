// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"flag"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

// --keepalive and NFLTR_KEEPALIVE name an agentwire.Liveness preset or raw
// values; gRPC keepalive overrides a relay would answer with GOAWAY are
// refused.
func TestKeepaliveFlagAndEnv(t *testing.T) {
	t.Setenv(KeepaliveEnv, "mobile")
	t.Setenv("NFLTR_KEEPALIVE_TIME", "")
	t.Setenv("NFLTR_KEEPALIVE_TIMEOUT", "")
	parse := func(args ...string) (agentwire.Liveness, error) {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		var spec string
		KeepaliveFlagVar(fs, &spec)
		if err := fs.Parse(args); err != nil {
			return agentwire.Liveness{}, err
		}
		return Liveness(spec)
	}
	if l, err := parse(); err != nil || l != agentwire.LivenessMobile {
		t.Fatalf("env mobile: %+v, %v", l, err)
	}
	if l, err := parse("--keepalive", "fast"); err != nil || l != agentwire.LivenessFast {
		t.Fatalf("--keepalive fast: %+v, %v", l, err)
	}
	if l, err := parse("--keepalive=nat,timeout=40s"); err != nil || l != (agentwire.Liveness{Interval: 10 * time.Second, Timeout: 40 * time.Second}) {
		t.Fatalf("raw over a preset: %+v, %v", l, err)
	}
	for _, bad := range []string{"turbo", "interval=100ms", "interval=5s,timeout=1s"} {
		if _, err := parse("--keepalive", bad); err == nil || !strings.Contains(err.Error(), "--keepalive") {
			t.Errorf("--keepalive %s: %v, want a --keepalive error", bad, err)
		}
	}
	t.Setenv("NFLTR_KEEPALIVE_TIME", "10s")
	if _, err := parse(); err == nil || !strings.Contains(err.Error(), "too_many_pings") {
		t.Errorf("NFLTR_KEEPALIVE_TIME=10s: %v, want refused", err)
	}
}

func TestDescribeLiveness(t *testing.T) {
	t.Setenv("NFLTR_KEEPALIVE_TIME", "")
	t.Setenv("NFLTR_KEEPALIVE_TIMEOUT", "")
	got := DescribeLiveness(agentwire.LivenessDefault)
	if !strings.Contains(got, "default: heartbeat every 5s") || !strings.Contains(got, "dead after 15s") {
		t.Fatalf("DescribeLiveness = %q", got)
	}
}
