// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/rpcclient"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

// KeepaliveEnv sets --keepalive.
const KeepaliveEnv = "NFLTR_KEEPALIVE"

// MinKeepaliveTime is the relays' gRPC keepalive enforcement: a client that
// pings more often on a connection the relay writes nothing on is ended
// with GOAWAY too_many_pings (every relay release enforces 30s).
const MinKeepaliveTime = 30 * time.Second

// KeepaliveFlagVar registers --keepalive: how an agent notices a relay gone
// without a FIN, an agentwire.Liveness preset or raw values.
// allow:wrapper — one flag name, env default and usage for every agent command.
func KeepaliveFlagVar(fs *flag.FlagSet, p *string) {
	fs.StringVar(p, "keepalive", EnvOrDefault(KeepaliveEnv, ""),
		"how the agent notices a relay gone silent: `preset` "+strings.Join(agentwire.LivenessPresets, ", ")+
			", or interval=<duration>,timeout=<duration> (default: default, dead within 15s; "+KeepaliveEnv+")")
}

// Liveness resolves a --keepalive value, and refuses gRPC keepalive
// overrides (NFLTR_KEEPALIVE_TIME / NFLTR_KEEPALIVE_TIMEOUT) a relay would
// answer with GOAWAY.
func Liveness(spec string) (agentwire.Liveness, error) {
	l, err := agentwire.ParseLiveness(spec)
	if err != nil {
		return l, fmt.Errorf("--keepalive: %w", err)
	}
	return l, ValidateKeepalive(GRPCKeepalive())
}

// ValidateKeepalive refuses gRPC keepalive parameters a relay would end the
// connection over.
func ValidateKeepalive(p rpcclient.KeepaliveParams) error {
	if p.Time < MinKeepaliveTime {
		return fmt.Errorf("gRPC keepalive time %s: relays end a connection pinged more often than every %s (GOAWAY too_many_pings); for faster detection use --keepalive fast", p.Time, MinKeepaliveTime)
	}
	if p.Timeout <= 0 {
		return fmt.Errorf("gRPC keepalive timeout %s: want more than 0", p.Timeout)
	}
	return nil
}

// DescribeLiveness is the effective liveness in words (nfltr status, the
// agents' start banners).
func DescribeLiveness(l agentwire.Liveness) string {
	p := GRPCKeepalive()
	return fmt.Sprintf("%s: heartbeat every %s asked of the relay, dead after %s without a frame; gRPC keepalive %s/%s",
		l, l.Interval, l.DeadAfter(l.Interval), p.Time, p.Timeout)
}
