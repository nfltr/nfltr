// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"slices"
	"sync"
)

// Direct paths of the connect sidecar's sessions: bytes per
// path as the ends count them (informational: only relayed bytes cross
// the relay, and only those are metered), punches by result, fallbacks
// by reason, sessions by path. No label names a machine or an agent.
var (
	directBytes = newCounterVec(CounterOpts{
		Namespace: "nfltr", Subsystem: "direct", Name: "bytes_total",
		Help: "Bytes of sessions that asked for direct paths, by path (direct: to an address the agent's machine knows itself, not through the relay; punched: to an address only the relay named, likely direct; relayed) and direction (sent, received), path frames included.",
	}, []string{"path", "direction"})
	directPunches = newCounterVec(CounterOpts{
		Namespace: "nfltr", Subsystem: "direct", Name: "punch_total",
		Help: "Direct-path attempts by result (ok, no_answer, refused_cert, refused_token, withheld, off, no_qad) and nat, the pair's NAT kinds at the punch, unordered: easy-easy, easy-hard, easy-unknown, hard-hard, hard-unknown, unknown-unknown (easy: one mapping for every destination; hard: a mapping per destination, by two QAD observers; unknown: not measured).",
	}, []string{"result", "nat"})
	directFallbacks = newCounterVec(CounterOpts{
		Namespace: "nfltr", Subsystem: "direct", Name: "fallback_total",
		Help: "Sessions moved back to the relay, by reason: direct_lost (the direct path died), relay_lost (a relayed stream died: a new one).",
	}, []string{"reason"})
	directSessions = newGaugeVec(GaugeOpts{
		Namespace: "nfltr", Subsystem: "direct", Name: "sessions",
		Help: "Open sessions that asked for direct paths, by their current path.",
	}, []string{"path"})
)

// natPairs are the nat label's six values (relay agent.PathEvent.NAT);
// any other, "" included (an event that followed no punch), counts as
// unknown-unknown, so the label never takes a seventh.
var natPairs = []string{"easy-easy", "easy-hard", "easy-unknown", "hard-hard", "hard-unknown", "unknown-unknown"}

func natLabel(nat string) string {
	if slices.Contains(natPairs, nat) {
		return nat
	}
	return "unknown-unknown"
}

// RecordDirectPath counts a session's path change: direct (a punch ok or
// a move back), relayed with the reason (a failed punch, or a fallback);
// a punch's by the pair's NAT kinds, nat.
func RecordDirectPath(path, reason, nat string) {
	switch {
	case path == "direct" || path == "punched":
		directPunches.WithLabelValues("ok", natLabel(nat)).Inc()
	case reason == "direct_lost" || reason == "relay_lost":
		directFallbacks.WithLabelValues(reason).Inc()
	case reason != "":
		directPunches.WithLabelValues(reason, natLabel(nat)).Inc()
	}
}

// DirectCounts is one source's totals so far.
type DirectCounts struct {
	DirectSent, DirectReceived, PunchedSent, PunchedReceived, RelayedSent, RelayedReceived uint64
	Sessions                                                                               map[string]int
}

var directLast struct {
	mu   sync.Mutex
	seen map[any]DirectCounts
}

// SyncDirect adds what source counted since its last sync to the byte
// counters and sets the sessions gauge (one source: a gauge of its own).
func SyncDirect(source any, c DirectCounts) {
	directLast.mu.Lock()
	defer directLast.mu.Unlock()
	if directLast.seen == nil {
		directLast.seen = map[any]DirectCounts{}
	}
	last := directLast.seen[source]
	directLast.seen[source] = c
	add := func(path, dir string, now, before uint64) {
		if now > before {
			directBytes.WithLabelValues(path, dir).Add(float64(now - before))
		}
	}
	add("direct", "sent", c.DirectSent, last.DirectSent)
	add("direct", "received", c.DirectReceived, last.DirectReceived)
	add("punched", "sent", c.PunchedSent, last.PunchedSent)
	add("punched", "received", c.PunchedReceived, last.PunchedReceived)
	add("relayed", "sent", c.RelayedSent, last.RelayedSent)
	add("relayed", "received", c.RelayedReceived, last.RelayedReceived)
	for path, n := range c.Sessions {
		directSessions.WithLabelValues(path).Set(float64(n))
	}
}
