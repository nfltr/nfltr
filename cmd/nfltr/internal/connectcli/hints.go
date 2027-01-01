// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/nfltr/nfltr/internal/platform/metrics"
)

// Hint kinds: what a mapping's application should change, from what its
// sessions' HTTP/2 showed (inspect.go). Kinds and evidence keys are stable.
const (
	hintKeepalive   = "client_keepalive"
	hintNoDeadline  = "no_deadline"
	hintPerCall     = "connection_per_call"
	hintNotReading  = "app_not_reading"
	maxPaths        = 64               // distinct paths counted per mapping; more are counted in the share only
	topPaths        = 5                // paths /status shows
	shortSession    = time.Second      // a session closed this soon after its last stream's end, with at most one request, is one call's
	perCallBurst    = 10               // that many short sessions ...
	perCallWithin   = 60 * time.Second // ... within this is a connection per call
	codeOther       = "OTHER"
	grpcCodeMaximum = 16
)

var hintMessages = map[string]string{
	hintKeepalive: "relax or drop client keepalive: it must be ≥ the server's enforcement minimum (grpc-go: 5 min), " +
		"or the server ends the connection (GOAWAY too_many_pings); the sidecar's link already notices a dead relay hop in 15 s",
	hintNoDeadline: "set a deadline on every call: a call without one waits forever on a stuck server, which no keepalive or liveness notices",
	hintPerCall: "reuse one channel: each new connection is a new session through the relay (an open before its first call); " +
		"keep one channel and make many calls on it",
	hintNotReading: "read your streams: the remote's data waited over 5 s on this application's HTTP/2 flow-control window " +
		"(a stream or connection it did not consume), and the remote's writer waited with it",
}

// grpcCodes are the gRPC status codes' names (label values).
var grpcCodes = [grpcCodeMaximum + 1]string{"OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED",
	"NOT_FOUND", "ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED",
	"OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED"}

// Hint is one row of a mapping's hints in /status.
type Hint struct {
	Kind      string           `json:"kind"`
	Message   string           `json:"message"`
	Evidence  map[string]int64 `json:"evidence"`
	Share     float64          `json:"share,omitempty"`     // no_deadline: calls without one / gRPC calls
	TopPaths  []PathCount      `json:"top_paths,omitempty"` // no_deadline: the paths most called without one
	FirstSeen string           `json:"first_seen"`
	LastSeen  string           `json:"last_seen"`
}

// PathCount is a path's count of calls without a deadline.
type PathCount struct {
	Path  string `json:"path"`
	Calls int64  `json:"calls"`
}

// GRPCCounts are a mapping's gRPC calls (h2c sessions only).
type GRPCCounts struct {
	Calls                int64            `json:"calls"`
	CallsWithoutDeadline int64            `json:"calls_without_deadline"`
	Status               map[string]int64 `json:"status"` // by code name
}

// hints is a mapping's inspection: its sessions' evidence.
type hints struct {
	mapping string

	mu          sync.Mutex
	inspect     string // h2c or opaque: the latest session's; "" none yet
	active      map[*h2conn]struct{}
	grpc        GRPCCounts
	paths       map[string]int64
	kinds       map[string]*hintState
	sessions    int64 // h2c sessions ended
	short       int64 // of them, one call's
	shortTimes  [perCallBurst]time.Time
	shortCursor int
}

type hintState struct {
	evidence    map[string]int64
	first, last time.Time
}

func newHints(mapping string) *hints {
	return &hints{mapping: mapping, active: map[*h2conn]struct{}{}, paths: map[string]int64{},
		kinds: map[string]*hintState{}, grpc: GRPCCounts{Status: map[string]int64{}}}
}

// open starts inspecting a session.
func (h *hints) open(now time.Time) *h2conn {
	c := newH2Conn(h, now)
	h.mu.Lock()
	h.active[c] = struct{}{}
	h.mu.Unlock()
	return c
}

func (h *hints) classified(kind string) {
	h.mu.Lock()
	h.inspect = kind
	h.mu.Unlock()
}

// evidence counts one event behind kind.
func (h *hints) evidence(kind, key string, now time.Time) {
	h.mu.Lock()
	h.evidenceLocked(kind, key, now)
	h.mu.Unlock()
}

func (h *hints) evidenceLocked(kind, key string, now time.Time) {
	s := h.kinds[kind]
	if s == nil {
		s = &hintState{evidence: map[string]int64{}, first: now}
		h.kinds[kind] = s
	}
	s.evidence[key]++
	s.last = now
	metrics.RecordConnectHint(h.mapping, kind)
}

// call counts a gRPC call the application started.
func (h *hints) call(path string, deadline bool, now time.Time) {
	metrics.RecordConnectGRPCCall(h.mapping)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.grpc.Calls++
	if deadline {
		return
	}
	h.grpc.CallsWithoutDeadline++
	if _, ok := h.paths[path]; ok || len(h.paths) < maxPaths {
		h.paths[path]++
	}
	h.evidenceLocked(hintNoDeadline, "calls_without_deadline", now)
}

// grpcStatus counts a call's grpc-status.
func (h *hints) grpcStatus(v string) {
	code := codeOther
	if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= grpcCodeMaximum {
		code = grpcCodes[n]
	}
	metrics.RecordConnectGRPCStatus(h.mapping, code)
	h.mu.Lock()
	h.grpc.Status[code]++
	h.mu.Unlock()
}

// ended records a session's end: an h2c session the application closed
// within shortSession of its last stream's end (short) with at most one
// request is one call's; perCallBurst of them within perCallWithin is a
// connection per call.
func (h *hints) ended(c *h2conn, h2, short bool, reqs int, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.active, c)
	if !h2 {
		return
	}
	h.sessions++
	if !short || reqs > 1 {
		return
	}
	h.short++
	h.shortTimes[h.shortCursor] = now
	h.shortCursor = (h.shortCursor + 1) % perCallBurst
	if oldest := h.shortTimes[h.shortCursor]; !oldest.IsZero() && now.Sub(oldest) <= perCallWithin {
		h.evidenceLocked(hintPerCall, "short_sessions_in_burst", now)
	}
}

// status is the mapping's inspection for /status, after counting the
// stalls still running.
func (h *hints) status(now time.Time) (string, *GRPCCounts, []Hint) {
	h.mu.Lock()
	active := make([]*h2conn, 0, len(h.active))
	for c := range h.active {
		active = append(active, c)
	}
	h.mu.Unlock()
	for _, c := range active {
		c.refresh(now)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	var g *GRPCCounts
	if h.grpc.Calls > 0 || len(h.grpc.Status) > 0 {
		g = &GRPCCounts{Calls: h.grpc.Calls, CallsWithoutDeadline: h.grpc.CallsWithoutDeadline, Status: maps.Clone(h.grpc.Status)}
	}
	out := []Hint{}
	for _, kind := range []string{hintKeepalive, hintNoDeadline, hintPerCall, hintNotReading} {
		s := h.kinds[kind]
		if s == nil {
			continue
		}
		hint := Hint{Kind: kind, Message: hintMessages[kind], Evidence: maps.Clone(s.evidence),
			FirstSeen: s.first.UTC().Format(time.RFC3339), LastSeen: s.last.UTC().Format(time.RFC3339)}
		switch kind {
		case hintNoDeadline:
			hint.Evidence["calls"] = h.grpc.Calls
			hint.Share = float64(h.grpc.CallsWithoutDeadline) / float64(h.grpc.Calls)
			for p, n := range h.paths {
				hint.TopPaths = append(hint.TopPaths, PathCount{p, n})
			}
			slices.SortFunc(hint.TopPaths, func(a, b PathCount) int { return cmp.Or(cmp.Compare(b.Calls, a.Calls), cmp.Compare(a.Path, b.Path)) })
			hint.TopPaths = hint.TopPaths[:min(topPaths, len(hint.TopPaths))]
		case hintPerCall:
			hint.Evidence["short_sessions"], hint.Evidence["sessions"] = h.short, h.sessions
		}
		out = append(out, hint)
	}
	return h.inspect, g, out
}
