// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"strconv"
	"sync"
	"time"
)

// The connect sidecar's sessions per connect: mapping of nfltr up,
// served on its status endpoint's /metrics. mapping is the file's mapping name, code the open
// or session failure code (usage, auth, not_found, refused, unreachable,
// reset), reason what the code does not say: a refusal's ErrorReason name,
// drain_deadline for a reset at a leaving relay's drain deadline, "" none.
var (
	connectSessionsOpened = newCounterVec(CounterOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "sessions_opened_total",
		Help: "Sessions a connect mapping opened, by end-to-end encryption (true: TLS with the pinned agent).",
	}, []string{"mapping", "e2ee"})
	connectSessionsFailed = newCounterVec(CounterOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "sessions_failed_total",
		Help: "Sessions a connect mapping could not open or lost, by code and reason.",
	}, []string{"mapping", "code", "reason"})
	connectSessionsActive = newGaugeVec(GaugeOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "sessions_active",
		Help: "Open sessions of a connect mapping.",
	}, []string{"mapping"})
	connectBytes = newCounterVec(CounterOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "bytes_total",
		Help: "Bytes of a connect mapping's sessions, counted as they flow: in from the remote, out to it.",
	}, []string{"mapping", "direction"})
	connectOpenSeconds = newHistogramVec(HistogramOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "open_seconds",
		Help:    "Time from an application's connection to its session's open, an open held for an offline agent included.",
		Buckets: SecondsBuckets,
	}, []string{"mapping"})
	connectFirstByteSeconds = newHistogramVec(HistogramOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "first_byte_seconds",
		Help:    "Time from a session's open to its first byte from the remote.",
		Buckets: SecondsBuckets,
	}, []string{"mapping"})
)

// ConnectSession is one open session's metrics, its series looked up
// once: In and Out add bytes as they flow (an atomic add each, no
// allocation), so a long session's throughput shows before it ends.
type ConnectSession struct {
	in, out   *Counter
	firstByte *Histogram
	opened    time.Time
	gotFirst  bool
}

// RecordConnectOpened counts an opened session (now active) whose open
// took openTook, and returns its metrics.
func RecordConnectOpened(mapping string, e2ee bool, openTook time.Duration) *ConnectSession {
	connectSessionsOpened.WithLabelValues(mapping, strconv.FormatBool(e2ee)).Inc()
	connectSessionsActive.WithLabelValues(mapping).Inc()
	connectOpenSeconds.WithLabelValues(mapping).Observe(openTook.Seconds())
	return &ConnectSession{
		in: connectBytes.WithLabelValues(mapping, "in"), out: connectBytes.WithLabelValues(mapping, "out"),
		firstByte: connectFirstByteSeconds.WithLabelValues(mapping), opened: time.Now(),
	}
}

// In counts n bytes from the remote; the first observes the first-byte
// time. One goroutine calls it (the session's copy to the application).
func (s *ConnectSession) In(n int) {
	if n <= 0 {
		return
	}
	if !s.gotFirst {
		s.gotFirst = true
		s.firstByte.Observe(time.Since(s.opened).Seconds())
	}
	s.in.Add(float64(n))
}

// Out counts n bytes to the remote. allow:wrapper
func (s *ConnectSession) Out(n int) {
	if n > 0 {
		s.out.Add(float64(n))
	}
}

// RecordConnectClosed records an opened session's end. allow:wrapper
func RecordConnectClosed(mapping string) {
	connectSessionsActive.WithLabelValues(mapping).Dec()
}

// RecordConnectFailed counts a failed open or a reset. allow:wrapper
func RecordConnectFailed(mapping, code, reason string) {
	connectSessionsFailed.WithLabelValues(mapping, code, reason).Inc()
}

// The connect sidecar's inspection of a mapping's plaintext HTTP/2 (h2c)
// sessions (docs/guides/connect-sidecar.md "Hints"): labels are bounded
// (mapping, hint kind, gRPC code name or OTHER), never a path or a value.
var (
	connectGRPCCalls = newCounterVec(CounterOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "grpc_calls_total",
		Help: "gRPC calls an application started over a connect mapping (h2c sessions).",
	}, []string{"mapping"})
	connectGRPCStatus = newCounterVec(CounterOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "grpc_status_total",
		Help: "gRPC calls over a connect mapping that ended, by grpc-status code name.",
	}, []string{"mapping", "code"})
	connectHints = newCounterVec(CounterOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "hint_evidence_total",
		Help: "Evidence events behind a connect mapping's hints, by hint kind (its /status says what to change).",
	}, []string{"mapping", "kind"})
)

// RecordConnectGRPCCall counts a gRPC call over mapping. allow:wrapper
func RecordConnectGRPCCall(mapping string) { connectGRPCCalls.WithLabelValues(mapping).Inc() }

// RecordConnectGRPCStatus counts a call's grpc-status code. allow:wrapper
func RecordConnectGRPCStatus(mapping, code string) {
	connectGRPCStatus.WithLabelValues(mapping, code).Inc()
}

// RecordConnectHint counts one evidence event behind a hint. allow:wrapper
func RecordConnectHint(mapping, kind string) { connectHints.WithLabelValues(mapping, kind).Inc() }

// A udp: mapping's datagrams: its
// association is the mapping's one session (the series above); datagrams
// count each way and drops by reason (source_refused, flows_full,
// queue_full, too_large, budget, target_full, closed).
var (
	connectDatagrams = newCounterVec(CounterOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "datagrams_total",
		Help: "Datagrams of a udp connect mapping: out read from the listener for the remote, in written back to a source.",
	}, []string{"mapping", "direction"})
	connectDatagramDrops = newCounterVec(CounterOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "datagram_drops_total",
		Help: "Datagrams a udp connect mapping dropped, by reason.",
	}, []string{"mapping", "reason"})
	connectFlowsActive = newGaugeVec(GaugeOpts{
		Namespace: "nfltr", Subsystem: "connect", Name: "flows_active",
		Help: "Open flows (source addresses) of a udp connect mapping.",
	}, []string{"mapping"})
)

// ConnectDatagrams are a udp mapping's datagram series, looked up once.
type ConnectDatagrams struct {
	Out, In *Counter
	flows   *Gauge
	mapping string
	mu      sync.Mutex
	drops   map[string]uint64
}

// NewConnectDatagrams are mapping's datagram series.
func NewConnectDatagrams(mapping string) *ConnectDatagrams {
	return &ConnectDatagrams{Out: connectDatagrams.WithLabelValues(mapping, "out"), In: connectDatagrams.WithLabelValues(mapping, "in"),
		flows: connectFlowsActive.WithLabelValues(mapping), mapping: mapping, drops: map[string]uint64{}}
}

// Sync sets the flows gauge and adds the drops counted since the last
// Sync (drops are totals by reason).
func (d *ConnectDatagrams) Sync(flows int, drops map[string]uint64) {
	d.flows.Set(float64(flows))
	d.mu.Lock()
	defer d.mu.Unlock()
	for reason, n := range drops {
		if n > d.drops[reason] {
			connectDatagramDrops.WithLabelValues(d.mapping, reason).Add(float64(n - d.drops[reason]))
			d.drops[reason] = n
		}
	}
}
