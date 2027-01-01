// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package perfcli is `nfltr perf`'s protocol: the sink an agent serves
// (`nfltr up` `tcp: perf`) and the client's measurement over sessions the
// caller opens (connectcli opens them, through the relay or on a direct
// path). One session carries one mode, chosen by the client's 8-byte
// header:
//
//	"NFP1" mode 0 0 0     mode 'r' (RTT echo) or 'b' (bulk sink)
//
// The sink answers one status byte (StatusOK, StatusBusy, StatusBad). An
// RTT session echoes what it reads, at most RTTMaxBytes in all: the
// probe the hosted relay may carry. A bulk session discards what it reads and, at the client's
// half close, answers the count as 8 bytes big endian. Every session ends
// at MaxDuration; at most MaxSessions run at once. No state outlives a
// session (no TLA+: cli-cat doc section 5).
package perfcli

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	magic = "NFP1"
	// ModeRTT echoes; ModeBulk discards and counts.
	ModeRTT  byte = 'r'
	ModeBulk byte = 'b'
	// StatusOK, StatusBusy (MaxSessions running), StatusBad (not a perf
	// header): the sink's one-byte answer.
	StatusOK   byte = 0
	StatusBusy byte = 1
	StatusBad  byte = 2

	// MaxSessions and MaxDuration bound a sink. ponytail: fixed, a
	// service key when an operator needs another bound.
	MaxSessions = 16
	MaxDuration = 70 * time.Second
	// MaxTime is the longest --time (under MaxDuration, so a run's
	// sessions end before the sink cuts them).
	MaxTime = 60 * time.Second
	// MaxParallel is the most --parallel bulk sessions (one more RTT
	// session runs beside them).
	MaxParallel = MaxSessions - 1
	// RTTMaxBytes caps an RTT session's echo (both ways: the relayed
	// probe of at most 64 KiB).
	RTTMaxBytes = 32 << 10
	pingSize    = 32
)

// ErrRefused: the service refused a perf session (no perf sink, or a
// busy one: ErrBusy).
var (
	ErrRefused = errors.New("perf session refused")
	ErrBusy    = fmt.Errorf("%w: the perf sink runs %d sessions already", ErrRefused, MaxSessions)
)

// Header is a session's first 8 bytes for mode.
func Header(mode byte) []byte { return []byte{'N', 'F', 'P', '1', mode, 0, 0, 0} }

// Sink serves perf sessions. The zero value is ready.
type Sink struct {
	active atomic.Int32
}

// Serve accepts on ln until it is closed.
func (s *Sink) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.ServeConn(c)
	}
}

// ServeConn serves one session and closes c.
func (s *Sink) ServeConn(c net.Conn) {
	defer c.Close() //nolint:errcheck
	_ = c.SetDeadline(time.Now().Add(MaxDuration))
	if s.active.Add(1) > MaxSessions {
		s.active.Add(-1)
		_, _ = c.Write([]byte{StatusBusy})
		return
	}
	defer s.active.Add(-1)
	var h [8]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return
	}
	if string(h[:4]) != magic || (h[4] != ModeRTT && h[4] != ModeBulk) {
		_, _ = c.Write([]byte{StatusBad})
		return
	}
	if _, err := c.Write([]byte{StatusOK}); err != nil {
		return
	}
	if h[4] == ModeRTT {
		_, _ = io.Copy(c, io.LimitReader(c, RTTMaxBytes))
		return
	}
	n, err := io.Copy(io.Discard, c)
	if err != nil {
		return
	}
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], uint64(n)) // #nosec G115 -- a byte count is never negative
	_, _ = c.Write(out[:])
}

// Conn is a session as the client sees it: a perf session's half close
// ends the bulk upload.
type Conn interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// start sends mode's header and reads the sink's answer.
func start(c Conn, mode byte) error {
	if _, err := c.Write(Header(mode)); err != nil {
		return err
	}
	var st [1]byte
	if _, err := io.ReadFull(c, st[:]); err != nil {
		return fmt.Errorf("%w: the service answered nothing (is it tcp: perf?): %v", ErrRefused, err)
	}
	switch st[0] {
	case StatusOK:
		return nil
	case StatusBusy:
		return ErrBusy
	}
	return fmt.Errorf("%w: not a perf sink (answer %d; is the service tcp: perf?)", ErrRefused, st[0])
}

// RTT is a started RTT session.
type RTT struct {
	c   Conn
	buf []byte
	n   int // pings sent, within RTTMaxBytes
}

// StartRTT starts an RTT session on c (a fresh session).
func StartRTT(c Conn) (*RTT, error) {
	if err := start(c, ModeRTT); err != nil {
		return nil, err
	}
	return &RTT{c: c, buf: make([]byte, pingSize)}, nil
}

func (r *RTT) ping() (time.Duration, error) {
	if r.n >= RTTMaxBytes/pingSize {
		return 0, errors.New("perf: the RTT probe's 64 KiB are spent")
	}
	r.n++
	binary.BigEndian.PutUint64(r.buf, uint64(r.n)) // #nosec G115 -- r.n is at most RTTMaxBytes/pingSize
	t0 := time.Now()
	if _, err := r.c.Write(r.buf); err != nil {
		return 0, err
	}
	if _, err := io.ReadFull(r.c, r.buf); err != nil {
		return 0, err
	}
	return time.Since(t0), nil
}

// Warm pings every interval, unmeasured, until ready is closed or ctx
// ends: a session moves to a direct path only while it is read, so a
// session waiting for its direct path keeps reading.
func (r *RTT) Warm(ctx context.Context, ready <-chan struct{}, interval time.Duration) error {
	for !closed(ready) && ctx.Err() == nil {
		if _, err := r.ping(); err != nil {
			return err
		}
		select {
		case <-ready:
		case <-ctx.Done():
		case <-time.After(interval):
		}
	}
	return nil
}

// Pings measures n RTTs, one every interval (back to back when 0), until
// n are done, ctx ends or the probe's bytes are spent.
func (r *RTT) Pings(ctx context.Context, n int, interval time.Duration) ([]time.Duration, error) {
	var rtts []time.Duration
	for i := 0; i < n && ctx.Err() == nil && r.n < RTTMaxBytes/pingSize; i++ {
		if i > 0 && interval > 0 {
			select {
			case <-ctx.Done():
				return rtts, nil
			case <-time.After(interval):
			}
		}
		d, err := r.ping()
		if err != nil {
			return rtts, err
		}
		rtts = append(rtts, d)
	}
	return rtts, nil
}

// Upload is a started bulk session. Its read of the sink's count is
// pending from Pend (or Run) on, so the session can move to a direct path
// while it only writes.
type Upload struct {
	c     Conn
	count chan countResult
	pend  sync.Once
}

type countResult struct {
	n   int64
	err error
}

// StartUpload starts a bulk session on c (a fresh session).
func StartUpload(c Conn) (*Upload, error) {
	if err := start(c, ModeBulk); err != nil {
		return nil, err
	}
	return &Upload{c: c, count: make(chan countResult, 1)}, nil
}

// Pend starts the read of the sink's count: from then on the session can
// move to a direct path. Callers starting several sessions pend them only
// once every one is started.
// allow:wrapper (a once guard)
func (u *Upload) Pend() {
	u.pend.Do(func() {
		go func() {
			var out [8]byte
			_, err := io.ReadFull(u.c, out[:])
			u.count <- countResult{int64(binary.BigEndian.Uint64(out[:])), err} // #nosec G115 -- a count past 2^63 bytes is not a run
		}()
	})
}

// Run uploads until ctx ends or stop is closed (nil: never), then
// half-closes and returns the bytes the sink counted and the time from the
// first write to its count.
func (u *Upload) Run(ctx context.Context, stop <-chan struct{}) (int64, time.Duration, error) {
	u.Pend()
	buf := make([]byte, 64<<10)
	t0 := time.Now()
	for ctx.Err() == nil && !closed(stop) {
		if _, err := u.c.Write(buf); err != nil {
			return 0, 0, err
		}
	}
	if err := u.c.CloseWrite(); err != nil {
		return 0, 0, err
	}
	r := <-u.count
	if r.err != nil {
		return 0, 0, fmt.Errorf("perf sink sent no count: %w", r.err)
	}
	return r.n, time.Since(t0), nil
}

func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// Stats are a set of RTTs in milliseconds.
type Stats struct {
	N   int     `json:"n"`
	P50 float64 `json:"p50_ms"`
	P99 float64 `json:"p99_ms"`
}

// RTTStats is rtts' count and nearest-rank p50 and p99.
func RTTStats(rtts []time.Duration) Stats {
	if len(rtts) == 0 {
		return Stats{}
	}
	s := slices.Clone(rtts)
	slices.Sort(s)
	rank := func(p float64) float64 {
		i := int(p*float64(len(s))+0.999999) - 1
		return float64(s[max(0, min(i, len(s)-1))].Microseconds()) / 1000
	}
	return Stats{N: len(s), P50: rank(0.50), P99: rank(0.99)}
}

// Report is one run's result (--json prints it).
type Report struct {
	Target   string  `json:"target"`
	Path     string  `json:"path"` // relayed, direct or mixed (sessions on both)
	E2EE     bool    `json:"e2ee"`
	Parallel int     `json:"parallel"`
	Seconds  float64 `json:"seconds"`
	// Bulk is "ok", or why no bulk ran ("refused: ...", "stopped: ...").
	Bulk     string  `json:"bulk"`
	Bytes    int64   `json:"bytes"`
	MbitPerS float64 `json:"mbit_per_s"`
	RTTIdle  Stats   `json:"rtt_idle"`
	RTTLoad  Stats   `json:"rtt_load"`
	// CPUMsPerMB is this process's CPU (user + system) per MB uploaded;
	// -1 where the platform reports none.
	CPUMsPerMB float64 `json:"client_cpu_ms_per_mb"`
	// RelayBytes went through the relay, both ways, framing included on a
	// direct-capable session; the relay bytes avoided are
	// BytesTotal - RelayBytes.
	RelayBytes int64 `json:"relay_bytes"`
	BytesTotal int64 `json:"bytes_total"`
}

// Text is r for a terminal.
func (r Report) Text() string {
	s := fmt.Sprintf("target %s  path %s  e2ee %t  sessions %d  %.1fs\n", r.Target, r.Path, r.E2EE, r.Parallel, r.Seconds)
	if r.Bulk == "ok" {
		s += fmt.Sprintf("throughput %.1f Mbit/s (%d bytes)\n", r.MbitPerS, r.Bytes)
	} else {
		s += "bulk " + r.Bulk + "\n"
	}
	s += fmt.Sprintf("rtt idle  p50 %.2f ms  p99 %.2f ms  (n=%d)\n", r.RTTIdle.P50, r.RTTIdle.P99, r.RTTIdle.N)
	if r.RTTLoad.N > 0 {
		s += fmt.Sprintf("rtt load  p50 %.2f ms  p99 %.2f ms  (n=%d)\n", r.RTTLoad.P50, r.RTTLoad.P99, r.RTTLoad.N)
	}
	if r.CPUMsPerMB >= 0 && r.Bytes > 0 {
		s += fmt.Sprintf("client cpu %.2f ms/MB\n", r.CPUMsPerMB)
	}
	s += fmt.Sprintf("relay bytes %d of %d (avoided %d)\n", r.RelayBytes, r.BytesTotal, r.BytesTotal-r.RelayBytes)
	return s
}

// Paths is the run's path from each session's last one.
func Paths(paths []string) string {
	for _, p := range paths {
		if p != paths[0] {
			return "mixed"
		}
	}
	if len(paths) == 0 {
		return "relayed"
	}
	return paths[0]
}

// PathLog records one session's path changes.
type PathLog struct {
	mu         sync.Mutex
	last       string
	direct     chan struct{} // closed at the first direct
	lost       chan struct{} // closed at the first relayed after a direct
	settled    chan struct{} // closed at the first path event
	directOnce sync.Once
	lostOnce   sync.Once
	settleOnce sync.Once
}

// NewPathLog starts relayed.
func NewPathLog() *PathLog {
	return &PathLog{last: "relayed", direct: make(chan struct{}), lost: make(chan struct{}), settled: make(chan struct{})}
}

// Set records path.
func (l *PathLog) Set(path string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.settleOnce.Do(func() { close(l.settled) })
	switch {
	case path != "relayed":
		l.directOnce.Do(func() { close(l.direct) })
	case l.last != "relayed":
		l.lostOnce.Do(func() { close(l.lost) })
	}
	l.last = path
}

// Last is the session's current path.
func (l *PathLog) Last() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last
}

// Direct is closed once the session left the relay's leg: direct, or
// punched (relay client agent.PathPunched).
func (l *PathLog) Direct() <-chan struct{} { return l.direct }

// Settled is closed at the session's first path event: direct, or a
// punch that failed (relayed and why).
func (l *PathLog) Settled() <-chan struct{} { return l.settled }

// Lost is closed once the session fell back to the relay after a direct
// path.
func (l *PathLog) Lost() <-chan struct{} { return l.lost }
