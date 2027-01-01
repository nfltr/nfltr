// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package perfcli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// sinkConn is a loopback session to a fresh sink.
func sinkConn(t *testing.T, s *Sink) *net.TCPConn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = s.Serve(ln) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.(*net.TCPConn)
}

func pings(t *testing.T, c Conn, n int) ([]time.Duration, error) {
	r, err := StartRTT(c)
	if err != nil {
		return nil, err
	}
	return r.Pings(context.Background(), n, 0)
}

func TestPingsEchoAndCap(t *testing.T) {
	var s Sink
	rtts, err := pings(t, sinkConn(t, &s), 5)
	if err != nil || len(rtts) != 5 {
		t.Fatalf("pings: %d rtts, %v", len(rtts), err)
	}
	// More pings than the 64 KiB probe holds: capped at RTTMaxBytes,
	// warm-up pings included.
	r, err := StartRTT(sinkConn(t, &s))
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	time.AfterFunc(50*time.Millisecond, func() { close(ready) })
	if err := r.Warm(context.Background(), ready, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	warm := r.n
	rtts, err = r.Pings(context.Background(), 10_000, 0)
	if err != nil || warm == 0 || warm+len(rtts) != RTTMaxBytes/pingSize {
		t.Fatalf("capped pings: %d warm + %d rtts (want %d), %v", warm, len(rtts), RTTMaxBytes/pingSize, err)
	}
}

func TestBulkCounts(t *testing.T) {
	var s Sink
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	u, err := StartUpload(sinkConn(t, &s))
	if err != nil {
		t.Fatal(err)
	}
	n, d, err := u.Run(ctx, nil)
	if err != nil || n <= 0 || n%(64<<10) != 0 || d <= 0 {
		t.Fatalf("bulk: %d bytes in %v, %v", n, d, err)
	}
	stop := make(chan struct{})
	close(stop)
	if u, err = StartUpload(sinkConn(t, &s)); err != nil {
		t.Fatal(err)
	}
	if n, _, err := u.Run(context.Background(), stop); err != nil || n != 0 {
		t.Fatalf("stopped bulk: %d bytes, %v", n, err)
	}
}

func TestSinkRefusesBadHeaderAndBusy(t *testing.T) {
	var s Sink
	c := sinkConn(t, &s)
	if _, err := c.Write([]byte("GET / HT")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2)
	if n, _ := c.Read(b); n != 1 || b[0] != StatusBad {
		t.Fatalf("bad header: answer %v", b[:n])
	}
	// The session releases its slot before it closes the connection: wait
	// for EOF so the release cannot land after the Store below.
	if _, err := io.ReadAll(c); err != nil {
		t.Fatal(err)
	}
	s.active.Store(MaxSessions)
	if _, err := StartRTT(sinkConn(t, &s)); !errors.Is(err, ErrBusy) {
		t.Fatalf("over MaxSessions: %v, want ErrBusy", err)
	}
}

func TestRTTStats(t *testing.T) {
	var rtts []time.Duration
	for i := 1; i <= 100; i++ {
		rtts = append(rtts, time.Duration(i)*time.Millisecond)
	}
	if st := RTTStats(rtts); st != (Stats{N: 100, P50: 50, P99: 99}) {
		t.Fatalf("stats %+v", st)
	}
	if st := RTTStats(nil); st != (Stats{}) {
		t.Fatalf("empty stats %+v", st)
	}
}

func TestPaths(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{{nil, "relayed"}, {[]string{"relayed"}, "relayed"}, {[]string{"direct", "direct"}, "direct"}, {[]string{"direct", "relayed"}, "mixed"}, {[]string{"punched", "punched"}, "punched"}, {[]string{"direct", "punched"}, "mixed"}} {
		if got := Paths(c.in); got != c.want {
			t.Errorf("Paths(%v) = %s, want %s", c.in, got, c.want)
		}
	}
	l := NewPathLog()
	l.Set("relayed")
	if closed(l.Lost()) || closed(l.Direct()) {
		t.Fatal("relayed only: Direct or Lost closed")
	}
	l.Set("direct")
	l.Set("relayed")
	l.Set("direct")
	if !closed(l.Direct()) || !closed(l.Lost()) {
		t.Fatal("direct, relayed, direct: want Direct and Lost closed")
	}
	if l.Last() != "direct" {
		t.Fatalf("last %s", l.Last())
	}
}

// The JSON report's field names are its contract (the campaign's tables
// and the direct-by-default doc read them).
func TestReportJSONShape(t *testing.T) {
	b, err := json.Marshal(Report{})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"target", "path", "e2ee", "parallel", "seconds", "bulk", "bytes", "mbit_per_s", "rtt_idle", "rtt_load", "client_cpu_ms_per_mb", "relay_bytes", "bytes_total"} {
		if _, ok := m[k]; !ok {
			t.Errorf("report has no %q: %s", k, b)
		}
	}
	if len(m) != 13 {
		t.Errorf("report has %d fields, want 13: %s", len(m), b)
	}
	if !strings.Contains(Report{Bulk: "ok"}.Text(), "throughput") {
		t.Error("text of a bulk run has no throughput line")
	}
}

func TestCPUTime(t *testing.T) {
	if CPUTime() < 0 {
		t.Skip("no process CPU on this platform")
	}
	t0 := CPUTime()
	for i := range int(1e7) {
		_ = i * i
	}
	if CPUTime() < t0 {
		t.Fatal("CPU time went backwards")
	}
}
