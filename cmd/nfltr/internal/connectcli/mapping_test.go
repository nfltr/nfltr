// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"io"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// flakyListener fails one Accept with a transient error, then delegates;
// it says on again when Accept is called after the failure.
type flakyListener struct {
	net.Listener
	once  sync.Once
	again chan struct{}
	n     int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.n++
	switch l.n {
	case 1:
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	case 2:
		close(l.again)
	}
	return l.Listener.Accept()
}

// TestServeSurvivesTransientAccept: one EMFILE does not end the endpoint.
func TestServeSurvivesTransientAccept(t *testing.T) {
	t.Parallel()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &flakyListener{Listener: inner, again: make(chan struct{})}
	m := &Mapping{Name: "m", ln: ln, state: "degraded", active: map[*nfnet.Conn]struct{}{}, Events: &Events{W: io.Discard, Format: FormatNone}}
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- m.Serve(ctx, time.Second) }()
	select {
	case <-ln.again:
	case err := <-served:
		t.Fatalf("Serve returned %v after a transient accept error", err)
	}
	if st := m.Status().State; st == "failed" {
		t.Fatalf("state %s after a transient accept error", st)
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

// TestBindStatusRace: /status is served before the mappings bind.
func TestBindStatusRace(t *testing.T) {
	t.Parallel()
	m := &Mapping{Name: "m", Listen: "127.0.0.1:0", Events: &Events{W: io.Discard, Format: FormatNone}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			m.Status()
		}
	}()
	if err := m.Bind(); err != nil {
		t.Fatal(err)
	}
	<-done
	_ = m.ln.Close()
}

// TestBindPortZeroReportsBoundPort: a listen port 0 is the kernel's pick,
// and the listening event and /status name the port bound, as a udp
// mapping's do: a caller (the conformance suite) reads it back instead of
// probing for a free port another process can take first.
func TestBindPortZeroReportsBoundPort(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	m := &Mapping{Name: "m", Listen: "127.0.0.1:0", Events: &Events{W: &b, Format: FormatJSON}}
	if err := m.Bind(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.ln.Close() }()
	want := m.ln.Addr().String()
	var ev Event
	if err := json.Unmarshal(b.Bytes(), &ev); err != nil || ev.Event != "listening" || ev.Listen != want {
		t.Fatalf("event %s (%v), want listening on %s", b.String(), err, want)
	}
	if got := m.Status().Listen; got != want {
		t.Fatalf("status listen %s, want %s", got, want)
	}
}

// TestMappingStatusInstances: a group dial mapping's /status names the
// machines its sessions used, the most recent first, at most maxInstances;
// a machine dial's names none (it has one).
func TestMappingStatusInstances(t *testing.T) {
	t.Parallel()
	m := &Mapping{Name: "db", Target: transportcli.Dest{Name: svcname.Name{Where: "db", Service: "pg"}}}
	at := time.Unix(1000, 0)
	for i, machine := range []string{"web-1", "web-2", "web-1"} {
		m.usedLocked(machine, at.Add(time.Duration(i)*time.Second))
	}
	got := m.Status().Instances
	if len(got) != 2 || got[0].Machine != "web-1" || got[0].Sessions != 2 || got[1].Machine != "web-2" || got[1].Sessions != 1 {
		t.Fatalf("instances %+v, want web-1 (2) then web-2 (1)", got)
	}
	for i := range maxInstances + 1 {
		m.usedLocked("m-"+string(rune('a'+i)), at.Add(time.Hour+time.Duration(i)*time.Second))
	}
	if got := m.Status().Instances; len(got) != maxInstances || got[len(got)-1].Machine != "m-b" {
		t.Fatalf("instances %d, last %q: want %d, the oldest dropped", len(got), got[len(got)-1].Machine, maxInstances)
	}
	machineDial := &Mapping{Name: "db", Target: transportcli.Dest{Name: svcname.Name{Where: "web-1", Service: "pg"}}}
	machineDial.usedLocked("", at) // a machine dial's session names no instance
	if got := machineDial.Status().Instances; got != nil {
		t.Fatalf("machine dial instances %+v, want none", got)
	}
}
