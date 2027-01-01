// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build relaytrace

package session

import (
	"log/slog"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
)

// TestTraceGiveUpOfMuteAgent: a visitor's session whose end a connected
// agent never acks is recorded waiting for the ack (AwaitAck) and given up
// at the idle bound (GiveUp), its abort frame that step; scripts/spec.sh
// dptraces checks the trace against spec/Trace.tla (RELAYTRACE names
// the directory it is written to).
func TestTraceGiveUpOfMuteAgent(t *testing.T) {
	t.Parallel()
	dir := os.Getenv("RELAYTRACE")
	if dir == "" {
		dir = t.TempDir()
	}
	synctest.Test(t, func(t *testing.T) {
		a := NewTCPAgentStream()
		f, err := os.CreateTemp(dir, "datapath-giveup-*.ndjson")
		if err != nil {
			t.Fatal(err)
		}
		a.tr = &traceStreamState{f: f}
		traceStep(a.tr, traceEvent{Ev: "Up", N: a.cr.Window(), W: a.cr.PeerWindow()})
		m := newMuteAgent(a)
		d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
		client, relay := net.Pipe()
		ended := make(chan struct{})
		go func() { defer close(ended); _ = d.handleLocalConn(relay, TCPEndpoint{AgentID: "agent"}, a) }()
		_ = client.Close() // the client's half close (its only end on a pipe)
		synctest.Wait()
		a.Mu.Lock()
		ids := slices.Collect(maps.Keys(a.Sessions))
		a.Mu.Unlock()
		if len(ids) != 1 {
			t.Fatalf("%d sessions, want 1", len(ids))
		}
		half := &pb.TCPData{SessionId: ids[0], Close: true, Half: true} // the agent's, never acked
		_ = traceRecv(a, half, func() error { a.Dispatch(half); return nil })
		synctest.Wait()
		time.Sleep(endAckIdle)
		<-ended
		synctest.Wait() // the agent took every frame
		if got := m.aborts(); got != 1 {
			t.Fatalf("%d sessions closed toward the agent, want 1", got)
		}
		m.end()
		traceDown(a)
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		got := string(b)
		for _, want := range []string{`{"ev":"AwaitAck","s":"` + ids[0] + `"`, `{"ev":"GiveUp","s":"` + ids[0] + `"`} {
			if !strings.Contains(got, want) {
				t.Errorf("trace has no %s:\n%s", want, got)
			}
		}
		if strings.Contains(got, `"ev":"Abort"`) {
			t.Errorf("the give-up's abort frame recorded as an Abort too:\n%s", got)
		}
	})
}
