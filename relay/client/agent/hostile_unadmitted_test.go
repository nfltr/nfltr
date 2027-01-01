// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"log/slog"
	"runtime"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// TestRelayCannotHoldUnboundedUnadmittedSessions: a session of a service
// in organisation mode costs the agent a goroutine, a queue and a TLS
// server state from its open frame on, before any client proved anything.
// The relay writes the open frames, so the number it may hold at once
// must be the agent's bound, not the relay's: here a relay opens 20,000
// sessions on one ConnectTCP stream and sends none of them a byte.
func TestRelayCannotHoldUnboundedUnadmittedSessions(t *testing.T) {
	t.Parallel()
	const (
		opened = 20000
		bound  = 4096 // generous: any bound of the agent's own passes
	)
	synctest.Test(t, func(t *testing.T) {
		o := newTestOrg(t)
		org := o.agentOrg(o.machine(t, "web", []string{"web"}, time.Hour, false))
		table, err := NewServiceTable([]Service{{Name: "db", Kind: agentservices.TCP, Queue: NewSessionQueue(4), E2EE: agentservices.E2EEOn, Org: org}})
		if err != nil {
			t.Fatal(err)
		}
		st := &fakeRelayStream{in: make(chan *pb.TCPData), stop: make(chan struct{}), closed: map[string]bool{}}
		growth := &tcpStreamGrowth{}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- serveTCPStream(ctx, st, sessionTargets{services: table, agent: "web"}, nil, nil, slog.New(slog.DiscardHandler), growth, nil)
		}()
		defer func() { cancel(); close(st.stop); <-done }()
		synctest.Wait()
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		g0 := runtime.NumGoroutine()

		for i := range opened {
			st.feed(&pb.TCPData{SessionId: "s" + strconv.Itoa(i), TargetAddr: "db", Open: true, E2Ee: true, Answer: true})
		}
		synctest.Wait() // every session waits for its client's first TLS record; no time has passed

		held := int(growth.active.Load())
		runtime.GC()
		runtime.ReadMemStats(&after)
		grew := int64(after.HeapAlloc+after.StackInuse) - int64(before.HeapAlloc+before.StackInuse)
		if held > bound {
			t.Errorf("a relay opened %d organisation sessions on one stream and sent none a byte: the agent holds %d of them at once (%d goroutines more, heap and stacks +%d KiB, about %d bytes a session), each for the 10 s handshake bound; want at most %d held, the rest refused",
				opened, held, runtime.NumGoroutine()-g0, grew>>10, grew/int64(max(held, 1)), bound)
		}
	})
}
