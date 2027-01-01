// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/directory"
	"google.golang.org/grpc"
)

// A stop that wins the race with serving (the context ended before the
// port was served: grpc.ErrServerStopped) is a clean stop, as a stop
// during serving is (ExampleServe in compose flaked on it under load).
func TestServeAgentsStopBeforeServe(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	stopped := make(chan struct{})
	serve := func(l net.Listener) error {
		<-stopped // serve only after the stop
		return s.Serve(l)
	}
	stopper := stopNotifier{s, stopped}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d := NewDispatcher(context.Background(), slog.New(slog.DiscardHandler), nil, nil,
		directory.NewNoOpInventory(), directory.NewNoOpInventory(), time.Second)
	c := &Core{Dispatcher: d}
	err = c.ServeAgents(ctx, slog.New(slog.DiscardHandler), stopper, serve, l, nil, time.Second,
		func(time.Duration) time.Duration { return 0 })
	if err != nil {
		t.Fatalf("ServeAgents stopped before serving: %v", err)
	}
}

type stopNotifier struct {
	*grpc.Server
	stopped chan struct{}
}

func (s stopNotifier) GracefulStop() { s.Server.GracefulStop(); close(s.stopped) }

// TestAgentBeforeTheAgentPortServes: an agent registered before the agent
// port serves (the relay's own in-process agents are) reads the registry of
// addresses with no account in its receive loop, so serving writes nothing it
// reads (run with -race).
func TestAgentBeforeTheAgentPortServes(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(ctx, slog.New(slog.DiscardHandler), nil, nil,
		directory.NewNoOpInventory(), directory.NewNoOpInventory(), time.Second,
		DispatcherConfig{HeartbeatRecvThreshold: time.Minute, ConnectedAgentsThreshold: 10})
	c := &Core{Dispatcher: d}
	c.PublishDispatcher()
	if c.PublishedDispatcher.Load() != d || d.nf1anon == nil {
		t.Fatal("the published dispatcher holds no registry of addresses with no account")
	}
	loop := NewInternalAgentLoopback(ctx, "relay-self")
	defer d.RegisterInternalAgent(ctx, "relay-self", loop.DispatcherSide())()
	s := grpc.NewServer()
	served := make(chan struct{})
	serve := func(l net.Listener) error { close(served); return s.Serve(l) }
	go func() { <-served; cancel() }()
	if err := c.ServeAgents(ctx, slog.New(slog.DiscardHandler), s, serve, l, nil, time.Second,
		func(time.Duration) time.Duration { return 0 }); err != nil {
		t.Fatal(err)
	}
}
