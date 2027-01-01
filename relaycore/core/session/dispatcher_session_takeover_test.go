// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/connend"
	"github.com/nfltr/nfltr/relay/client/rpcclient"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// A second ConnectHTTP of an agent ID with the same credential takes the
// agent over and the replaced session is told (FailedPrecondition, which
// clients treat as final); one with another credential is refused
// (AlreadyExists) and the holder stays (spec/Takeover.tla Connect,
// Notice, Stop; its trace is checked by make spec-traces).
func TestConnectHTTPTakeover(t *testing.T) {
	t.Parallel()
	d, cancel := newTestDispatcher(t)
	defer cancel()
	client, ctx := dialDispatcher(t, serveDispatcherAs(t, d, "agent-1"))
	connect := func(token string) (pb.Dispatcher_ConnectHTTPClient, context.CancelFunc) {
		ctx, stop := context.WithCancel(metadata.AppendToOutgoingContext(ctx, "x-nfltr-token", token))
		s, err := client.ConnectHTTP(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return s, stop
	}
	accepted := func(s pb.Dispatcher_ConnectHTTPClient) {
		t.Helper()
		if h, err := s.Header(); err != nil || len(h.Get("x-resolved-agent-id")) == 0 {
			t.Fatalf("not accepted: %v %v", h, err)
		}
	}
	first, stopFirst := connect("key-1")
	defer stopFirst()
	accepted(first)
	second, stopSecond := connect("key-1")
	accepted(second)
	if _, err := first.Recv(); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("the replaced session ended with %v, want the replaced status", err)
	}
	other, stopOther := connect("key-2")
	defer stopOther()
	if _, err := other.Recv(); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("another credential: %v, want AlreadyExists", err)
	}
	if !agentConnected(d, "agent-1") {
		t.Fatal("the refusal ended the holder")
	}
	stopSecond()
	waitUntil(t, func() bool { return !agentConnected(d, "agent-1") }, func() string { return "the stopped session stayed" })
	third, stopThird := connect("key-2") // the agent is free again
	defer stopThird()
	accepted(third)
}

// failingProcesses is a directory whose records of agents' processes cannot
// be read.
type failingProcesses struct {
	directory.IPInventory
	directory.ProcessIndex
}

func (failingProcesses) Replaced(context.Context, string, string, dataplane.Instance) (bool, error) {
	return false, errors.New("the store is down")
}

// TestReconnectOfAReplacedProcess: a process that another one replaced
// hears it when it connects again as one a relay took before, whether the
// other one is connected then or not; the name stays where it is. A new
// process is always taken, and so are the newest one's reconnect, one of a
// process that names itself to no relay (an earlier version) and one the
// directory knows nothing of (spec/Takeover.tla Reconnect,
// NameStaysWithNewest).
func TestReconnectOfAReplacedProcess(t *testing.T) {
	t.Parallel()
	type process struct {
		i   dataplane.Instance
		key string
	}
	a, b, c := process{dataplane.NewInstance(), "key-1"}, process{dataplane.NewInstance(), "key-1"}, process{dataplane.NewInstance(), "key-1"}
	other, old := process{dataplane.NewInstance(), "key-2"}, process{key: "key-1"}
	type step struct {
		what   string
		p      process
		again  bool
		want   codes.Code // OK: taken
		leaves bool       // its session ends before the next step
	}
	for name, steps := range map[string][]step{
		"while the newer one is connected": {
			{"a new", a, false, codes.OK, true}, {"b new", b, false, codes.OK, false},
			{"a again", a, true, codes.FailedPrecondition, false}, {"a again, later", a, true, codes.FailedPrecondition, false},
		},
		"while its own session is up here": {
			{"a new", a, false, codes.OK, false}, {"a again", a, true, codes.OK, false}, {"b new", b, false, codes.OK, false},
			{"a again", a, true, codes.FailedPrecondition, false},
		},
		"while nobody is connected": {
			{"a new", a, false, codes.OK, true}, {"b new", b, false, codes.OK, true},
			{"a again", a, true, codes.FailedPrecondition, false}, {"b again", b, true, codes.OK, true},
			{"a again", a, true, codes.FailedPrecondition, false}, {"c new", c, false, codes.OK, true},
			{"b again", b, true, codes.FailedPrecondition, false},
		},
		"started new": {
			{"a new", a, false, codes.OK, true}, {"b new", b, false, codes.OK, false}, {"a new", a, false, codes.OK, false},
			{"b again", b, true, codes.FailedPrecondition, false},
		},
		"another credential replaces nobody": {
			{"a new", a, false, codes.OK, true}, {"other new", other, false, codes.OK, true}, {"a again", a, true, codes.OK, false},
			{"other again", other, true, codes.AlreadyExists, false},
		},
		"an earlier version": {
			{"b new", b, false, codes.OK, true}, {"old", old, true, codes.OK, true}, {"b again", b, true, codes.FailedPrecondition, false},
		},
		"unknown to the directory": {
			{"a again", a, true, codes.OK, true}, {"b again", b, true, codes.OK, true}, {"a again", a, true, codes.OK, false},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d, cancel := newTestDispatcher(t)
			defer cancel()
			inv, err := directory.NewIPInventory(slog.New(slog.DiscardHandler), directory.NewMemoryCache(), time.Second, "127.0.0.1", directory.GetDispatcherCacheKey)
			if err != nil {
				t.Fatal(err)
			}
			d.IPInventory = inv
			client, ctx := dialDispatcher(t, serveDispatcherAs(t, d, "agent-1"))
			for _, s := range steps {
				kv := []string{"x-nfltr-token", s.p.key}
				if !s.p.i.IsZero() {
					kv = append(kv, agentwire.InstanceHeader, s.p.i.Header())
				}
				if s.again {
					kv = append(kv, agentwire.ReconnectKey, "1")
				}
				sctx, stop := context.WithCancel(metadata.AppendToOutgoingContext(ctx, kv...))
				defer stop()
				st, err := client.ConnectHTTP(sctx)
				if err != nil {
					t.Fatal(err)
				}
				if h, err := st.Header(); err == nil && len(h.Get("x-resolved-agent-id")) > 0 {
					if s.want != codes.OK {
						t.Fatalf("%s: taken, want %v", s.what, s.want)
					}
				} else if _, err := st.Recv(); status.Code(err) != s.want || s.want == codes.FailedPrecondition && !connend.IsSessionReplaced(err) {
					t.Fatalf("%s: %v, want %v", s.what, err, s.want)
				}
				if s.leaves {
					stop()
					waitUntil(t, func() bool { return !agentConnected(d, "agent-1") }, func() string { return s.what + ": its session stayed" })
				}
			}
		})
	}
	t.Run("the directory fails", func(t *testing.T) {
		d := &Dispatcher{Logger: slog.New(slog.DiscardHandler), IPInventory: failingProcesses{IPInventory: directory.NewNoOpInventory()}}
		if err := d.refuseReplaced(t.Context(), "agent-1", "key-1", a.i, true); status.Code(err) != codes.Unavailable {
			t.Fatalf("a reconnect: %v, want Unavailable: it may try again", err)
		}
		if err := d.refuseReplaced(t.Context(), "agent-1", "key-1", a.i, false); err != nil {
			t.Fatalf("a new process: %v", err)
		}
		if err := d.refuseReplaced(t.Context(), rpcclient.RelayAgentID, "key-1", a.i, true); err != nil {
			t.Fatalf("the relay's own agent, which each replica runs: %v", err)
		}
	})
}
