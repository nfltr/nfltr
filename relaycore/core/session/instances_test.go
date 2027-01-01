// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/session/sessiontest/fake"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// process is an agent process's ConnectTCP stream that keeps the opens it
// gets.
type process struct {
	fake.EndableStream
	i     dataplane.Instance
	opens chan *pb.TCPData
	ended chan error // RegisterStream's return
}

func (a *process) Send(f *pb.TCPData) error {
	if f.GetOpen() {
		a.opens <- f
	}
	return nil
}

func (a *process) Recv() (*pb.TCPData, error) { <-a.End; return nil, io.EOF }

// connectProcess registers a stream of a new process of agent on d; it
// returns once the stream is found by its instance, or ended. In a bubble.
func connectProcess(t *testing.T, d *TCPDispatcher, agent string, drains bool, rids ...[agentservices.RIDSize]byte) *process {
	t.Helper()
	a := &process{i: dataplane.NewInstance(), opens: make(chan *pb.TCPData, 16), ended: make(chan error, 1),
		EndableStream: fake.EndableStream{End: make(chan struct{})}}
	a.Ctx = metadata.NewIncomingContext(t.Context(), metadata.Join(fake.AgentMD(), metadata.Pairs(dataplane.InstanceHeader, a.i.Header())))
	go func() { a.ended <- d.registerPrimary(agent, a, directory.Session{}, nil, drains) }()
	synctest.Wait()
	if as := d.instanceStream(TCPEndpoint{AgentID: agent, Instance: a.i}); as != nil {
		d.Mu.Lock()
		for _, rid := range rids {
			as.nf1 = map[[agentservices.RIDSize]byte]string{rid: "clip-of-" + agent}
		}
		d.Mu.Unlock()
	}
	return a
}

// soon is ch's next value, once every goroutine of the bubble waits.
func soon[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	synctest.Wait()
	select {
	case v := <-ch:
		return v
	default:
		t.Fatalf("%s: nothing came", what)
		panic("unreachable")
	}
}

// TestInstanceOpensOnlyItsAgent: a re-attach goes to the process it names,
// also when a newer one has the agent, and to no process of another agent
// or address: an instance is a route within what the caller may open
// anyway, not a right (mutants route-to-newest, instance-any-agent,
// instance-any-address). The replica that has the process checks it
// again for a session of another replica.
func TestInstanceOpensOnlyItsAgent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
		rid, other := [agentservices.RIDSize]byte{1}, [agentservices.RIDSize]byte{2}
		old := connectProcess(t, d, "a", false, rid)
		newest := connectProcess(t, d, "a", false)
		b := connectProcess(t, d, "b", false, other)

		for _, tc := range []struct {
			name string
			ep   TCPEndpoint
			to   *process // nil: refused
		}{
			{"the replaced process", TCPEndpoint{AgentID: "a", TargetAddr: ReattachService, Instance: old.i}, old},
			{"the newest process", TCPEndpoint{AgentID: "a", TargetAddr: ReattachService, Instance: newest.i}, newest},
			{"another agent's process", TCPEndpoint{AgentID: "a", TargetAddr: ReattachService, Instance: b.i}, nil},
			{"no process", TCPEndpoint{AgentID: "a", TargetAddr: ReattachService, Instance: dataplane.NewInstance()}, nil},
			{"an address's process", TCPEndpoint{NF1: rid, NF1Reattach: true, Instance: old.i}, old},
			{"an address the process does not serve", TCPEndpoint{NF1: rid, NF1Reattach: true, Instance: newest.i}, nil},
			{"another address's process", TCPEndpoint{NF1: rid, NF1Reattach: true, Instance: b.i}, nil},
		} {
			h, err := d.findHolder(t.Context(), tc.ep)
			if tc.to == nil {
				if !errors.Is(err, errInstanceGone) {
					t.Errorf("%s: found %q (%v), want it refused", tc.name, h.agent, err)
				}
			} else if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			} else {
				s, _, err := d.onwardHolder(t.Context(), tc.ep, h)
				if err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				if f := soon(t, tc.name, tc.to.opens); tc.ep.NF1 == rid && f.GetTargetAddr() != "clip-of-a" {
					t.Errorf("%s: opened %q, want the process's own service", tc.name, f.GetTargetAddr())
				}
				_ = s.Close()
			}
			if tc.ep.AgentID == "" {
				tc.ep.AgentID = "a" // as the opening replica resolved it
			}
			o, in := chainPair(t)
			go d.ServeLinkTCP(in, tc.ep)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			err = o.Answered(ctx)
			cancel()
			if ab, ok := errors.AsType[*link.Abort](err); tc.to == nil && (!ok || answerReason(ab) != relayv1.ErrorReason_ERROR_REASON_INSTANCE_GONE) {
				t.Errorf("%s, from another replica: %v, want INSTANCE_GONE", tc.name, err)
			}
			if tc.to != nil {
				_ = soon(t, tc.name+", from another replica", tc.to.opens)
			}
			_ = o.Close()
		}

		// An address's open says what it is for, so that a control exchange
		// waits behind no bulk data.
		inv, err := directory.NewIPInventory(slog.New(slog.DiscardHandler), directory.NewMemoryCache(), time.Second, "", directory.GetDispatcherCacheKey, directory.WithPodIP("10.0.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		c := &Core{Dispatcher: &Dispatcher{Agents: &AgentTable{}, IPInventory: inv, Logger: slog.New(slog.DiscardHandler)}, TCPDispatcher: d,
			Reach: func(context.Context, identity.Principal, Target) (string, string, error) { return "", "", ErrRefused }}
		for _, control := range []bool{true, false} {
			out, err := c.Open(t.Context(), identity.Principal{}, Target{NF1: rid, E2EE: true, NF1Control: control, NF1Reattach: !control, Instance: old.i})
			if err != nil {
				t.Fatal(err)
			}
			if f := soon(t, "the process's open", old.opens); f.GetNf1Control() != control || f.GetNf1Reattach() == control {
				t.Errorf("control %v: the process's open says %v, %v", control, f.GetNf1Control(), f.GetNf1Reattach())
			}
			_ = out.Session.Close()
			out.Release()
		}
		for _, p := range []*process{old, newest, b} {
			close(p.End)
			_ = soon(t, "a stream's end", p.ended)
		}
	})
}

// TestInstanceIsForASessionsOpens: only an open for a session that is up
// may name a process.
func TestInstanceIsForASessionsOpens(t *testing.T) {
	t.Parallel()
	c := &Core{TCPDispatcher: NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil),
		Reach: func(context.Context, identity.Principal, Target) (string, string, error) { return "a", "22", nil }}
	i := dataplane.NewInstance()
	for name, tc := range map[string]struct {
		t    Target
		want relayv1.ErrorReason
	}{
		"a service":           {Target{Agent: "a", Service: "ssh", E2EE: true, Instance: i}, relayv1.ErrorReason_ERROR_REASON_INVALID_ARGUMENT},
		"an address":          {Target{NF1: [agentservices.RIDSize]byte{1}, E2EE: true, Instance: i}, relayv1.ErrorReason_ERROR_REASON_INVALID_ARGUMENT},
		"a plain direct open": {Target{Agent: "a", Service: ReattachService, Instance: i}, relayv1.ErrorReason_ERROR_REASON_INVALID_ARGUMENT},
		"a re-attach":         {Target{Agent: "a", Service: ReattachService, E2EE: true, Instance: i}, relayv1.ErrorReason_ERROR_REASON_INSTANCE_GONE},
	} {
		_, err := c.Open(t.Context(), identity.Principal{}, tc.t)
		if r, ok := errors.AsType[*Refusal](err); !ok || r.Reason != tc.want {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

// TestDrainingProcessTakesOnlyItsSessions: a process that finishes its
// sessions and dialled again is found by its instance alone: the agent's
// name, its record and its new sessions stay with the process that took it
// over (spec/Takeover.tla NameStaysWithNewest, mutant redial-takes-name).
func TestDrainingProcessTakesOnlyItsSessions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
		newest := connectProcess(t, d, "a", false)
		named := d.agentStream("a")
		old := connectProcess(t, d, "a", true)
		if as := d.agentStream("a"); as != named || as.instance != newest.i {
			t.Fatal("a draining process took the agent's name")
		}
		if as := d.instanceStream(TCPEndpoint{AgentID: "a", Instance: old.i}); as == nil || as == named {
			t.Fatalf("a draining process is not found: %v", as)
		}
		ps := []*process{old}
		for len(ps) < maxDraining {
			ps = append(ps, connectProcess(t, d, "a", true))
		}
		if err := soon(t, "one draining process too many", connectProcess(t, d, "a", true).ended); status.Code(err) != codes.ResourceExhausted {
			t.Errorf("draining process %d: %v, want ResourceExhausted", maxDraining+1, err)
		}
		unnamed := &process{EndableStream: fake.EndableStream{End: make(chan struct{})}}
		if err := d.registerPrimary("a", unnamed, directory.Session{}, nil, true); status.Code(err) != codes.InvalidArgument {
			t.Errorf("a draining process that names none: %v, want InvalidArgument", err)
		}
		for _, p := range append(ps, newest) {
			close(p.End)
			_ = soon(t, "a stream's end", p.ended)
		}
		if len(d.instances) != 0 || len(d.bound) != 0 {
			t.Errorf("%d instances, %d tokens left once every stream ended", len(d.instances), len(d.bound))
		}
		if _, err := d.findHolder(t.Context(), TCPEndpoint{AgentID: "a", Instance: old.i}); !errors.Is(err, errInstanceGone) {
			t.Errorf("a process that left: %v, want gone at once", err)
		}
	})
}

// TestInstanceRecordOutlivesItsTTL: the shared directory says where a
// process is for as long as its stream lasts, a draining one's too (it
// renews no agent's record), and no longer.
func TestInstanceRecordOutlivesItsTTL(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		store := directory.NewMemoryCache()
		at := func(host string) directory.IPInventory {
			inv, err := directory.NewIPInventory(slog.New(slog.DiscardHandler), store, time.Second, "", directory.GetStreamerCacheKey, directory.WithPodIP(host))
			if err != nil {
				t.Fatal(err)
			}
			return inv
		}
		d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, at("10.0.0.1"))
		d.Links = linkOpenerFunc(func(context.Context, TCPEndpoint) (PeerSession, error) { return nil, errors.New("none") })
		elsewhere := at("10.0.0.2").(directory.InstanceIndex)
		p := connectProcess(t, d, "a", true)
		for range 3 {
			if host, agent, err := elsewhere.InstanceHolder(t.Context(), p.i); host != "10.0.0.1" || agent != "a" || err != nil {
				t.Fatalf("another replica finds the process at %q, agent %q, %v", host, agent, err)
			}
			<-time.After(instanceTTL)
		}
		close(p.End)
		_ = soon(t, "a stream's end", p.ended)
		if _, _, err := elsewhere.InstanceHolder(t.Context(), p.i); !errors.Is(err, directory.ErrAgentNotConnected) {
			t.Fatalf("a process whose stream ended: %v, want not connected", err)
		}
	})
}
