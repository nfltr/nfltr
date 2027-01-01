// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/nfltr/link/peerlink"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// A session's re-attach finds the process that holds it (spec/Takeover.tla
// Reattach, ReattachReachesHolder). A client whose path to an agent died
// opens the session again through the relay, in a TLS handshake of its own
// with the process that answers: the relay can play it to no second one.
// Only the process that holds the session can take it, and it need not be
// the agent's newest: while a rolling update's new process took the agent
// over (--replace) the old one drains its sessions, and several agents may
// serve one nf1 address. So each agent process names itself on its
// connections (dataplane.InstanceHeader), the client's open names the
// process (pb.TCPData.instance), and the open goes to a connection of that
// process or is refused at once, INSTANCE_GONE: never to another process.
//
// The instance is a route, not a right. The caller's reach of the agent (or
// its address) is checked first, as for any open, and the process must be
// that agent's, or serve that address: an instance opens no other agent
// (mutants instance-any-agent, instance-any-address).
//
// On a relay of several replicas the shared directory says which replica
// has the process (directory.InstanceIndex), written as its stream
// registers and removed as it ends. Its replica checks all of the above
// again. A replica that died leaves its record until the process connects
// elsewhere or instanceTTL passed: an open sent there is refused as an
// unreachable replica, and the client asks again.

// ReattachService is the reserved service of direct paths (relay client
// agent.DirectServiceName): control exchanges and re-attaches.
const ReattachService = "nfltr-direct"

// InstanceGone is INSTANCE_GONE's message.
const InstanceGone = "the relay has no connection of the process that holds this session"

// errInstanceGone: no connection of the process an open names is here or
// on another replica.
var errInstanceGone = errors.New(InstanceGone)

const (
	// instanceTTL is how long the directory keeps the replica of a process
	// whose stream stopped rewriting it (every third of it).
	instanceTTL = 15 * time.Minute
	// instanceCheck is how often a stream looks whether its record is due,
	// so that a write that failed is soon tried again.
	instanceCheck = time.Minute
	// maxDraining is the most draining processes' streams of one agent
	// here at once: a rolling update leaves one.
	maxDraining = 8
)

// ofSession reports whether t may be for a session that is up: its
// re-attach, or its direct path's control exchange, whose connection
// carries the session only to the process that holds it.
func (t Target) ofSession() bool {
	if t.NF1 != ([agentservices.RIDSize]byte{}) {
		return t.NF1Reattach || t.NF1Control
	}
	return t.Service == ReattachService && t.E2EE
}

// instanceOf is the process a ConnectTCP stream's connection names.
func instanceOf(ctx context.Context) dataplane.Instance {
	return dataplane.ParseInstance(metadata.ValueFromIncomingContext(ctx, dataplane.InstanceHeader))
}

// addInstanceLocked and removeInstanceLocked keep d.instances with the
// primary streams here, in or out of the rotation (a replaced process's
// yielded stream takes its re-attaches until it ends). Under d.Mu.
func (d *TCPDispatcher) addInstanceLocked(as *tcpAgentStream) {
	if !as.instance.IsZero() {
		d.instances[as.instance] = append(d.instances[as.instance], as)
	}
}

func (d *TCPDispatcher) removeInstanceLocked(as *tcpAgentStream) {
	rest := slices.DeleteFunc(d.instances[as.instance], func(s *tcpAgentStream) bool { return s == as })
	if len(rest) == 0 {
		delete(d.instances, as.instance)
	} else {
		d.instances[as.instance] = rest
	}
}

// enterInstance registers a draining process's stream for its instance
// alone (registerPrimary).
func (d *TCPDispatcher) enterInstance(as *tcpAgentStream) error {
	if as.instance.IsZero() {
		return status.Errorf(codes.InvalidArgument, "%s without %s", dataplane.DrainHeader, dataplane.InstanceHeader)
	}
	d.Mu.Lock()
	defer d.Mu.Unlock()
	n := 0
	for _, streams := range d.instances {
		for _, s := range streams {
			if s.drains && s.agent == as.agent {
				n++
			}
		}
	}
	if n >= maxDraining {
		return status.Errorf(codes.ResourceExhausted, "an agent has at most %d processes finishing their sessions here", maxDraining)
	}
	d.addInstanceLocked(as)
	d.bound[as.token] = as
	return nil
}

// instanceStream is the newest stream here of the process ep names, when
// that process is ep's agent and, for an nf1 address, declared it.
func (d *TCPDispatcher) instanceStream(ep TCPEndpoint) *tcpAgentStream {
	d.Mu.RLock()
	defer d.Mu.RUnlock()
	for _, as := range slices.Backward(d.instances[ep.Instance]) {
		if ep.AgentID != "" && as.agent != ep.AgentID {
			continue
		}
		if ep.NF1 != ([agentservices.RIDSize]byte{}) && !as.declaresNF1(ep.NF1) {
			continue
		}
		return as
	}
	return nil
}

// instanceIndex is the shared directory's index of processes, nil on a
// single relay.
func (d *TCPDispatcher) instanceIndex() directory.InstanceIndex {
	if d.Links == nil {
		return nil
	}
	idx, _ := d.streamerIPInventory.(directory.InstanceIndex)
	return idx
}

// putInstance writes that as's process is on this replica. A write that
// failed is tried again at the stream's next instanceCheck.
func (d *TCPDispatcher) putInstance(as *tcpAgentStream) {
	idx := d.instanceIndex()
	if idx == nil || as.instance.IsZero() {
		return
	}
	if err := idx.PutInstance(context.Background(), as.instance, as.agent, instanceTTL); err != nil {
		d.logger.Debug("tcp tunnel: writing where an agent process is failed", "agent_id", as.agent, "error", err)
		return
	}
	as.instanceAt = time.Now()
}

// dropInstance removes as's process's record once as, which ended, was its
// last stream here. One that registered meanwhile writes it again.
func (d *TCPDispatcher) dropInstance(as *tcpAgentStream) {
	idx := d.instanceIndex()
	if idx == nil || as.instance.IsZero() {
		return
	}
	here := func() bool {
		d.Mu.RLock()
		defer d.Mu.RUnlock()
		return len(d.instances[as.instance]) > 0
	}
	if here() {
		return
	}
	if err := idx.DeleteInstance(context.Background(), as.instance); err != nil {
		d.logger.Debug("tcp tunnel: removing where an agent process was failed", "agent_id", as.agent, "error", err)
	}
	if here() {
		d.putInstance(as)
	}
}

// addPinned adds a session to the stream a re-attach names, also one that
// takes no other session (yielded, draining), unless it ended.
func (a *tcpAgentStream) addPinned(id string, s *tcpSession) bool {
	add := func() bool {
		a.Mu.Lock()
		defer a.Mu.Unlock()
		select {
		case <-a.Done:
			return false
		default:
		}
		a.Sessions[id] = s
		a.opened++
		return true
	}
	ok := false
	if traceOn {
		ok = traceTCPStep(a, "PlaceTCP", id, add)
	} else {
		ok = add()
	}
	if ok {
		a.openCredit(id, s) // before the open frame
	}
	return ok
}

// instanceHolder is where the process an open names is: its stream here, or
// the replica that has it.
type instanceHolder struct {
	as      *tcpAgentStream
	replica string
	agent   string
}

// findHolder is the holder ep names, here or on another replica:
// errInstanceGone when there is none.
func (d *TCPDispatcher) findHolder(ctx context.Context, ep TCPEndpoint) (instanceHolder, error) {
	if as := d.instanceStream(ep); as != nil {
		return instanceHolder{as: as, agent: as.agent}, nil
	}
	idx := d.instanceIndex()
	if idx == nil {
		return instanceHolder{}, errInstanceGone
	}
	replica, agent, err := idx.InstanceHolder(ctx, ep.Instance)
	switch {
	case errors.Is(err, directory.ErrUnavailable):
		return instanceHolder{}, err
	case err != nil, replica == "", ep.AgentID != "" && agent != ep.AgentID: // replica "": it was here, and ended
		return instanceHolder{}, errInstanceGone
	}
	return instanceHolder{replica: replica, agent: agent}, nil
}

// onwardHolder opens ep on h.
func (d *TCPDispatcher) onwardHolder(ctx context.Context, ep TCPEndpoint, h instanceHolder) (peerlink.Session, func(), error) {
	if h.as == nil {
		ep.AgentID, ep.Replica = h.agent, h.replica
		s, err := d.openLink(ctx, ep) // its replica checks the open again (ServeLinkTCP)
		if err != nil {
			return nil, nil, err
		}
		return answering(s, ep.Answer), nil, nil
	}
	if ep.NF1 != ([agentservices.RIDSize]byte{}) {
		ep.AgentID, ep.TargetAddr = h.as.agent, h.as.nf1[ep.NF1] // the holder's own declaration: another agent's may name it otherwise
	}
	return d.onwardLocal(ctx, ep, h.as)
}

// openInstance is Open of a re-attach to the process that holds the
// session, of an agent the caller reaches. The agent's record may say it
// is offline while that process is here (its successor went first), so the
// holder is looked for then too, once the caller's reach was checked.
func (c *Core) openInstance(ctx context.Context, caller identity.Principal, t Target) (Opened, error) {
	route, cancel := c.routeCtx(ctx)
	defer cancel()
	agentID, addr, offline := c.Reach(route, caller, t)
	r, _ := errors.AsType[*Refusal](offline)
	if offline != nil && (!errors.Is(offline, ErrOffline) || r == nil || r.AgentID == "") {
		return Opened{}, offline
	}
	if offline != nil {
		agentID, addr = r.AgentID, t.Service
	}
	ep := TCPEndpoint{AgentID: agentID, TargetAddr: addr, E2EE: t.E2EE, Answer: t.Answer, Caller: caller, Instance: t.Instance}
	if offline != nil && c.TCPDispatcher.recheck(ep) != nil {
		return Opened{}, offline
	}
	h, err := c.TCPDispatcher.findHolder(route, ep)
	if err == nil {
		var s peerlink.Session
		var release func()
		if s, release, err = c.TCPDispatcher.onwardHolder(route, ep, h); err == nil {
			return Opened{Session: s, AgentID: agentID, Release: release}, nil
		}
	}
	if errors.Is(err, errInstanceGone) && offline != nil {
		return Opened{}, offline // none of the agent's processes is connected: not this one's end
	}
	return Opened{}, holderRefusal(err, agentID, addr)
}

// openNF1Instance is openInstance of an nf1 address.
func (c *Core) openNF1Instance(ctx context.Context, t Target) (Opened, error) {
	route, cancel := c.routeCtx(ctx)
	defer cancel()
	ep := TCPEndpoint{E2EE: true, Answer: t.Answer, NF1: t.NF1, NF1Control: t.NF1Control, NF1Reattach: t.NF1Reattach, Instance: t.Instance}
	h, err := c.TCPDispatcher.findHolder(route, ep)
	if errors.Is(err, errInstanceGone) {
		return Opened{}, c.nf1InstanceGone(route, t.NF1)
	}
	if err != nil {
		return Opened{}, holderRefusal(err, "", "")
	}
	release := func() {}
	if t.Admit != nil {
		if release, err = t.Admit(h.agent); err != nil {
			return Opened{}, err
		}
	}
	s, done, err := c.TCPDispatcher.onwardHolder(route, ep, h)
	if err != nil {
		release()
		if errors.Is(err, errInstanceGone) {
			return Opened{}, c.nf1InstanceGone(route, t.NF1)
		}
		return Opened{}, holderRefusal(fmt.Errorf("nf1: %w", err), h.agent, "")
	}
	return Opened{Session: nf1Leg(s), AgentID: h.agent, Release: func() {
		if done != nil {
			done()
		}
		release()
	}}, nil
}

// nf1InstanceGone is the answer to an open whose process is gone: gone
// while another serves the address, else the one answer of an address
// nobody serves. It names no agent.
func (c *Core) nf1InstanceGone(ctx context.Context, rid [agentservices.RIDSize]byte) error {
	agents, err := c.Dispatcher.IPInventory.(directory.NF1Index).NF1Agents(ctx, rid) // openNF1 checked it
	if err != nil {
		return holderRefusal(directory.ErrUnavailable, "", "")
	}
	for _, agentID := range agents {
		services, connected := c.Dispatcher.AgentServices(agentID)
		if _, ok := agentservices.FindNF1(services, rid); connected && ok {
			return holderRefusal(errInstanceGone, "", "")
		}
	}
	return nf1NotServed()
}

// holderRefusal is Open's answer to err of a holder's lookup or dial.
func holderRefusal(err error, agentID, addr string) error {
	switch {
	case errors.Is(err, errInstanceGone):
		return &Refusal{Reason: relayv1.ErrorReason_ERROR_REASON_INSTANCE_GONE, Msg: InstanceGone, AgentID: agentID}
	case errors.Is(err, directory.ErrUnavailable):
		return &Refusal{Reason: relayv1.ErrorReason_ERROR_REASON_DIRECTORY_UNAVAILABLE, Msg: "the relay's directory is unavailable", AgentID: agentID}
	}
	return &DialError{AgentID: agentID, TargetAddr: addr, Err: err}
}

// routeCtx is ctx within the route budget.
func (c *Core) routeCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	budget := c.routeBudget
	if budget == 0 {
		budget = routeBudget
	}
	return context.WithTimeout(ctx, budget)
}
