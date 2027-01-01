// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"sync"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/agent"
)

// A relay agent's transports (nfltr up, http, tcp), read from agent.Stats
// at scrape time and served on nfltr up's status endpoint's /metrics.
// The labels are fixed sets: transport, reason, from and to.
var (
	agents = newAgentCollector()

	agentPingRTT = newHistogramVec(HistogramOpts{
		Namespace: "nfltr", Subsystem: "agent", Name: "link_ping_rtt_seconds",
		Help:    "Round trip of the agent's link pings, per transport (tcp: the agent link).",
		Buckets: SecondsBuckets,
	}, []string{"transport"})
)

// agentTransports are agent.Stats' transports, as labels.
var agentTransports = [3]string{"tcp", "quic", "grpc"}

// agentReading is what the families read from one agent.Stats.
type agentReading struct {
	conns      [3]int64
	stall      [3]time.Duration
	reconnects [4]uint64 // move, drain, lost, dial_error
	fallbacks  [2]uint64 // quic to tcp, link to grpc
}

func readAgent(s agent.Stats) agentReading {
	var r agentReading
	for i, t := range [3]agent.TransportStats{s.TCP, s.QUIC, s.GRPC} {
		r.conns[i], r.stall[i] = t.Conns, t.CreditWait
	}
	r.reconnects = [4]uint64{s.Reconnects.Move, s.Reconnects.Drain, s.Reconnects.Lost, s.Reconnects.DialError}
	r.fallbacks = [2]uint64{s.Fallbacks.QUICToTCP, s.Fallbacks.LinkToGRPC}
	return r
}

func (r *agentReading) add(o agentReading) {
	for i := range r.conns {
		r.conns[i] += o.conns[i]
		r.stall[i] += o.stall[i]
	}
	for i := range r.reconnects {
		r.reconnects[i] += o.reconnects[i]
	}
	r.fallbacks[0] += o.fallbacks[0]
	r.fallbacks[1] += o.fallbacks[1]
}

// agentCollector sums the Stats of the process's live agents and the last
// reading of the ended ones (counters only: an ended agent holds no
// connection), so no counter goes back. Nothing runs between scrapes.
type agentCollector struct {
	mu    sync.Mutex
	live  map[*func() agent.Stats]struct{}
	ended agentReading
}

func newAgentCollector() *agentCollector {
	c := &agentCollector{}
	collect(c.collect)
	return c
}

// The families the collector computes at each scrape.
var agentDescs = [4]*Desc{
	NewDesc("nfltr_agent_link_up", "The agent's connections up, per transport: agent-link connections (tcp, quic), relay connections the relay accepted (grpc).", []string{"transport"}, "gauge"),
	NewDesc("nfltr_agent_link_stall_seconds_total", "Time the agent's senders waited for the relay's credit, per transport.", []string{"transport"}, "counter"),
	NewDesc("nfltr_agent_reconnects_total", "The agent's new relay connections, by why the one before ended: move (the relay asked it to move), drain (the relay let it go), lost (it broke), dial_error (a redial failed, each attempt).", []string{"reason"}, "counter"),
	NewDesc("nfltr_agent_transport_fallbacks_total", "Agent links that did not connect the way first tried: quic to tcp, link to grpc (sessions stayed on the gRPC streams).", []string{"from", "to"}, "counter"),
}

func (c *agentCollector) collect(emit func(*Desc, float64, ...string)) {
	c.mu.Lock()
	if len(c.live) == 0 && c.ended == (agentReading{}) {
		c.mu.Unlock()
		return // no agent in this process: no series
	}
	r := c.ended
	for read := range c.live {
		r.add(readAgent((*read)()))
	}
	c.mu.Unlock()
	d := agentDescs
	for i, t := range agentTransports {
		emit(d[0], float64(r.conns[i]), t)
		emit(d[1], r.stall[i].Seconds(), t)
	}
	for i, why := range [4]string{"move", "drain", "lost", "dial_error"} {
		emit(d[2], float64(r.reconnects[i]), why)
	}
	emit(d[3], float64(r.fallbacks[0]), "quic", "tcp")
	emit(d[3], float64(r.fallbacks[1]), "link", "grpc")
}

// TrackAgent counts an agent's Stats (its Stats method) in the nfltr_agent_*
// families while it runs; the returned func ends that, keeping its last
// counters.
func TrackAgent(stats func() agent.Stats) (untrack func()) {
	agents.mu.Lock()
	if agents.live == nil {
		agents.live = map[*func() agent.Stats]struct{}{}
	}
	agents.live[&stats] = struct{}{}
	agents.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			last := readAgent(stats())
			last.conns = [3]int64{}
			agents.mu.Lock()
			delete(agents.live, &stats)
			agents.ended.add(last)
			agents.mu.Unlock()
		})
	}
}

// AgentLinkObserver is agent.WithLinkObserver's func: it observes the
// pings' round trips of the agent's link connections.
func AgentLinkObserver(transport string) link.Observer {
	return agentObserver{rtt: agentPingRTT.WithLabelValues(transport)}
}

type agentObserver struct {
	link.NopObserver
	rtt *Histogram
}

func (o agentObserver) PingRTT(d time.Duration) { o.rtt.Observe(d.Seconds()) }
