// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
)

// TestAgentFamiliesSumLiveAgentsAndKeepEndedCounters: the families add up
// the process's live agents; an agent that ended leaves its counters (no
// counter goes back) but no connection. The families are the process's
// (WriteText), and the agents of a run before (go test -count) keep
// their counters: counters are read as the change from the start, the
// gauges absolute (no agent is live at the start).
func TestAgentFamiliesSumLiveAgentsAndKeepEndedCounters(t *testing.T) {
	stats := func(conns int64, lost uint64) func() agent.Stats {
		return func() agent.Stats {
			var s agent.Stats
			s.TCP.Conns, s.TCP.CreditWait = conns, 2*time.Second
			s.GRPC.Conns = 1
			s.Reconnects.Lost, s.Reconnects.DialError = lost, 1
			s.Fallbacks.QUICToTCP = 1
			return s
		}
	}
	const (
		upTCP = "nfltr_agent_link_up{transport=tcp,}"
		lost  = "nfltr_agent_reconnects_total{reason=lost,}"
	)
	start := scrape(t)
	end1 := TrackAgent(stats(1, 2))
	end2 := TrackAgent(stats(2, 3))
	t.Cleanup(end1) // a failed run leaves no live agent to the next
	t.Cleanup(end2)
	got := scrape(t)
	for key, want := range map[string]float64{
		upTCP:                                  3,
		"nfltr_agent_link_up{transport=grpc,}": 2,
		"nfltr_agent_link_up{transport=quic,}": 0,
	} {
		if got[key] != want {
			t.Errorf("%s = %v, want %v", key, got[key], want)
		}
	}
	for key, want := range map[string]float64{
		"nfltr_agent_link_stall_seconds_total{transport=tcp,}": 4,
		lost: 5,
		"nfltr_agent_reconnects_total{reason=dial_error,}":          2,
		"nfltr_agent_reconnects_total{reason=move,}":                0,
		"nfltr_agent_transport_fallbacks_total{from=quic,to=tcp,}":  2,
		"nfltr_agent_transport_fallbacks_total{from=link,to=grpc,}": 0,
	} {
		if d := got[key] - start[key]; d != want {
			t.Errorf("%s = +%v, want +%v", key, d, want)
		}
	}
	end2()
	end2() // a second end changes nothing
	got = scrape(t)
	if got[upTCP] != 1 || got[lost]-start[lost] != 5 {
		t.Fatalf("after one agent ended: link_up tcp %v, reconnects lost +%v; want 1 and +5", got[upTCP], got[lost]-start[lost])
	}
	end1()

	o := AgentLinkObserver(agent.ObserveTCP)
	o.PingRTT(30 * time.Millisecond)
	if n := testing.AllocsPerRun(100, func() { o.PingRTT(time.Millisecond) }); n != 0 {
		t.Fatalf("%v allocations per ping, want 0", n)
	}
	if got := scrape(t)["nfltr_agent_link_ping_rtt_seconds_count{transport=tcp,}"]; got < 1 {
		t.Fatalf("ping rtt samples = %v", got)
	}
}
