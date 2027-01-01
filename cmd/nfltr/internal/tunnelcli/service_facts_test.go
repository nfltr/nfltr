// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"maps"
	"testing"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// A tcp or udp service's agent declares its target's port as a connect
// label for the dashboard; never the target's address,
// nothing for an http service or a queue; an address's relay cap
// (relay_cap:) as the label the relay reads.
func TestServiceFactLabels(t *testing.T) {
	capBytes, zero := int64(1<<30), int64(0)
	got := serviceFactLabels(map[string]string{"env": "home"}, []ServiceSpec{
		{Name: "web", Kind: agentservices.HTTP, Target: "http://localhost:3000"},
		{Name: "dvr", Kind: agentservices.TCP, Target: "192.168.1.20:80"},
		{Name: "cam", Kind: agentservices.TCP, Target: "192.168.1.30:554"},
		{Name: "dns", Kind: agentservices.UDP, Target: "192.168.1.1:53"},
		{Name: "q", Kind: agentservices.TCP, Queue: agent.NewSessionQueue(0)},
		{Name: "clip", Kind: agentservices.TCP, Queue: agent.NewSessionQueue(0), RelayCap: &capBytes},
		{Name: "none", Kind: agentservices.TCP, Queue: agent.NewSessionQueue(0), RelayCap: &zero},
	})
	want := map[string]string{
		"env":                "home",
		"nfltr.port.dvr":     "80",
		"nfltr.port.cam":     "554",
		"nfltr.port.dns+udp": "53",
		// The address's daily cap on strangers' relayed bytes (relay-core
		// nf1cap.LabelPrefix).
		"nfltr.nf1.relay_cap.clip": "1073741824",
		"nfltr.nf1.relay_cap.none": "0",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("labels %v, want %v", got, want)
	}
	if got := serviceFactLabels(nil, nil); got != nil {
		t.Fatalf("no services, no labels: %v", got)
	}
}
