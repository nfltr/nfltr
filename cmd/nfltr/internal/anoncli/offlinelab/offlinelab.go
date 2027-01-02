// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package offlinelab is two devices on one Wi-Fi with no internet, in memory,
// for the tests of what the apps run (mobile/share, mobile/desktop).
package offlinelab

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/share/lan"
	"github.com/nfltr/nfltr/send/share/lan/lantest"
)

// The devices of a Net.
const (
	OneAddr   = "192.168.1.37/24"
	OtherAddr = "192.168.1.5/24"
)

// Net is an in-memory Wi-Fi with nothing behind it: the one listed
// relay refuses every connection. A share takes this device's side of the
// network as it starts, so one process is two devices: On before each call
// that starts a side.
type Net struct {
	*lantest.Wifi
	t *testing.T
	// Refused: the system lets no program use the network.
	Refused bool
}

// New makes the process's shares run on a Net that treats its
// packets as f says, until the test ends.
func New(t *testing.T, f simnet.DatagramFaults) *Net {
	t.Helper()
	refuse := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("connection refused") }
	list := relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(time.Hour), CodeRelayDigits: 2,
		Relays: []relaylist.Relay{{ID: 1, URL: "https://dead.sim", Region: "de", Weight: 1}}}
	udp := simnet.NewDatagrams(1, simnet.DatagramFaults{})
	t.Cleanup(anoncli.UseLab(anoncli.Lab{
		HTTP: &http.Client{Transport: &http.Transport{DialContext: refuse, DialTLSContext: refuse, DisableKeepAlives: true}},
		List: list,
		// A share registers its address while its box opens: it finds no relay either.
		NF1: func() nfnet.Config {
			return nfnet.Config{Relay: "dead.sim", AgentRelay: "192.0.2.9:443", Plaintext: true} // an address: a name is looked up for real
		},
		Sender: func(ctx context.Context) context.Context {
			return agenttest.WithDirectNet(agenttest.WithDialRelay(ctx, refuse), func() net.PacketConn { return udp.Listen("192.0.2.1:40001") })
		},
	}))
	return &Net{Wifi: lantest.New(1, f), t: t}
}

// On makes this device the one at addrs (address/prefix length; none: on no
// network) for the shares that start next.
func (n *Net) On(addrs ...string) {
	n.t.Helper()
	d := &lan.Net{Addrs: lantest.Addrs(addrs...), Listen: n.Listen}
	if n.Refused {
		d.Allowed = func(context.Context, netip.Addr, netip.AddrPort) error { return lan.ErrRefused }
	}
	anoncli.UseLocalNetwork(d)
}
