// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"flag"
	"time"
)

// UDPListen are a udp: listen's keys (connect: allow_sources, udp_idle,
// udp_max_flows, udp_queue, max_datagram; nfltr forward --udp's
// flags). Zero values are
// the association's defaults (connectcli.NewUDP checks them).
type UDPListen struct {
	AllowSources                 string
	Idle                         time.Duration
	MaxFlows, Queue, MaxDatagram int
}

// UDPFlagVars binds u's flags on fs.
func UDPFlagVars(fs *flag.FlagSet, u *UDPListen) {
	fs.StringVar(&u.AllowSources, "allow-sources", "", "udp: listen: the source `CIDRs` it answers (comma separated); required on a non-loopback listen, which then also caps each source's replies at 10x what it sent plus 64 KiB per 10 s")
	fs.DurationVar(&u.Idle, "udp-idle", 0, "udp: listen: close a flow (one source address) with no datagram either way for this `duration` (default 60s)")
	fs.IntVar(&u.MaxFlows, "udp-max-flows", 0, "udp: listen: at most this many open `flows` (default 256); a new source past it is dropped")
	fs.IntVar(&u.Queue, "udp-queue", 0, "udp: listen: datagrams queued per flow toward the remote (default 64); past it a datagram is dropped")
	fs.IntVar(&u.MaxDatagram, "max-datagram", 0, "udp: listen: the largest datagram in `bytes` (default and at most 65535); a larger one is dropped")
}

// set reports whether any key of u was given.
func (u UDPListen) set() bool { return u != UDPListen{} }
