// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"fmt"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"net/netip"
	"sync/atomic"
)

// A share's path is nf1's now: its
// sessions run direct or relayed under the nf1 agent. The names below are
// what the apps read of a share's path; they keep their values.

// PathFunc gets a share's path changes: direct or not, and why
// (ReasonPunched is neither direct nor on the relay's own leg).
type PathFunc func(direct bool, reason string)

// Why a share is on its path (PathFunc's reason; mobile/share has the same
// words).
const (
	ReasonPeerRelayOnly  = "peer-relay-only"
	ReasonNoRoute        = "no-route"
	ReasonDirectLAN      = "direct-lan"
	ReasonDirectInternet = "direct-internet"
	// ReasonPunched: a connection between the two devices at an address only
	// the relay named (agent.PathPunched): told as not direct, since a
	// dishonest relay could still be forwarding it.
	ReasonPunched      = "punched"
	ReasonDirectLost   = "direct-lost"
	ReasonDirectWebRTC = "direct-webrtc"
	ReasonUDPBlocked   = "udp-blocked"
	// ReasonRelayOnly: this side chose relay only (the end-of-share
	// report's; the apps say it themselves).
	ReasonRelayOnly = "relay-only"
	// ReasonFinishedEarly: the transfer completed on the relay while the
	// direct path was still being tried (a small share): told once at
	// the end, instead of a bare relayed.
	ReasonFinishedEarly = "finished-early"
	// ReasonRelayFaster: the relay route measured clearly faster than
	// the direct path (1.5 times or more), so the share went back to it.
	ReasonRelayFaster = "relay-faster"
)

// TextUDPBlocked is ReasonUDPBlocked's words for the person.
const TextUDPBlocked = "UDP blocked, slow network"

// SetLocalAddrs gives this device's addresses (where the OS refuses Go
// the interfaces: Android): every share's nf1 agent, those under way
// too, offers them as its direct path's host candidates from its next
// candidate exchange on; nil gives the interfaces' back, empty none. A
// list other than the last is a network change (NetworkChanged).
func SetLocalAddrs(as []netip.Addr) { procEnv.dev.SetAddrs(as) }

// NetworkChanged is the device's network changing: every share's nf1
// agent re-checks its direct paths and relay connections at once (a
// direct path whose route moved punches again from the new address), as
// a desktop's own network monitor makes it.
func NetworkChanged() {
	debugf("network changed")
	procEnv.dev.Changed()
}

// UseBrowserDirect gives every later share the direct path to a receiving
// browser page: f makes the sender's side of it (the relay client's
// p2p.BrowserDirect, a WebRTC answerer; stun its STUN server, "" none),
// one per share. The program that links that adapter calls this once at
// its start; without it a share to a page stays on the relay.
func UseBrowserDirect(f func(stun string) agent.BrowserDirect) { procEnv.browserDirect = f }

// stunOf is the STUN server (host:port, "" none) of the share relay at
// host: the held list's for a listed relay, else SetRelaySTUN's.
func (e *env) stunOf(host string) string {
	for _, r := range e.relays.held().Relays {
		if r.Host() == host {
			return r.STUNAddr()
		}
	}
	s, _ := e.stun.Load().(string)
	return s
}

// directReason is a direct path's reason: direct-lan to a peer at a
// private or link-local address, else direct-internet.
func directReason(peer netip.AddrPort) string {
	if a := peer.Addr().Unmap(); a.IsPrivate() || a.IsLinkLocalUnicast() {
		return ReasonDirectLAN
	}
	return ReasonDirectInternet
}

// BlockDirectUDP is a lab's UDP blocked between the parties: every
// share in the process keeps its nf1 sessions relayed (no direct path
// forms), until cleanup runs the restore it is given. A test seam, like
// UseNF1; not safe beside a share under way.
func BlockDirectUDP(cleanup func(func())) {
	old := procEnv.nf1Direct
	off := nfnet.DirectOff
	procEnv.nf1Direct = &off
	cleanup(func() { procEnv.nf1Direct = old })
}

// debugLog is SetDebugLog's (nil: off).
var debugLog atomic.Pointer[func(string)]

// SetDebugLog sends a line per network and relay connection event to f
// (nil: off, the default). For debugging only: the app's debug build sets
// it; a release never does (a line names addresses).
func SetDebugLog(f func(line string)) {
	if f == nil {
		debugLog.Store(nil)
		return
	}
	debugLog.Store(&f)
}

func debugf(format string, a ...any) {
	if f := debugLog.Load(); f != nil {
		(*f)(fmt.Sprintf(format, a...))
	}
}
