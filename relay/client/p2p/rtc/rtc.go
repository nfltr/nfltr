// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package rtc is the one WebRTC stack of nfltr's direct paths (pion, which
// on js/wasm is the browser's own RTCPeerConnection): the peer connection
// p2p.BrowserDirect answers browsers with, and the data channel path of
// an anonymous share (nfltr anoncli, relay-core spec/PathKind.tla). It
// makes a connection (STUN only: the relay is the relayed path, no TURN),
// gathers a description's candidates within a bound (no trickle: the
// description travels once, sealed by the caller's session), and carries
// a byte stream over a data channel (Stream).
package rtc

import (
	"net"
	"time"

	"github.com/pion/transport/v5"
	"github.com/pion/webrtc/v4"
)

// Config is a connection's settings.
type Config struct {
	// STUN is a STUN server's host:port ("": host candidates only).
	STUN string
	// MaxMessage is the largest data channel message taken (its
	// a=max-message-size; 0: pion's default). Native only.
	MaxMessage uint32
	// IPFilter keeps the interface addresses gathered (nil: all). Native only.
	IPFilter func(net.IP) bool
	// Loopback gathers loopback candidates too (one host). Native only.
	Loopback bool
	// Net is the network pion uses (nil: the host's). Native only; a
	// test's in-memory network (pion's vnet) inside a synctest bubble.
	Net transport.Net
}

func (c Config) iceServers() []webrtc.ICEServer {
	if c.STUN == "" {
		return nil
	}
	return []webrtc.ICEServer{{URLs: []string{"stun:" + c.STUN}}}
}

// NetworkTypes are the kinds of ICE candidate gathered natively. A test
// that needs ICE to find no path gathers none (TCP without a TCP mux gives
// no candidate) rather than racing a short wait against ICE on loopback.
var NetworkTypes = []webrtc.NetworkType{webrtc.NetworkTypeUDP4, webrtc.NetworkTypeUDP6}

// SetLocal sets d as pc's local description and returns it with the
// candidates gathered within wait (those so far when it runs out).
func SetLocal(pc *webrtc.PeerConnection, d webrtc.SessionDescription, wait time.Duration) (*webrtc.SessionDescription, error) {
	gathered := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(d); err != nil {
		return nil, err
	}
	select {
	case <-gathered:
	case <-time.After(wait):
	}
	return pc.LocalDescription(), nil
}
