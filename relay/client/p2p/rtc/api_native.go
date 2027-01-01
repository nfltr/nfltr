// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package rtc

import (
	"time"

	"github.com/pion/logging"
	"github.com/pion/webrtc/v4"
)

// NewPeerConnection is a connection with c's settings; its data channels
// are detached (Stream).
func NewPeerConnection(c Config) (*webrtc.PeerConnection, error) {
	se := webrtc.SettingEngine{}
	se.DetachDataChannels()
	se.SetIncludeLoopbackCandidate(c.Loopback)
	se.SetNetworkTypes(NetworkTypes)
	if c.IPFilter != nil {
		se.SetIPFilter(c.IPFilter)
	}
	if c.MaxMessage != 0 {
		se.SetSCTPMaxMessageSize(c.MaxMessage)
	}
	if c.Net != nil {
		se.SetNet(c.Net)
	}
	se.SetICETimeouts(5*time.Second, 10*time.Second, 2*time.Second)
	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelDisabled
	se.LoggerFactory = lf
	return webrtc.NewAPI(webrtc.WithSettingEngine(se)).NewPeerConnection(webrtc.Configuration{ICEServers: c.iceServers()})
}

// arrayBuffers: pion's own data channels hand over bytes in order.
func arrayBuffers(*webrtc.DataChannel) {}

// Coalesce (native: 0, each write sends at once): see api_js.go.
const Coalesce = time.Duration(0)

// chanOpen: d is open (a closed peer connection stops its SCTP transport
// but leaves a detached channel's ReadyState open).
func chanOpen(d *webrtc.DataChannel) bool {
	t := d.Transport()
	return d.ReadyState() == webrtc.DataChannelStateOpen && (t == nil || t.State() != webrtc.SCTPTransportStateClosed)
}
