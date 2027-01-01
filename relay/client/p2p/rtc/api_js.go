// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

package rtc

import (
	"time"

	"github.com/pion/webrtc/v4"
)

// NewPeerConnection is the browser's RTCPeerConnection with c's STUN
// server (the native-only settings are the browser's); its data channels
// are detached (Stream).
func NewPeerConnection(c Config) (*webrtc.PeerConnection, error) {
	se := webrtc.SettingEngine{}
	se.DetachDataChannels()
	return webrtc.NewAPI(webrtc.WithSettingEngine(se)).NewPeerConnection(webrtc.Configuration{ICEServers: c.iceServers()})
}

// arrayBuffers makes d deliver binary messages as ArrayBuffers. Firefox's
// default is a Blob, which pion/webrtc reads with an asynchronous
// FileReader per message: under load those reads end out of order and the
// stream's bytes with them.
func arrayBuffers(d *webrtc.DataChannel) { d.JSValue().Set("binaryType", "arraybuffer") }

// Coalesce is how long a Stream holds a small write for more: one message
// for a run of them (a receiver's acknowledgements). libwebrtc to libwebrtc
// (Chromium, WebKit) falls into ~0.4 s retransmission waits when the peer
// answers each message with its own small one.
const Coalesce = 20 * time.Millisecond

// chanOpen: d is open (the browser's readyState).
func chanOpen(d *webrtc.DataChannel) bool { return d.ReadyState() == webrtc.DataChannelStateOpen }
