// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package p2p

type dcAddr string

func (a dcAddr) Network() string { return "webrtc" }

// String is the candidate address (net.Addr). allow:wrapper
func (a dcAddr) String() string { return string(a) }
