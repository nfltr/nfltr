// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_teststep && !js

package anoncli

import (
	"context"
	"math/rand/v2" // nosemgrep: math-random-used -- a test's packet loss, not a secret
	"net"
	"os"
	"strconv"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
)

// A test-tagged nfltr with NFLTR_TEST_UDP_LOSS=<percent> loses that share
// of the datagrams its shares' direct paths send, and opens those paths on
// 127.0.0.1 alone: the direct path is the one hop no relay stands in, so a
// test has no other place to lose its packets without root. A byte in the
// file NFLTR_TEST_UDP_LOST names stands for each lost one. The released
// nfltr has no such switch.
func init() {
	pct, err := strconv.ParseFloat(os.Getenv("NFLTR_TEST_UDP_LOSS"), 64)
	if err != nil || pct <= 0 {
		return
	}
	lost, err := os.OpenFile(os.Getenv("NFLTR_TEST_UDP_LOST"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic("NFLTR_TEST_UDP_LOST: " + err.Error())
	}
	lossy := func(ctx context.Context) context.Context {
		return agenttest.WithDirectNet(ctx, func() net.PacketConn {
			pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				panic("NFLTR_TEST_UDP_LOSS: " + err.Error())
			}
			return &lossyUDP{PacketConn: pc, loss: pct / 100, lost: lost}
		})
	}
	procEnv.nf1Agent, procEnv.nf1Client = lossy, lossy
}

// lossyUDP is a socket whose sent datagrams are lost now and then.
type lossyUDP struct {
	net.PacketConn
	loss float64
	lost *os.File
}

func (c *lossyUDP) WriteTo(b []byte, to net.Addr) (int, error) {
	if rand.Float64() < c.loss { // #nosec G404 -- a test's packet loss
		_, _ = c.lost.Write([]byte{'x'})
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, to)
}
