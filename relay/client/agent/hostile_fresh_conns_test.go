// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/grpc/metadata"
)

// A relay's "dial-fresh/fresh/<n>" control frame makes the agent dial one
// more agent-link connection (lazyLink.openFresh), kept until the relay
// closes it. A relay asks again while it waits, so frames repeat.

// anyToken admits every bind token, as a relay that asked for each fresh
// connection does.
type anyToken struct{}

func (anyToken) Hello(context.Context, tls.ConnectionState) (byte, []byte, error) {
	return 0, nil, io.ErrClosedPipe
}

func (anyToken) Verify(context.Context, tls.ConnectionState, byte, []byte) (link.Identity, error) {
	return link.Identity{Subject: "agent"}, nil
}

// TestHostileFreshConnectionsAreBounded: 2,000 dial-fresh frames must
// not leave 2,000 connections open ten minutes later.
func TestHostileFreshConnectionsAreBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		// the relay: takes every agent-link connection and keeps it
		ln := newMemListener()
		cl := &chanListener{conns: make(chan net.Conn), addr: pipeAddr{}, done: make(chan struct{})}
		var open atomic.Int32
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					magic := make([]byte, len(dataplane.AgentLinkMagic))
					if _, err := io.ReadFull(c, magic); err != nil {
						_ = c.Close()
						return
					}
					select {
					case cl.conns <- c:
					case <-cl.done:
						_ = c.Close()
					}
				}()
			}
		}()
		relay := mustNode(peerlink.New(peerlink.Config{Listener: cl, Link: link.Config{Auth: anyToken{}},
			Observer: func(string) link.Observer { return connCounter{n: &open} }}))
		go func() { _ = relay.Serve(func(_ string, _ []byte, s peerlink.Session) { _ = s.Close() }) }()

		md := metadata.Pairs(tcpBindHeader, testLinkToken, dataplane.AgentLinkHeader, "tcp")
		ctx, cancel := context.WithCancel(context.Background())
		ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.New(slog.DiscardHandler), growth: &tcpStreamGrowth{}}
		dial := RelayDialer{Data: func(ctx context.Context) (net.Conn, error) { return ln.DialContext(ctx, "tcp", "relay") }, Liveness: link.LivenessFast}
		z := newLazyLink(ctx, dial, func() (metadata.MD, error) { return md, nil }, ls, slog.New(slog.DiscardHandler))

		const frames = 2000
		for i := range frames {
			z.control(linkDialFresh + linkFreshSuffix + strconv.Itoa(i%4)) // four names, each repeated 500 times
		}
		const waited = 10 * time.Minute
		bubbleSleep(waited)
		synctest.Wait()
		if n := open.Load(); n > 64 {
			t.Errorf("%d dial-fresh frames (4 distinct) left %d agent-link connections open at the relay after %v: one Node, connection and its goroutines each at the agent, with no bound",
				frames, n, waited)
		}
		cancel()
		z.end()
		done, stop := context.WithCancel(context.Background())
		stop()
		_ = relay.Drain(done)
		_ = ln.Close()
	})
}

// connCounter counts a Node's connections up.
type connCounter struct {
	link.NopObserver
	n *atomic.Int32
}

func (c connCounter) ConnUp(link.Identity)          { c.n.Add(1) }
func (c connCounter) ConnDown(link.Identity, error) { c.n.Add(-1) }
