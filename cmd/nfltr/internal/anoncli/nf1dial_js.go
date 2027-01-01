// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

package anoncli

import (
	"context"
	"errors"
	"net"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nf1/visitor"
	"github.com/nfltr/nfltr/relay/client/nf1/websocket"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// nf1Session is one nf1 session of the receive; Reset cuts it (no clean
// end at the sender).
type nf1Session interface {
	net.Conn
	Reset() error
}

// sessionDialer (a browser) opens the receive's nf1 sessions as
// pagedial.go says: over the relay's nf1 WebSocket
// (wss://<the address's relay>/nf1/v1; a page has no relay dial of
// nfnet's: gRPC, QUIC), and on data channels of the browser's own
// RTCPeerConnection to the sender once that path forms.
type sessionDialer struct{ *pageDialer }

func newSessionDialer(e *env, cfg nfnet.Config) (sessionDialer, error) {
	stun := e.stunOf(cfg.Relay)
	return sessionDialer{&pageDialer{
		relay: func(ctx context.Context, t nfnet.Target, first []byte) (nf1Session, error) {
			c, err := websocket.Dial(ctx, t.Address, "wss://"+t.Address.Relay+"/nf1/v1", first)
			if err != nil {
				return nil, err
			}
			return c.(nf1Session), nil
		},
		direct: func(a capaddr.Address) *visitor.Direct {
			return visitor.Start(visitor.Config{Addr: a, STUN: stun})
		},
		events:    cfg.Events,
		remaining: cfg.Remaining,
		stay:      pageStaysDirect,
	}}, nil
}

// dial is pageDialer.dial; a page has one relayed session at once, its
// first (extra is not used).
func (s sessionDialer) dial(ctx context.Context, t nfnet.Target, mode nfnet.DirectMode, _ bool, id []byte) (nf1Session, bool, error) {
	return s.pageDialer.dial(ctx, t, mode, id)
}

// message is dial's relayed session: what a page asks fits a small message, and
// an address with no account takes no page's session yet.
func (s sessionDialer) message(ctx context.Context, t nfnet.Target, extra bool) (nf1Session, error) {
	c, _, err := s.dial(ctx, t, nfnet.DirectOff, extra, nil)
	return c, err
}

// ready is nothing in a page: its session's WebSocket names the address.
func (sessionDialer) ready(context.Context, string, nfnet.DirectMode) {}

// firstLanded is nothing in a page: its sessions move by ending
// (pageDialer).
func (sessionDialer) firstLanded() {}

// sessions is the receive's sessions at once: one (each is its own
// WebSocket or data channel; the relayed one under the box's budget).
func (sessionDialer) sessions(context.Context, nfnet.Target, bool) (k int, spread bool) {
	return 1, false
}

// beside: a page has one relayed session at once, 4 MiB on its way.
func (sessionDialer) beside() bool { return false }

// quicAgain: a page's relayed session is a WebSocket.
func (sessionDialer) quicAgain(context.Context, nfnet.Target) error { return nfnet.ErrNoQUIC }

// pathBroke: err ended a session because its path broke: the relay reset
// it (its other end reset it, or the relay lost that end; close 1011), or
// the relay went (close 1006: a restart). A browser's WebSocket error is
// no net.Error, so netErr misses it.
func pathBroke(err error) bool {
	return errors.Is(err, websocket.ErrReset) || errors.Is(err, nf1.ErrUnreachable)
}

// noAccount: a page is not told, and has no session to ask beside its own.
func noAccount(nf1Session) bool { return false }
