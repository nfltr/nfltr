// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anoncli

import (
	"context"
	"net"
	"sync"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/share/lan"
)

// stripesK is the receiver's sessions at once (nfltr-send's K); tcpK where
// its leg to the relay rides TCP (UDP blocked): each session is then a TCP
// connection of its own on both sides of the relay, and loss bounds each
// one's rate, not their sum. All but one of them are extra connections,
// which the relay counts apart (nf1.source_extra_max 32 and a burst of 16
// for one source address): receivers behind one NAT share those, and each
// still gets its first (share.Opens).
const (
	stripesK = 4
	tcpK     = 8
)

// nf1Session is one nf1 session of the receive; Reset cuts it (no clean
// end at the sender).
type nf1Session interface {
	net.Conn
	Reset() error
}

// sessionDialer opens the receive's nf1 sessions: nfnet's dialer (the
// relay's leg, and a direct path unless mode is off: its host candidates
// and network changes e's device's), or, with e's nf1Open, a browser
// page's (pagedial.go: a test's).
type sessionDialer struct {
	d    *nfnet.Dialer
	page *pageDialer
	dev  *agent.DeviceNet
	ctx  func(context.Context) context.Context // e's nf1Client (nil: none)
	lan  *lan.Dialed                           // a local share's: every session is on its one connection (nil: a relay's)
	path func()                                // tells lan's path, once
	// landed closes at the receive's first verified bytes (firstLanded): a
	// session waits a moment for them before it moves (nfnet.DialOptions.MoveAfter)
	landed chan struct{}
	once   *sync.Once // closes landed
}

func newSessionDialer(e *env, cfg nfnet.Config) (sessionDialer, error) {
	d, err := nfnet.NewDialer(cfg)
	s := sessionDialer{d: d, dev: e.dev, ctx: e.nf1Client, landed: make(chan struct{}), once: new(sync.Once)}
	if e.nf1Open != nil {
		s.page = &pageDialer{relay: e.nf1Open, direct: e.nf1Visitor, events: cfg.Events, remaining: cfg.Remaining}
	}
	return s, err
}

// ready opens the relay connection the first session takes, to relay, and,
// with mode on, its direct path's (nfnet.Dialer.Ready): while the code is
// still being proved.
func (s sessionDialer) ready(ctx context.Context, relay string, mode nfnet.DirectMode) {
	if s.page != nil {
		return
	}
	if s.ctx != nil {
		ctx = s.ctx(ctx)
	}
	s.d.Ready(agent.WithDeviceNet(ctx, s.dev), relay, mode)
}

// sessions is the receive's sessions at once, and whether the transfer
// spreads over them (xfer.Receiving.Spread); direct: the first one, open,
// is on a direct path.
func (s sessionDialer) sessions(ctx context.Context, t nfnet.Target, direct bool) (k int, spread bool) {
	if s.lan != nil {
		return stripesK, false
	}
	if s.page != nil {
		return 1, false // a browser's: one, relayed under the box's budget
	}
	if !direct && s.d.RelayOnTCP(agent.WithDeviceNet(ctx, s.dev), t) {
		return tcpK, true
	}
	return stripesK, false
}

// beside: a session can be opened beside the receive's to ask whether the
// sender is there (shareDialer.asks): not a browser's, which has one.
func (s sessionDialer) beside() bool { return s.page == nil }

// transferring says the receive starts its chunks (a page's moves wait
// for it: pagedial.go).
func (s sessionDialer) transferring() {
	if s.page != nil {
		s.page.transferring()
	}
}

// sending, holds and leave are pageDialer's: nothing but for a page.
func (s sessionDialer) sending() {
	if s.page != nil {
		s.page.sending()
	}
}

func (s sessionDialer) holds(held int64) {
	if s.page != nil {
		s.page.holds(held)
	}
}

func (s sessionDialer) leave(left int64, over <-chan struct{}) bool {
	return s.page != nil && s.page.leave(left, over)
}

// firstLanded says the receive has verified bytes; nothing on a local share,
// whose sessions never move.
func (s sessionDialer) firstLanded() {
	if s.once != nil {
		s.once.Do(func() { close(s.landed) })
	}
}

// dial opens one session to t whose first bytes are id, sent with this
// side's proof (nfnet.DialOptions.First); extra: one
// beside the receive's first (nfnet.DialOptions.Extra); direct: it opened
// on a direct path.
func (s sessionDialer) dial(ctx context.Context, t nfnet.Target, mode nfnet.DirectMode, extra bool, id []byte) (nf1Session, bool, error) {
	if s.lan != nil {
		c, err := s.lan.Open(ctx, t.Address, id)
		if err != nil {
			return nil, false, err
		}
		s.path()
		return c, true, nil
	}
	if s.page != nil {
		return s.page.dial(ctx, t, mode, id)
	}
	if s.ctx != nil {
		ctx = s.ctx(ctx)
	}
	c, err := s.d.DialTarget(agent.WithDeviceNet(ctx, s.dev), t, nfnet.DialOptions{Direct: mode, Extra: extra, First: id, MoveAfter: s.landed})
	if err != nil {
		return nil, false, err
	}
	return c, c.Info().Path != agent.PathRelayed, nil
}

// noAccount is whether c's address has no account behind it.
func noAccount(c nf1Session) bool {
	n, ok := c.(*nfnet.Conn)
	return ok && n.Info().NoAccount
}

// message opens a small message to t (nfnet.DialOptions.Message): a session
// that stays on the relay and holds nf1.MaxMessage each way.
func (s sessionDialer) message(ctx context.Context, t nfnet.Target, extra bool) (nf1Session, error) {
	if s.page != nil || s.lan != nil {
		c, _, err := s.dial(ctx, t, nfnet.DirectOff, extra, nil)
		return c, err
	}
	if s.ctx != nil {
		ctx = s.ctx(ctx)
	}
	c, err := s.d.DialTarget(agent.WithDeviceNet(ctx, s.dev), t, nfnet.DialOptions{Message: true, Extra: extra})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// quicAgain waits until a new session's connection to the relay rides QUIC,
// beside sessions that ride TCP (nfnet.Dialer.QUICAgain); an error: never.
func (s sessionDialer) quicAgain(ctx context.Context, t nfnet.Target) error {
	if s.lan != nil || s.page != nil {
		return nfnet.ErrNoQUIC
	}
	if s.ctx != nil {
		ctx = s.ctx(ctx)
	}
	return s.d.QUICAgain(agent.WithDeviceNet(ctx, s.dev), t)
}

func (s sessionDialer) Close() error {
	if s.lan != nil {
		return s.lan.Close()
	}
	if s.page != nil {
		_ = s.page.Close()
	}
	return s.d.Close()
}

// pathBroke (native): an nf1 open that found no way to the relay (this
// device's network is gone) is no net.Error, so netErr misses it.
func pathBroke(err error) bool { return nfnet.CodeOf(err) == nfnet.CodeUnreachable }
