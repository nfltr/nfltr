// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package lan

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/quic-go"
)

// The receiver's bounds: a host that does not answer is dialled again
// every dialAgain until dialBound; one that says the code is used is
// believed once usedGrace passed without another that has it.
const (
	dialBound = 12 * time.Second
	dialAgain = 500 * time.Millisecond
	usedGrace = time.Second
)

// Dialed is the receiver's side of one local share: the connection to the
// one host that answered.
type Dialed struct {
	peer netip.AddrPort
	node *quiclink.Node
	sid  [16]byte
	mb   *Mailbox
	h    halves
}

// Dial finds the sender that number names on this device's networks: it
// dials each host the number gives and returns the first that answers as
// one with a code waiting; the others' connections end. Nothing of the
// code's words is sent here: the caller runs its one pairing on the
// result's Mailbox, whoever answered (LocalClaim.tla OneDial).
// ErrUsedOrWrong: the code was claimed. ErrNotFound: nobody answered.
// ErrElsewhere: there is nobody to ask. ErrRefused: the system lets this
// program ask nobody.
func Dial(ctx context.Context, n Net, number string) (*Dialed, error) {
	addrs, err := n.addrs()
	if err != nil {
		return nil, err
	}
	hosts, err := candidates(number, addrs)
	if err != nil {
		return nil, err
	}
	if len(hosts) == 0 {
		return nil, ErrElsewhere
	}
	if err := n.ask(ctx, hosts); err != nil {
		return nil, err
	}
	if err := n.sendAllowed(ctx, hosts); err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, dialBound)
	defer cancel()
	type result struct {
		d   *Dialed
		err error
	}
	results := make(chan result, len(hosts))
	for _, h := range hosts {
		go func() {
			for {
				d, err := dialOne(dctx, n, h)
				if err == nil || errors.Is(err, anonshare.ErrUsedOrWrong) {
					results <- result{d, err}
					return
				}
				select {
				case <-time.After(dialAgain):
				case <-dctx.Done():
					results <- result{nil, ErrNotFound}
					return
				}
			}
		}()
	}
	why := error(ErrNotFound)
	for left := len(hosts); left > 0; left-- {
		r := <-results
		if r.err == nil {
			cancel()
			go func() { // the others, answered or not
				for range left - 1 {
					if o := <-results; o.d != nil {
						o.d.drop()
					}
				}
			}()
			return r.d, nil
		}
		if errors.Is(r.err, anonshare.ErrUsedOrWrong) {
			why = r.err
			time.AfterFunc(usedGrace, cancel)
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, why
}

// dialOne connects to h and reads its CLAIMED.
func dialOne(ctx context.Context, n Net, h candidate) (*Dialed, error) {
	d := &Dialed{peer: h.to}
	var dialled atomic.Bool
	node, err := quiclink.New(quiclink.Config{
		Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
			if dialled.Swap(true) { // the share is its one connection
				return nil, ErrGone
			}
			pc, err := n.listen(ctx, netip.AddrPortFrom(h.from, 0))
			if err != nil {
				return nil, err
			}
			// The sender's certificate is a fresh one that says nothing:
			// the pairing and the address's pinned key, inside, are what
			// proves the sender.
			tc := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{quiclink.ALPNEndAck}, ServerName: Host,
				InsecureSkipVerify: true} // #nosec G402 -- as a relay's leg, no part of the share's secrecy: CPace and nf1's pin are inside
			tr := &quic.Transport{Conn: pc}
			end := sync.OnceFunc(func() { _ = tr.Close(); _ = pc.Close() })
			c, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(h.to), tc, qc)
			if err != nil {
				end()
				return nil, err
			}
			context.AfterFunc(c.Context(), end)
			return c, nil
		},
		Liveness: liveness, Window: window, MaxWindow: maxWindow, MaxSessions: 1,
	})
	if err != nil {
		return nil, err
	}
	d.node = node
	d.h.end = func() { drain(node) }
	s, err := node.Open(ctx, h.to.String(), []byte(BoxProto))
	if err != nil {
		drain(node)
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.SetReadDeadline(time.Unix(1, 0)) })
	f, err := anonshare.ReadFrame(s)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	var c claimed
	switch {
	case err != nil:
	case f.Kind == anonshare.FrameEnd:
		err = anonshare.ErrUsedOrWrong
	case f.Kind != anonshare.FrameClaimed || json.Unmarshal(f.Body, &c) != nil || len(c.SID) != len(d.sid) || c.W == nil:
		err = anonshare.ErrFrame
	}
	if err != nil {
		_ = s.Close()
		drain(node)
		return nil, err
	}
	copy(d.sid[:], c.SID)
	d.mb = newMailbox(&d.h)
	d.mb.peer = *c.W
	d.mb.start(s, nil)
	return d, nil
}

// drop ends a connection that is not used.
func (d *Dialed) drop() {
	_ = d.mb.Close()
	_ = d.Close()
}

// SID is the pairing's session id, the sender's word.
func (d *Dialed) SID() [16]byte { return d.sid }

// Mailbox is the receiver's end of the share's mailbox.
func (d *Dialed) Mailbox() *Mailbox { return d.mb }

// Peer is the sender's address.
func (d *Dialed) Peer() netip.AddrPort { return d.peer }

// Open opens one nf1 session to a, the address the pairing gave, on the
// share's connection; first are its first bytes.
func (d *Dialed) Open(ctx context.Context, a capaddr.Address, first []byte) (*Conn, error) {
	s, err := d.node.Open(ctx, d.peer.String(), []byte(DataProto))
	if err != nil {
		return nil, err
	}
	w, bindTLS := tlsend.Wrap(s)
	c, err := nf1.Handshake(ctx, w, a)
	if err != nil {
		return nil, err
	}
	nc := newConn(bindTLS, c)
	if _, err := nc.Write(first); err != nil {
		_ = nc.Reset()
		return nil, err
	}
	return nc, nil
}

// Close ends the sessions; the connection ends once the mailbox is closed
// too.
func (d *Dialed) Close() error {
	d.h.one(&d.h.data)
	return nil
}
