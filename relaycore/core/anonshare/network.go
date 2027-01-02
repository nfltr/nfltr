// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"net/http/httptrace"
	"net/netip"
)

// A device whose network changes (a phone leaves the Wi-Fi) keeps a carrier
// that nothing crosses any more, and nothing says so: the relay writes into
// it, this side waits, and only carrierSilence, 45 s, ends it. A word of the
// other side's, the receiver's ACCEPT say, waited as long. So the mailbox
// hears of the change (Client.Net) and opens its next carrier at once; the
// hop's resume (resume.go) then brings what the old one lost
// (spec/CarrierResume.tla). A carrier whose route to the relay still leaves
// from the same address stays, and is written to at once: a router that
// forgot the connection, or the relay, answers that with a reset. No timer
// is shorter for it: a slow carrier that lives is never cut. A device that
// is told nothing hears of the change from that reset, at its next ping
// (PingEvery), or from carrierSilence where nothing answers.

// Network is what a party's device knows of its own network (Client.Net).
type Network interface {
	// Source is the address the device sends from toward relay now; false:
	// no route goes there, or it is not known.
	Source(relay netip.AddrPort) (netip.Addr, bool)
	// Watch calls changed after each change of the network until ctx ends.
	// It returns at once.
	Watch(ctx context.Context, changed func())
}

// atRelay is ctx whose HTTP connection to the relay tells c the relay's
// address (source).
func (c *Client) atRelay(ctx context.Context) context.Context {
	if c.Net == nil {
		return ctx
	}
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		if a, err := netip.ParseAddrPort(i.Conn.RemoteAddr().String()); err == nil {
			c.at.Store(&a)
		}
	}})
}

// source is the address the device sends from toward the relay now; the
// zero one: no route, or not known.
func (c *Client) source() netip.Addr {
	at := c.at.Load()
	if c.Net == nil || at == nil {
		return netip.Addr{}
	}
	a, ok := c.Net.Source(*at)
	if !ok {
		return netip.Addr{}
	}
	return a
}

// onNetwork begins a carrier on the device's network as it is now: its dial
// ends with the context, which the next change that moves the route ends.
func (m *HTTPMailbox) onNetwork() context.Context {
	m.nmu.Lock()
	defer m.nmu.Unlock()
	m.nsrc = m.client().source()
	return m.nctx
}

// network is the context of the network the carriers are on (onNetwork).
func (m *HTTPMailbox) network() context.Context {
	m.nmu.Lock()
	defer m.nmu.Unlock()
	return m.nctx
}

// netChanged is a change of the device's network: a reopen that waits is due
// now, and the carrier, or the dial under way, ends if its route is gone.
func (m *HTTPMailbox) netChanged() {
	m.nmu.Lock()
	src := m.client().source()
	stays := src.IsValid() && src == m.nsrc
	if !stays {
		m.nend()
		m.nctx, m.nend = context.WithCancel(m.sctx)
	}
	m.nmu.Unlock()
	m.renet.Store(true)
	select {
	case m.pause.woke <- struct{}{}:
	default:
	}
	if stays {
		select {
		case m.ackc <- struct{}{}: // a ping now (clientCarrier.ping)
		default:
		}
		return
	}
	tlm("network-changed")
	m.qmu.Lock()
	stop := m.tkStop
	m.qmu.Unlock()
	if stop != nil {
		stop()
	}
	if qs := m.takeSpare(); qs != nil {
		_ = qs.Close()
	}
	if nc := m.takeNext(); nc != nil {
		nc.kill()
	}
	m.pause.cut()
}

// cut ends the carrier being read.
func (p *parkState) cut() {
	p.mu.Lock()
	c := p.reading
	p.mu.Unlock()
	if c != nil {
		c.kill()
	}
}
