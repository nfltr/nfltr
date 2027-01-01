// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"net"
	"net/http"
	"net/netip"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1/visitor"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// Lab is a test's in-memory network as a share sees it (sharelab): how its
// relays are reached and listed, its nf1 relay, and the contexts that put
// the sender's agent and the receiver's dials on that network.
type Lab struct {
	HTTP             *http.Client
	List             relaylist.List
	NF1              func() nfnet.Config // needed by every share, one no relay takes too: it registers while its box opens
	Sender, Receiver func(context.Context) context.Context
	Addrs            []netip.Addr // this end's own, for InLab (nil: SetLocalAddrs')
	// Page (nil: none) makes this end a browser page: it opens each relayed
	// session (a net.Conn with Reset), and PageDirect starts its data channels
	// (nil: none).
	Page       func(ctx context.Context, a capaddr.Address, first []byte) (net.Conn, error)
	PageDirect func(capaddr.Address) *visitor.Direct

	// Faults a test plants (nil: none).
	Free      func(dir string) int64  // the room on dir's device
	Writing   func(string, int) error // at the receiver, before each write of its stage (xfer's Writing)
	Served    func(capaddr.Address)   // at the sender, once its share's address is registered
	Accepted  func()                  // at the receiver, after its ACCEPT, before the first session
	Verifying func()                  // at the receiver, as its work on what it holds starts
	Kept      func()                  // at the receiver, once it keeps the files, before it says so
}

// UseLab runs every later share of the process on l; restore puts the
// process's own env back. A test hook, like UseNF1; not safe beside a
// share under way.
func UseLab(l Lab) (restore func()) {
	old := procEnv
	procEnv = l.env()
	return func() { procEnv = old }
}

// InLab is ctx whose shares run on l, beside the process's own: another
// machine's. A test hook, safe beside a share under way.
func InLab(ctx context.Context, l Lab) context.Context { return withEnv(ctx, l.env()) }

// env is a fresh env on l. Its relays serve plain HTTP on connections made
// by l.HTTP, so a carrier is the HTTPS stream alone (no QUIC raced to a
// share relay that serves none).
func (l Lab) env() *env {
	e := newEnv()
	e.trust.Store(&relayTrust{http: l.HTTP})
	e.carrierDial = anonshare.DialUpgrade
	e.useList(l.List)
	e.nf1Relay = func(string) nfnet.Config { return l.NF1() }
	if l.Addrs != nil {
		e.dev.SetAddrs(l.Addrs)
	}
	e.nf1Agent, e.nf1Client = l.Sender, l.Receiver
	e.freeBytes, e.servedHook, e.acceptHook, e.busyHook, e.keepHook, e.writeHook = l.Free, l.Served, l.Accepted, l.Verifying, l.Kept, l.Writing
	if l.Page != nil {
		e.nf1Visitor = l.PageDirect
		e.nf1Open = func(ctx context.Context, t nfnet.Target, first []byte) (nf1Session, error) {
			c, err := l.Page(ctx, t.Address, first)
			if err != nil {
				return nil, err
			}
			return c.(nf1Session), nil
		}
	}
	return e
}
