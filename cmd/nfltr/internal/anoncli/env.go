// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1/visitor"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/share/lan"
	"github.com/nfltr/nfltr/send/xfer"
)

// env is what a share reads of its process: how relays are trusted
// (PinRelay), the relay list and plans it holds, the unlisted relay's
// STUN, and the test seams (all nil in production). Every share runs in
// procEnv, except a test's: it runs in an env of its own (withEnv on the
// share's context), so the package's tests run in parallel.
type env struct {
	trust  atomic.Pointer[relayTrust]
	relays *relaySource
	plans  *plansSource
	stun   atomic.Value // SetRelaySTUN's address
	// browserDirect makes a share's direct path to a receiving browser
	// page (UseBrowserDirect; nil: such a share stays on the relay).
	browserDirect func(stun string) agent.BrowserDirect
	dev           *agent.DeviceNet // SetLocalAddrs' and NetworkChanged's: the nf1 agent's host candidates and network changes

	net anonshare.Network // dev, as the share's box hears of its network (boxNet; nil: it is told nothing, a test's)

	listURL    string
	rootKeys   []ed25519.PublicKey // relays.mu: UseList swaps them
	listNow    func() time.Time
	listClient *http.Client   // the list's and plans' fetches (nil: listHTTP; a test's in-memory list server)
	drains     sync.WaitGroup // the listeners and dialers of shares that ended well, still draining (Outgoing.Run, Incoming.Accept)

	// lan is this device's side of its local network (UseLocalNetwork; nil:
	// off, no share is local and no code of one is read).
	lan atomic.Pointer[lan.Net]
	// reach is a TCP connect to a relay (nil: the system's; a test's).
	reach func(ctx context.Context, addr string) error

	// test seams
	passFile    string        // the Plus pass file ("": PassFile)
	freeShare   int64         // 0: MaxShare
	openWait    time.Duration // 0: openWaitDefault
	cancelWait  time.Duration // 0: cancelWait
	pickRnd     func(n int) int
	freeBytes   func(dir string) int64
	carrierDial dialFunc
	relayScheme string           // every relay's (a test's plain-HTTP in-memory relay: "http://"; "": https)
	recClock    func() time.Time // the CPace session's clock for the sender (nil: time.Now)
	// nf1Relay, when set, is the nf1 relay of the share relay at host
	// (nf1Config's; a lab's or a test's sim relay), and nf1Direct the
	// direct mode of a share that is not relay only (nil: DirectOn).
	nf1Relay   func(host string) nfnet.Config
	nf1Direct  *nfnet.DirectMode
	nf1Agent   func(context.Context) context.Context // the sender's nf1 agent's context (a test's: its relay dial)
	nf1Client  func(context.Context) context.Context // the receiver's nf1 dials' context (a test's: its sockets)
	servedHook func(capaddr.Address)                 // at the sender, once the share's address is registered, before its code
	acceptHook func()                                // after Accept's ACCEPT went, before its first session
	busyHook   func()                                // at the receiver, as its work on what it holds starts (xfer's Busy; a test's slow disk)
	askless    bool                                  // a test's receiver of an older release: it asks the sender nothing (share.Pulse.Ask)
	writeHook  func(string, int) error               // at the receiver, before each chunk's write (xfer's Writing)
	savedHook  func()                                // at the receiver, once the files are in place, before it keeps them
	keepHook   func()                                // at the receiver, once it keeps what it committed, before its answer that it kept
	answerHook func()                                // at the sender, once it read the receiver's answer, before that is its verdict
	endHook    func(*anonshare.HTTPMailbox) error    // at the sender's verdict, before its words: an error stands for its END's send over the box (a chained box's gap)
	// nf1Open, when set, opens each of the receiver's nf1 sessions in place
	// of nfnet's dial (a test's: the browser's relay WebSocket); relayed.
	nf1Open func(ctx context.Context, t nfnet.Target, first []byte) (nf1Session, error)
	// nf1Visitor, with nf1Open, starts that browser's direct path to the
	// sender's address (nil: none; a test's connection on its own network).
	nf1Visitor func(capaddr.Address) *visitor.Direct
}

// procEnv is the process's env: what PinRelay, UseList, SetCacheDir,
// SetRelaySTUN, SetLocalAddrs and NetworkChanged set.
var procEnv = func() *env {
	e := newEnv()
	e.net = boxNet{e.dev}
	return e
}()

// newEnv is an env trusting the system's CAs, with the published list's
// address and root.
func newEnv() *env {
	e := &env{listURL: defaultListURL, rootKeys: defaultRootKeys(), listNow: time.Now, dev: &agent.DeviceNet{}}
	e.relays, e.plans = &relaySource{e: e}, &plansSource{e: e}
	e.trust.Store(newTrust(""))
	return e
}

type envKey struct{}

// withEnv is ctx whose shares run in e.
func withEnv(ctx context.Context, e *env) context.Context {
	return context.WithValue(ctx, envKey{}, e)
}

// envOf is the env ctx's shares run in (procEnv unless withEnv).
func envOf(ctx context.Context) *env {
	if e, ok := ctx.Value(envKey{}).(*env); ok {
		return e
	}
	return procEnv
}

// dial is the share carrier's dial: the test's, else the build's
// (carrierDial; nil: anonshare's ladder).
func (e *env) dial() dialFunc {
	if e.carrierDial != nil {
		return e.carrierDial
	}
	return carrierDial
}

// free is the room left on dir's device (a test sets its own).
func (e *env) free(dir string) int64 {
	if e.freeBytes != nil {
		return e.freeBytes(dir)
	}
	if n, ok := xfer.FreeSpace(dir); ok {
		return n
	}
	return -1 // not known: no offer is refused for room
}

// passes is the CLI's Plus pass file (PassFile; a test's own).
func (e *env) passes() string {
	if e.passFile != "" {
		return e.passFile
	}
	return PassFile()
}

// recNow is the sender's record clock (recClock, else time.Now).
func (e *env) recNow() time.Time {
	if e.recClock != nil {
		return e.recClock()
	}
	return time.Now()
}

// scheme is every relay's URL scheme.
func (e *env) scheme() string {
	if e.relayScheme != "" {
		return e.relayScheme
	}
	return "https://"
}

// nf1Config is the nfnet config of the nf1 relay that carries a share
// opened at the share relay host: the nf1 host is the share relay's own
// host (the minted address names it), its agent link host:443, or the
// host's own port when it names one (a local or self-hosted relay).
//
// Open question: this mapping assumes
// every share relay is also an nf1 relay on the same host and port, and
// that the system roots verify it, or PinRelay's pin (a lab or self-hosted
// relay's self-signed certificate; the list's identity key is not applied
// to the nf1 leg). A relay list field naming each share relay's nf1 host,
// or the box's own answer, may replace it.
func (e *env) nf1Config(host string) nfnet.Config {
	if e.nf1Relay != nil {
		return e.nf1Relay(host)
	}
	host = strings.TrimSuffix(host, ":443")
	c := nfnet.Config{Relay: host, AgentRelay: host + ":443"}
	if _, _, err := net.SplitHostPort(host); err == nil {
		c.AgentRelay = host
	}
	c.RelayTLS = e.relayTLS()
	return c
}

// relayTLS verifies an nf1 relay with PinRelay's pin besides the system
// roots; nil (the system roots alone) with no pin.
func (e *env) relayTLS() *tls.Config {
	if t := e.trust.Load(); t != nil && t.pin != "" {
		return relaytrust.WithPin(nil, t.pin)
	}
	return nil
}

// withDevice is ctx whose nf1 agent takes its host candidates and network
// changes from e's device (SetLocalAddrs, NetworkChanged).
func (e *env) withDevice(ctx context.Context) context.Context {
	return agent.WithDeviceNet(ctx, e.dev)
}

// nf1Mode is the direct mode of a share's nf1 sessions: off when relay
// only, else DirectOn (a test's nf1Direct).
func (e *env) nf1Mode(relayOnly bool) nfnet.DirectMode {
	switch {
	case relayOnly:
		return nfnet.DirectOff
	case e.nf1Direct != nil:
		return *e.nf1Direct
	}
	return nfnet.DirectOn
}
