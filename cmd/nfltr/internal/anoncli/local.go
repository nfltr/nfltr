// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"net"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/share/lan"
)

// box is a share's mailbox as this package uses it: the relay's
// (anonshare.HTTPMailbox), or a local share's (lan.Mailbox).
type box interface {
	anonshare.Mailbox
	BindAhead(ctx context.Context, rid [capaddr.RIDSize]byte, proof []byte) error
	CloseSend() error
	Close() error
	Heard() time.Time
	Report(ctx context.Context, r anonshare.Report) error
}

// listener takes the sessions of a share's nf1 address: the sender's agent
// (nfnet.Listener), or a local share's (lan.Listener).
type listener interface {
	Accept() (net.Conn, error)
	Close() error
}

// UseLocalNetwork lets later shares run between two devices on one network
// with no relay (send/share/lan): a send for which no listed relay answers
// gets a code that works on this device's network (Outgoing.Local), and
// such a code or link is read. n is this device's side of the network (nil:
// off: nothing listens, and such a code says to update). Shares that start
// later use it. nfltr send, nfltr receive and the apps have it on
// (LocalNetworkByDefault).
func UseLocalNetwork(n *lan.Net) {
	localChosen.Store(true)
	procEnv.lan.Store(n)
}

// localChosen: UseLocalNetwork was called.
var localChosen atomic.Bool

// LocalNetworkByDefault turns the local network on, as the system names it,
// unless UseLocalNetwork said otherwise.
func LocalNetworkByDefault() {
	if !localChosen.Load() {
		UseLocalNetwork(&lan.Net{})
	}
}

// LocalNetwork: UseLocalNetwork is on, and the relay list does not turn it
// off.
func LocalNetwork() bool { return procEnv.localNetwork() }

// localNetwork is whether a share that starts now may use the local network:
// a switch in the signed relay list (relaylist.FeatureLocalNetwork) turns
// that off as UseLocalNetwork(nil) does. The list held says it, with no
// fetch: a share that needs this feature has no internet.
func (e *env) localNetwork() bool {
	return e.lan.Load() != nil && !e.relays.held().IsOff(relaylist.FeatureLocalNetwork)
}

// ExampleLocalCode shows how a local share's code looks.
const ExampleLocalCode = "L370-memory-toast-beyond"

type localKey struct{}

// WithLocalNetwork is ctx whose sends ask no relay: the share is local at
// once, or fails (an app that knows there is no internet). UseLocalNetwork
// comes first.
func WithLocalNetwork(ctx context.Context) context.Context {
	return context.WithValue(ctx, localKey{}, true)
}

func localOnly(ctx context.Context) bool {
	on, _ := ctx.Value(localKey{}).(bool)
	return on
}

// ErrHidden is a local share at a device that hides its address
// (WithRelayOnly, Target.RelayOnly): such a share runs between the two.
var ErrHidden = errors.New("a share on the local network shows each device's address to the other, and this one is set to hide it: turn that setting off, then try again")

// ErrLocalLost is the end of a local share whose other device went without a
// word.
var ErrLocalLost = errors.New("the connection to the other device on this network was lost (it closed nfltr or the app, or left the network), so the share stopped")

// localEnd is a local share's err in words that hold for it: no relay is in
// it. The commands' (the apps word a Problem themselves).
func localEnd(err error) error {
	var kept ErrKept
	switch {
	case err == nil, errors.Is(err, ErrUntold):
		return err
	case errors.As(err, &kept):
		kept.Err = localEnd(kept.Err)
		return kept
	case errors.As(err, new(ErrConnLost)), errors.As(err, new(ErrNetworkDead)), errors.Is(err, ErrReceiverGone), errors.Is(err, ErrSenderGone), errors.Is(err, anonshare.ErrClaimLost), errors.Is(err, ErrRelayGone):
		return ErrLocalLost
	}
	return err
}

// localUntold is said, a cancel's words, for a local share: the other device
// did not answer, not a relay.
func localUntold(said error) error {
	return errors.New(strings.Replace(said.Error(), "the relay did not answer", "the other device did not answer", 1))
}

// A share whose relays all stay silent goes to the local network
// (UseLocalNetwork) once that is known. Each listed relay is asked in turn,
// and one that says nothing costs openWaitDefault (15 s), the list before it
// up to 20 s: minutes, for an answer that all of them give at once. So a
// share that no host answered for askAfter asks every listed relay, and the
// list's host, at the same time, for askBound. "Answered" is a TCP
// connection, whatever comes on it: with one the share waits as it always
// did.
//
// Why these are safe: a wrong "nobody is there" gives a sender with
// internet a code that works on its own network only. askAfter is past one
// lost SYN (sent again after 1 s) and a far relay's round trip, so a share
// whose relay answers makes no connection more than before. In askBound each
// host is dialled askBound/askEvery times and each dial sends its SYN again
// after 1 s: with three packets in ten lost each way, all of them fail about
// twice in a thousand, for one relay.
const (
	askAfter = 2 * time.Second
	askBound = 5 * time.Second
	askEvery = time.Second
)

// errSilent is the cause that ends the relays' turn.
var errSilent = errors.New("no relay answered")

// silent: ctx (untilSilent's) ended because no relay is there.
func silent(ctx context.Context) bool { return errors.Is(context.Cause(ctx), errSilent) }

// untilSilent is ctx for the relays' turn of a share that may go to the
// local network: it ends with errSilent once none of hosts, the relays, is
// there. stop ends the asking.
func untilSilent(ctx context.Context) (_ context.Context, hosts []string, stop func()) {
	e := envOf(ctx)
	hosts = e.relayHosts()
	ctx, cancel := context.WithCancelCause(ctx)
	answered := make(chan struct{}, 1)
	yes := func() {
		select {
		case answered <- struct{}{}:
		default:
		}
	}
	asked := ctx
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectDone: func(network, _ string, err error) {
			if err == nil && strings.HasPrefix(network, "tcp") {
				yes()
			}
		},
		GotConn: func(i httptrace.GotConnInfo) {
			if !i.Reused { // one kept from before may lead nowhere now
				yes()
			}
		},
		GotFirstResponseByte: yes,
	})
	go func() {
		select {
		case <-answered:
			return
		case <-asked.Done():
			return
		case <-time.After(askAfter):
		}
		bound, done := context.WithTimeout(asked, askBound)
		defer done()
		for _, a := range hosts {
			go func() {
				for bound.Err() == nil {
					go func() {
						if e.connects(bound, a) == nil {
							yes()
						}
					}()
					select {
					case <-time.After(askEvery):
					case <-bound.Done():
					}
				}
			}()
		}
		select {
		case <-answered:
		case <-bound.Done():
			if asked.Err() == nil {
				debugf("no relay answered in %v", askAfter+askBound)
				cancel(errSilent)
			}
		}
	}()
	return ctx, hosts, func() { cancel(nil) }
}

// relayHosts are the addresses (host:port) of the relays a share may open
// at, as the held list names them, and of the list itself when it is fetched.
func (e *env) relayHosts() []string {
	l := e.relays.held()
	if _, ok := l.Pick("", nil); !ok {
		l = builtinList
	}
	var out []string
	add := func(host string) {
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(host, "443")
		}
		out = append(out, host)
	}
	for _, r := range l.Relays {
		if r.Weight > 0 {
			add(r.Host())
		}
	}
	if u, err := url.Parse(e.listURL); err == nil && u.Host != "" && !e.relays.isFixed() {
		add(u.Host)
	}
	return out
}

// connects opens and closes a TCP connection to addr.
func (e *env) connects(ctx context.Context, addr string) error {
	if e.reach != nil {
		return e.reach(ctx, addr)
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err == nil {
		_ = c.Close()
	}
	return err
}
