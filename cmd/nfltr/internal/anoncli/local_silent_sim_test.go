// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/share/lan"
	"github.com/nfltr/nfltr/send/share/lan/lantest"
)

// deaf lists relays whose packets are lost: a dial to one neither succeeds
// nor fails before its bound.
func deaf(t *testing.T, relays int) *localLab {
	t.Helper()
	l := newLocalLab(t, simnet.DatagramFaults{}, 0)
	list := relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(time.Hour), CodeRelayDigits: 2}
	for i := range relays {
		list.Relays = append(list.Relays, relaylist.Relay{ID: i + 1, URL: fmt.Sprintf("https://deaf%d.sim", i+1), Region: "de", Weight: 1})
	}
	tenv(t).useList(list)
	hang := func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, stop := context.WithTimeout(ctx, 30*time.Second) // the transport's dial outlives its request
		defer stop()
		<-c.Done()
		return nil, c.Err()
	}
	tenv(t).trust.Store(&relayTrust{http: &http.Client{Transport: &http.Transport{DialContext: hang, DialTLSContext: hang, DisableKeepAlives: true}}})
	return l
}

// asks records env.reach's calls and answers them with say.
type asks struct {
	mu  sync.Mutex
	got []string
	say func(n int, addr string) error
}

func (a *asks) reach(ctx context.Context, addr string) error {
	a.mu.Lock()
	a.got = append(a.got, addr)
	n := len(a.got)
	a.mu.Unlock()
	if err := a.say(n, addr); err == nil {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (a *asks) hosts() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := slices.Clone(a.got)
	slices.Sort(h)
	return slices.Compact(h)
}

var errNobody = errors.New("nobody there")

// TestLocalAfterSilence: relays that swallow every packet cost a share
// askAfter and askBound together, however many the list has, and each was
// asked; an app that knows there is no internet waits for none of it.
func TestLocalAfterSilence(t *testing.T) {
	t.Parallel()
	for _, relays := range []int{1, 3, 8} {
		synctest.Test(t, func(t *testing.T) {
			l := deaf(t, relays)
			a := &asks{say: func(int, string) error { return errNobody }}
			tenv(t).reach = a.reach
			at := time.Now()
			o, err := Share(l.send, "", []string{l.src})
			must(t, err)
			if took := time.Since(at); !o.Local || took > askAfter+askBound+time.Second {
				t.Errorf("%d relays: local %v after %v", relays, o.Local, took)
			}
			if got := a.hosts(); len(got) != relays || got[0] != "deaf1.sim:443" {
				t.Errorf("asked %v, want all %d relays", got, relays)
			}
			must(t, o.Close())
			at = time.Now()
			o, err = Share(WithLocalNetwork(l.send), "", []string{l.src})
			must(t, err)
			if took := time.Since(at); took >= time.Second {
				t.Errorf("known to be offline: the code after %v", took)
			}
			must(t, o.Close())
			sleepIn(time.Minute)
		})
	}
}

// TestLocalNotWhileARelayAnswers: one relay that takes a connection, on any
// of the tries, keeps the share on the relays for as long as before.
func TestLocalNotWhileARelayAnswers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := deaf(t, 3)
		a := &asks{say: func(n int, addr string) error {
			if n > 10 && strings.HasPrefix(addr, "deaf2") { // the first ones are lost
				return nil
			}
			return errNobody
		}}
		tenv(t).reach = a.reach
		ctx, cancel := context.WithTimeout(l.send, 3*openWaitDefault-time.Second)
		defer cancel()
		if o, err := Share(ctx, "", []string{l.src}); err == nil {
			t.Errorf("a relay is there, and the code is %q", o.Code)
			must(t, o.Close())
		}
		if l.w.Opened() != 0 {
			t.Errorf("%d local sockets opened", l.w.Opened())
		}
		sleepIn(time.Minute)
	})
}

// TestReachableRelayIsNotAsked: a relay that answers within askAfter sees no
// connection it did not see before.
func TestReachableRelayIsNotAsked(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		lab := newNF1Lab(t)
		w := lantest.New(1, simnet.DatagramFaults{})
		tenv(t).lan.Store(&lan.Net{Addrs: lantest.Addrs("192.168.1.37/24"), Listen: w.Listen})
		a := &asks{say: func(int, string) error { return nil }}
		tenv(t).reach = a.reach
		ht := tenv(t).trust.Load().http.Transport.(*http.Transport)
		for _, dial := range []*func(context.Context, string, string) (net.Conn, error){&ht.DialContext, &ht.DialTLSContext} {
			if d := *dial; d != nil {
				*dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
					sleepIn(askAfter / 2)
					return d(ctx, network, addr)
				}
			}
		}
		o, err := Share(lab.ctx, "", []string{tree(t)})
		must(t, err)
		sleepIn(time.Minute)
		if o.Local || len(a.hosts()) != 0 || w.Opened() != 0 {
			t.Errorf("local %v, asked %v, %d local sockets", o.Local, a.hosts(), w.Opened())
		}
		must(t, o.Close())
	})
}

// TestLocalRefusals: what keeps a local share from starting is said as it
// is, at both sides.
func TestLocalRefusals(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLocalLab(t, simnet.DatagramFaults{}, 0)
		const code = "L370-memory-toast-beyond"
		tg := mustTarget(t, l.renv, code)
		tg.RelayOnly = true
		if _, err := Claim(l.recv, tg); !errors.Is(err, ErrHidden) {
			t.Errorf("a claim that hides the address: %v, want ErrHidden", err)
		}
		if _, err := Share(WithRelayOnly(WithLocalNetwork(l.send), true), "", []string{l.src}); !errors.Is(err, ErrHidden) {
			t.Errorf("a share that hides the address: %v, want ErrHidden", err)
		}
		if _, err := Claim(l.recv, mustTarget(t, l.renv, "L50-memory-toast-beyond")); !errors.Is(err, lan.ErrElsewhere) { // its own
			t.Errorf("a code of no other host: %v, want ErrElsewhere", err)
		}
		n := *tenv(t).lan.Load()
		n.Addrs = lantest.Addrs()
		tenv(t).lan.Store(&n)
		if _, err := Share(WithLocalNetwork(l.send), "", []string{l.src}); !errors.Is(err, lan.ErrNoNetwork) {
			t.Errorf("on no network: %v, want ErrNoNetwork", err)
		}
		if _, err := Share(l.send, "", []string{l.src}); !errors.As(err, new(ErrNoRelay)) {
			t.Errorf("on no network, not known to be offline: %v, want ErrNoRelay", err)
		}
		n = *l.renv.lan.Load()
		n.Allowed = refused
		tenv(t).lan.Store(&n)
		for _, ctx := range []context.Context{l.send, WithLocalNetwork(l.send)} {
			if _, err := Share(ctx, "", []string{l.src}); !errors.Is(err, lan.ErrRefused) {
				t.Errorf("refused by the system: %v, want ErrRefused", err)
			}
		}
		l.renv.lan.Store(&n)
		if _, err := Claim(l.recv, mustTarget(t, l.renv, code)); !errors.Is(err, lan.ErrRefused) {
			t.Errorf("refused by the system: %v, want ErrRefused", err)
		}
	})
}

// TestLocalNamedRelay: a relay the person named is asked though the app
// knows of no internet: it may be on this network.
func TestLocalNamedRelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLocalLab(t, simnet.DatagramFaults{}, 0)
		if _, err := Share(WithLocalNetwork(l.send), "dead.sim", []string{l.src}); !errors.As(err, new(ErrUnreachable)) {
			t.Errorf("%v, want ErrUnreachable", err)
		}
	})
}

// refused is a system that does not let the program use the network.
func refused(context.Context, netip.Addr, netip.AddrPort) error { return lan.ErrRefused }
