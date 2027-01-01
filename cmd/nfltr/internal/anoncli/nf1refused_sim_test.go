// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaystatus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
)

// refusingRelay answers every agent's connection as a relay over its limit
// on registrations with no account does (relaycore core/nf1anon).
type refusingRelay struct {
	pb.UnimplementedDispatcherServer
}

const registrationRefusal = "nf1: over the relay's limit on registrations with no account (source)"

func (refusingRelay) ConnectHTTP(grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]) error {
	return relaystatus.New(codes.ResourceExhausted, relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED, registrationRefusal).Err()
}

// TestNF1ShareRegistrationRefused: a sender whose nf1 relay refuses its
// address (the relay's limit on registrations with no account) exits at
// once with the relay's refusal and the next step, never a silent wait,
// before any code is shown (no receiver is left with a code that fails),
// and offers no new code (one would be refused the same way).
func TestNF1ShareRegistrationRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := simRelay(t, "r1.sim", anonshare.Limits{Cap: 1 << 30, DayBytes: 1 << 30, PerHour: 100, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 30}, nil)
		ln, err := simNet(t).Listen("10.0.0.9:8443")
		if err != nil {
			t.Fatal(err)
		}
		srv := grpc.NewServer()
		pb.RegisterDispatcherServer(srv, refusingRelay{})
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(srv.Stop)
		te := tenv(t)
		relay := te.nf1Relay
		te.nf1Relay = func(r string) nfnet.Config { c := relay(r); c.AgentRelay = "10.0.0.9:8443"; return c }

		src := tree(t)
		tm := newTerm(t, "", false)
		start := time.Now()
		c := sendCmd([]string{"--relay", f.Host, src}, tm.io)
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("the refused sender exited after %v, want at once", took)
		}
		want := "nfltr: the relay " + simNF1Host + " refused this share's address (" + registrationRefusal + "); nothing was shared and no code was made: wait until another share from this network ends, or a few minutes, then run nfltr send " + src + " --relay " + f.Host + "\n"
		if c != 1 || !strings.Contains(tm.err.String(), want) || strings.Contains(tm.err.String(), "for a new code") || codeRE.MatchString(tm.out.String()) || tm.out.String() != "" {
			t.Fatalf("a refused registration: exit %d, %s%s\nwant exit 1, no code and %q", c, tm.out, tm.err, want)
		}
	})
}

// TestShareShowsNoCodeBeforeRegistration: a sender whose agent cannot reach
// its nf1 relay (every dial refused) gets an error naming the next step
// and NO code: Share returns no Outgoing, and nfltr send prints nothing on
// stdout (showCode never ran). The code exists only once the share's
// address is registered.
func TestShareShowsNoCodeBeforeRegistration(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := simRelay(t, "r1.sim", anonshare.Limits{Cap: 1 << 30, DayBytes: 1 << 30, PerHour: 100, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 30}, nil)
		te := tenv(t)
		dials := 0
		refuse := func(context.Context, string, string) (net.Conn, error) {
			dials++
			return nil, errors.New("connection refused")
		}
		te.nf1Agent = func(ctx context.Context) context.Context { return agenttest.WithDialRelay(ctx, refuse) }
		relay := te.nf1Relay
		te.nf1Relay = func(r string) nfnet.Config { c := relay(r); c.DialRelay = nil; return c }

		src := tree(t)
		o, err := Share(tctx(t), f.Host, []string{src})
		var unserved ErrNotServed
		if o != nil || !errors.As(err, &unserved) || dials == 0 {
			t.Fatalf("Share = %v, %v after %d dials; want no Outgoing and ErrNotServed", o, err, dials)
		}
		tm := newTerm(t, "", false)
		tm.io.interruptAfter = func(context.Context) (context.Context, context.CancelFunc) { // past listenWait (newTerm's 30 s is not)
			return context.WithTimeout(tctx(t), 2*listenWait)
		}
		c := sendCmd([]string{"--relay", f.Host, src}, tm.io)
		want := "; nothing was shared and no code was made: check the network (or --relay), then run nfltr send " + src + " --relay " + f.Host + "\n"
		if c != 1 || tm.out.String() != "" || !strings.Contains(tm.err.String(), "could not register the share's address with the relay "+simNF1Host) || !strings.Contains(tm.err.String(), want) {
			t.Fatalf("dial refused: exit %d, stdout %q, stderr %q; want exit 1, no stdout (no code) and %q", c, tm.out, tm.err, want)
		}
	})
}

// TestShareDropsItsRegistration: the address is registered while the box
// opens, so a share the relay refuses, or its person cancels, has a
// registration under way or done that nothing will use. Share returns as
// soon as without one, whether the nf1 relay answers or is silent, and no
// dial of it goes on or starts after.
func TestShareDropsItsRegistration(t *testing.T) {
	t.Parallel()
	const answer = 2 * time.Second // the relay's, to the open
	for _, c := range []struct {
		name           string
		silent, cancel bool // the nf1 relay answers nothing; the person cancels, the relay would take the share
	}{{"refused", false, false}, {"refused, nf1 silent", true, false}, {"cancelled", false, true}, {"cancelled, nf1 silent", true, true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				lim := busyLimits()
				if c.cancel {
					lim = anonshare.DefaultLimits
				}
				f := simRelay(t, "r1.sim", lim, nil)
				te, n := tenv(t), simNet(t)
				slow := *te.trust.Load()
				slow.http = &http.Client{Transport: asking{slow.http.Transport, func(ctx context.Context) error {
					select {
					case <-time.After(answer):
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				}}}
				te.trust.Store(&slow)
				var dials, open atomic.Int32
				te.nf1Agent = func(ctx context.Context) context.Context {
					return agenttest.WithDialRelay(ctx, func(ctx context.Context, network, addr string) (net.Conn, error) {
						dials.Add(1)
						open.Add(1)
						defer open.Add(-1)
						if c.silent {
							<-ctx.Done()
							return nil, ctx.Err()
						}
						return n.Dial(ctx, network, addr)
					})
				}
				ctx, cancel := context.WithCancel(tctx(t))
				defer cancel()
				want, wantErr := answer, anonshare.ErrBusy
				if c.cancel {
					want, wantErr = answer/2, context.Canceled
					time.AfterFunc(want, cancel)
				}
				start := time.Now()
				o, err := Share(ctx, f.Host, []string{tree(t)})
				if took := time.Since(start); o != nil || !errors.Is(err, wantErr) || took > want+100*time.Millisecond {
					t.Errorf("Share = %v, %v after %v; want %v after %v", o, err, took, wantErr, want)
				}
				synctest.Wait() // a dial given up returns
				was := dials.Load()
				if was == 0 || open.Load() != 0 {
					t.Errorf("%d dials of the registration, %d still open; want some, none open", was, open.Load())
				}
				sleepIn(time.Minute)
				if now := dials.Load(); now != was {
					t.Errorf("%d more dials after Share returned", now-was)
				}
			})
		})
	}
}

// asking sends each request once before returned nil.
type asking struct {
	http.RoundTripper
	before func(context.Context) error
}

func (a asking) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := a.before(r.Context()); err != nil {
		return nil, err
	}
	return a.RoundTripper.RoundTrip(r)
}
