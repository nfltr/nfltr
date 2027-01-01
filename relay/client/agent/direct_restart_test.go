// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// kill ends d as its process's death does: its sessions are gone, none is
// told, and its direct connections end.
func (d *directServer) kill() {
	d.mu.Lock()
	clear(d.sessions)
	d.mu.Unlock()
	closeTestDirect(d)
}

// restarting is a client session of either kind whose agent's process can
// be replaced: next installs a new process of the same machine and returns
// the old one.
type restarting struct {
	ds     *DirectSession
	tc     io.ReadWriter
	events chan PathEvent
	next   func() *linkSessions
	// serving is the process that takes the relayed streams now
	serving func() *linkSessions
	cut     func() // the relayed streams open now end, as with their agent's connection
}

// gate is the client's opens through the relay: closed, it opens none (so
// no direct path forms and the session stays relayed); answer, when set,
// is the relay's refusal of each. It keeps the process the last one named, and
// whether one named none.
type gate struct {
	shut   atomic.Bool
	answer atomic.Pointer[link.Abort]
	named  atomic.Pointer[dataplane.Instance]
	bare   atomic.Bool
}

func (g *gate) open(ctx context.Context, open func() (net.Conn, error)) (net.Conn, error) {
	i := relaydial.Instance(ctx)
	g.named.Store(&i)
	if i.IsZero() {
		g.bare.Store(true)
	}
	if a := g.answer.Load(); a != nil {
		return nil, a
	}
	if g.shut.Load() {
		return nil, errors.New("the relay opens no session")
	}
	return open()
}

func orgRestarting(t *testing.T, g *gate) *restarting {
	return orgRestartingDial(t, g, func(dial rigDial) rigDial { return dial })
}

// rigDial dials a service's target (ServiceTable.dial).
type rigDial = func(context.Context, string, string) (net.Conn, error)

// orgRestartingDial is orgRestarting, the agent's dials to its target made
// by wrap's.
func orgRestartingDial(t *testing.T, g *gate, wrap func(rigDial) rigDial) *restarting {
	r := newDirectRig(t, DirectOn, rigMem)
	r.l.targets.services.dial = wrap(r.l.targets.services.dial)
	relayed := r.d.cfg.Relayed
	r.d.cfg.Relayed = func(ctx context.Context, route string) (net.Conn, error) {
		return g.open(ctx, func() (net.Conn, error) { return relayed(ctx, route) })
	}
	ds, tc, events := r.session(t)
	return &restarting{ds: ds, tc: tc, events: events,
		serving: func() *linkSessions { r.mu.Lock(); defer r.mu.Unlock(); return r.l },
		next: func() *linkSessions {
			table := r.table()
			r.mu.Lock()
			defer r.mu.Unlock()
			old := r.l
			r.l = &linkSessions{ctx: old.ctx, targets: sessionTargets{services: table, agent: "web", qad: old.targets.qad}, logger: old.logger, growth: &tcpStreamGrowth{}}
			return old
		},
		cut: func() {
			for _, c := range r.opened() {
				_ = c.Close()
			}
		}}
}

// opened is the rig's relayed streams open now, each handed out once.
func (r *directRig) opened() []net.Conn {
	r.mu.Lock()
	defer r.mu.Unlock()
	conns := r.conns
	r.conns = nil
	return conns
}

func nf1Restarting(t *testing.T, g *gate) *restarting {
	r := newNF1Rig(t, DirectOn, rigMem)
	ds, tc := r.handshake(t)
	events := make(chan PathEvent, 16)
	conns := []net.Conn{ds.raw}
	open := func(ctx context.Context) (net.Conn, error) {
		return g.open(ctx, func() (net.Conn, error) {
			c, err := r.open(ctx)
			if err == nil {
				r.mu.Lock()
				conns = append(conns, c)
				r.mu.Unlock()
			}
			return c, err
		})
	}
	if err := ds.RunNF1(tc.ConnectionState(), NF1Route{Addr: r.lis.Address(), Open: open}, DirectOn, pathSink(events)); err != nil {
		t.Fatal(err)
	}
	return &restarting{ds: ds, tc: tc, events: events,
		serving: func() *linkSessions { r.mu.Lock(); defer r.mu.Unlock(); return r.l },
		next: func() *linkSessions {
			table := nf1TableOn(t, r.lis, memEchoTarget, DirectOn, r.host)
			r.mu.Lock()
			defer r.mu.Unlock()
			old := r.l
			r.l = &linkSessions{ctx: old.ctx, targets: sessionTargets{services: table, agent: "web", qad: old.targets.qad}, logger: old.logger, growth: &tcpStreamGrowth{}}
			return old
		},
		cut: func() {
			r.mu.Lock()
			open := conns
			conns = nil
			r.mu.Unlock()
			for _, c := range open {
				_ = c.Close()
			}
		}}
}

// ping sends a byte through the session's echo and back.
func (s *restarting) ping(t *testing.T) {
	t.Helper()
	if _, err := s.tc.Write([]byte{'p'}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(s.tc, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
}

// TestDirectRestartedAgentEndsTheSession: the serving agent restarts while
// a session is open, on its relayed or its direct path. The new process
// holds no such session and says so inside the re-attach's own TLS, as the
// session's machine (or address): the session ends on that answer, with
// that reason, instead of opening a stream a second until the detach bound.
func TestDirectRestartedAgentEndsTheSession(t *testing.T) {
	t.Parallel()
	for kind, start := range map[string]func(*testing.T, *gate) *restarting{"organisation": orgRestarting, "nf1": nf1Restarting} {
		for _, path := range []string{PathRelayed, PathDirect} {
			t.Run(kind+"/"+path, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					settleAtEnd(t)
					g := &gate{}
					g.shut.Store(path == PathRelayed)
					s := start(t, g)
					waitPath(t, s.events, path)
					s.ping(t)
					g.shut.Store(false)
					began := time.Now()
					// the old process's relayed streams, before the client opens one to the new
					old := s.next()
					s.cut()
					old.targets.services.direct.kill()
					if _, err := s.tc.Read(make([]byte, 1)); err == nil {
						t.Fatal("a byte came from a session its agent forgot")
					}
					<-s.ds.Done()
					if d := time.Since(began); d > 2*time.Second {
						t.Fatalf("the session ended %s after its agent restarted, want at the new process's answer", d)
					}
					if err := s.ds.Err(); !errors.Is(err, ErrSessionForgotten) {
						t.Fatalf("the session ended with %v, want %v", err, ErrSessionForgotten)
					}
				})
			})
		}
	}
}

// TestDirectReattachWhileTheSessionIsSetUp: a session's relayed stream is
// cut while its agent still dials the service's target, which takes longer
// than a re-attach waits for a session being set up. The agent cannot say
// that it holds no such session, so it does not: the client asks again, and
// the session goes on once the target answered. Alone, the re-attach is the
// session's stream when that wait ends, so a wrong refusal always ends the
// session. Beside a direct move it need not be: both waits end at the same
// instant, and a client that takes the direct stream's reset first has asked
// again by the time it reads the refusal, and goes on.
func TestDirectReattachWhileTheSessionIsSetUp(t *testing.T) {
	t.Parallel()
	for name, alone := range map[string]bool{"alone": true, "beside a direct move": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				g := &gate{}
				g.shut.Store(alone)
				s := orgRestartingDial(t, g, func(dial rigDial) rigDial {
					return func(ctx context.Context, network, addr string) (net.Conn, error) {
						pause(e2eeHeaderTimeout * 3 / 2)
						return dial(ctx, network, addr)
					}
				})
				if alone {
					waitPath(t, s.events, PathRelayed) // its punch failed: the next is after the target's answer
					g.shut.Store(false)
				}
				began := time.Now()
				s.cut()
				s.ping(t)
				if err := s.ds.Err(); err != nil {
					t.Fatalf("the session goes on with an end's reason: %v", err)
				}
				if d := time.Since(began); d < e2eeHeaderTimeout {
					t.Fatalf("the target answered after %s, before the re-attach's wait ended: nothing was tested", d)
				}
			})
		})
	}
}

// TestDirectRefusalOfAReplacedStream: a direct move replaced the re-attach
// that the agent then refuses, so the path layer no longer reads its stream.
// The refusal still ends the session once the direct stream ends unanswered,
// at once, whichever comes first, and not a second later or at the detach
// bound; an agent that answered the direct stream holds the session, which
// then asks again when that stream ends, and goes on.
func TestDirectRefusalOfAReplacedStream(t *testing.T) {
	t.Parallel()
	for _, answered := range []string{"never", "never, and ended before the refusal", "before the refusal", "after the refusal"} {
		t.Run("direct stream answered "+answered, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r := newDirectRig(t, DirectOn, rigMem)
				var tries atomic.Int32
				refuse := make(chan struct{})
				web := r.client.o.machine(t, "web", nil, time.Hour, false)
				relayed := r.d.cfg.Relayed
				r.d.cfg.Relayed = func(ctx context.Context, route string) (net.Conn, error) {
					if tries.Add(1) > 1 {
						return relayed(ctx, route) // the rig's agent, which holds the session
					}
					c, s := net.Pipe()
					go func() {
						tc := tlsend.Server(s, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{web}, ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{orgReattachALPN}})
						if tc.Handshake() != nil {
							return
						}
						o, err := pathswitch.ReadOpen(pathStream{Conn: tc})
						<-refuse
						if err == nil {
							pathswitch.Refuse(o)
						}
					}()
					return c, nil
				}
				ds, tc := r.handshake(t) // not Run: the test is its loop
				key, err := sessionKey(tc.ConnectionState())
				if err != nil {
					t.Fatal(err)
				}
				ds.mu.Lock()
				ds.key, ds.pair, ds.on = key, r.d.pair("web", "web"), func(PathEvent) {}
				ds.mu.Unlock()
				for _, c := range r.opened() {
					_ = c.Close()
				}
				synctest.Wait()
				if ds.Path() != PathRelayed || tries.Load() != 1 {
					t.Fatalf("on %s after %d re-attaches, want the first one's stream", ds.Path(), tries.Load())
				}
				near, far := net.Pipe()
				go io.Copy(io.Discard, far) //nolint:errcheck
				heard := new(atomic.Bool)
				if _, err := ds.c.Move(pathStream{Conn: near}, PathDirect, func(e uint64) []byte { ds.moving(e, heard); return []byte("token") }); err != nil {
					t.Fatal(err)
				}
				never := strings.HasPrefix(answered, "never")
				heard.Store(answered == "before the refusal")
				began := time.Now()
				first, second := func() { close(refuse) }, func() { _ = far.Close() }
				if never && answered != "never" {
					first, second = second, first
				}
				first()
				synctest.Wait()
				if ds.ended() {
					t.Fatal("the session ended before both the refusal and its direct stream's end")
				}
				heard.Store(!never)
				second()
				select {
				case <-ds.Done():
				case <-after(t, 3*time.Second):
				}
				if !never {
					(&restarting{tc: tc}).ping(t)
					if err := ds.Err(); err != nil {
						t.Fatalf("the session goes on with an end's reason: %v", err)
					}
					return
				}
				if err := ds.Err(); !errors.Is(err, ErrSessionForgotten) || tries.Load() != 1 {
					t.Fatalf("the session's end: %v after %d re-attaches, want %v after 1", err, tries.Load(), ErrSessionForgotten)
				}
				if d := time.Since(began); d > 0 {
					t.Fatalf("the session ended %s after both, want at once", d)
				}
			})
		})
	}
}

// refuseIn answers a re-attach's OPEN on tc as an agent without the session,
// its end clean or cut.
func refuseIn(tc *tlsend.Conn, clean bool) {
	if tc.Handshake() != nil {
		return
	}
	o, err := pathswitch.ReadOpen(pathStream{Conn: tc})
	if err != nil {
		return
	}
	if clean {
		pathswitch.Refuse(o)
		return
	}
	// the relay lets the ABORT through and cuts the stream before its end;
	// the rig's client had one byte back
	_, _ = tc.Write(binary.AppendUvarint([]byte{'X'}, 1))
	_ = tc.Reset()
}

// refusalFromTheRelay: what is not the serving machine's own whole answer
// ends no session, whatever it says: the refusal in the clear, inside a
// TLS that the relay (or another machine of the organisation) ends, and
// the machine's own refusal cut before its end. The session asks again,
// and once the relay carries a re-attach to its holder it goes on.
func refusalFromTheRelay(t *testing.T) {
	for what, answer := range map[string]func(t *testing.T, r *directRig, s net.Conn){
		"in the clear": func(_ *testing.T, _ *directRig, s net.Conn) {
			go io.Copy(io.Discard, s) //nolint:errcheck
			_, _ = s.Write(binary.AppendUvarint([]byte{'X'}, 1))
			_ = s.Close()
		},
		"under another machine's certificate": func(t *testing.T, r *directRig, s net.Conn) {
			eve := r.client.o.machine(t, "eve", []string{"db"}, time.Hour, false)
			refuseIn(tlsend.Server(s, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{eve}, ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{orgReattachALPN}}), true)
		},
		"the machine's own, cut": func(t *testing.T, r *directRig, s net.Conn) {
			web := r.client.o.machine(t, "web", nil, time.Hour, false)
			refuseIn(tlsend.Server(s, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{web}, ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{orgReattachALPN}}), false)
		},
	} {
		r := newDirectRig(t, DirectOn, rigMem)
		var tried atomic.Int32
		relayed := r.d.cfg.Relayed
		var hostile atomic.Bool
		r.d.cfg.Relayed = func(ctx context.Context, route string) (net.Conn, error) {
			if !hostile.Load() {
				return relayed(ctx, route)
			}
			tried.Add(1)
			c, s := net.Pipe()
			go answer(t, r, s)
			return c, nil
		}
		ds, tc, events := r.session(t)
		waitPath(t, events, PathDirect)
		s := &restarting{ds: ds, tc: tc}
		s.ping(t)
		hostile.Store(true)
		p := r.d.pair("web", "web")
		p.mu.Lock()
		_ = p.q.CloseWithError(0, "the direct path dies")
		p.mu.Unlock()
		select {
		case <-ds.Done():
			t.Fatalf("a refusal %s ended the session: %v", what, ds.Err())
		case <-after(t, 5*time.Second):
		}
		if tried.Load() == 0 {
			t.Fatalf("a refusal %s: no re-attach was tried, nothing was tested", what)
		}
		hostile.Store(false)
		s.ping(t)
		if err := ds.Err(); err != nil {
			t.Fatalf("a refusal %s left the session a reason to end: %v", what, err)
		}
	}
}

// TestRefusal: only pathswitch's whole ABORT is a refusal.
func TestRefusal(t *testing.T) {
	t.Parallel()
	whole := binary.AppendUvarint([]byte{'X'}, 1<<40)
	for _, c := range []struct {
		b    []byte
		want bool
	}{{whole, true}, {[]byte{'X', 0}, true}, {nil, false}, {[]byte{'X'}, false}, {whole[:3], false}, {append([]byte{'X', 0}, 'X'), false}, {[]byte{'E', 0}, false}} {
		if got := refusal(c.b); got != c.want {
			t.Errorf("refusal(%x) = %v, want %v", c.b, got, c.want)
		}
	}
}

// refusalUnderAnotherKey: an address's re-attach answered under another key
// is refused with the pin, before any refusal inside it is read.
func refusalUnderAnotherKey(t *testing.T) {
	r := newNF1Rig(t, DirectOn, rigMem)
	other, _, err := nf1.Mint("relay.example")
	if err != nil {
		t.Fatal(err)
	}
	cs, ss := net.Pipe()
	go refuseIn(tlsend.Server(ss, nf1ReattachTLS(other)), true)
	called := false
	if _, _, err := r.d.reattachOn(t.Context(), cs, nf1ReattachClientTLS(r.lis.Address()), nil, new(atomic.Bool), func() { called = true }); err == nil || called {
		t.Fatalf("a re-attach under another address's key: %v, refusal taken %v", err, called)
	}
}
