// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// relayDials counts the receiver's connections to the nf1 relay.
type relayDials struct{ dialed, open atomic.Int32 }

// countRelayDials has te's receivers dial the nf1 relay through d.
func countRelayDials(t *testing.T) *relayDials {
	t.Helper()
	d := &relayDials{}
	te := tenv(t)
	cfg := te.nf1Relay
	te.nf1Relay = func(host string) nfnet.Config {
		c := cfg(host)
		dial := c.DialRelay
		c.DialRelay = func(ctx context.Context, relay string) (net.Conn, error) {
			nc, err := dial(ctx, relay)
			if err != nil {
				return nil, err
			}
			d.dialed.Add(1)
			d.open.Add(1)
			return &countedConn{Conn: nc, end: sync.OnceFunc(func() { d.open.Add(-1) })}, nil
		}
		return c
	}
	return d
}

type countedConn struct {
	net.Conn
	end func()
}

func (c *countedConn) Close() error { c.end(); return c.Conn.Close() }

// TestShareEndsItsReadyConnection: the relay connection a claim opens for
// the transfer is up as the offer is read, and it ends with a share that
// ends before it is accepted, however that is: a code nobody has, a
// decline, a cancel, a phone's suspend, the sender's cancel, or a person
// who never answers. An accepted share's first session takes it.
func TestShareEndsItsReadyConnection(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(t *testing.T, l *nf1Lab, s *sendRun, in *Incoming){
		"declined":  func(_ *testing.T, l *nf1Lab, _ *sendRun, in *Incoming) { in.Decline(l.ctx) },
		"cancelled": func(_ *testing.T, _ *nf1Lab, _ *sendRun, in *Incoming) { in.Close() },
		"suspended": func(_ *testing.T, _ *nf1Lab, _ *sendRun, in *Incoming) { in.Suspend() },
		"the sender left": func(_ *testing.T, _ *nf1Lab, s *sendRun, in *Incoming) {
			_ = s.o.Close()
			<-in.Gone()
		},
		"never answered": func(_ *testing.T, _ *nf1Lab, _ *sendRun, in *Incoming) {
			waitFor(16 * time.Second)
		},
		"accepted": func(t *testing.T, l *nf1Lab, s *sendRun, in *Incoming) {
			if _, err := in.Accept(l.ctx, t.TempDir(), nil); err != nil {
				t.Error(err)
			}
			if err := <-s.done; err != nil {
				t.Error(err)
			}
			waitFor(time.Minute)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newNF1Lab(t)
				d := countRelayDials(t)
				s := l.send(t, tree(t))
				in := l.claim(t, s.o.Code)
				synctest.Wait()
				if n := d.open.Load(); n != 1 {
					t.Errorf("%d connections to the relay as the offer is read, want 1", n)
				}
				end(t, l, s, in)
				synctest.Wait()
				if n := d.open.Load(); n != 0 {
					t.Errorf("%d connections to the relay left after the share's end", n)
				}
				in.Close()
				if name != "accepted" {
					_ = s.o.Close()
					<-s.done
				}
			})
		})
	}
	t.Run("a wrong code", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			l := newNF1Lab(t)
			d := countRelayDials(t)
			s := l.send(t, tree(t))
			tg, err := ParseTarget("", s.o.Code)
			if err != nil {
				t.Fatal(err)
			}
			_ = s.o.Close() // the code is spent
			<-s.done
			if _, err := Claim(l.ctx, tg); err == nil {
				t.Error("a spent code was claimed")
			}
			synctest.Wait()
			if n := d.open.Load(); n != 0 {
				t.Errorf("%d connections to the relay left after the refused claim (%d opened)", n, d.dialed.Load())
			}
		})
	})
}

// waitFor waits d on the bubble's clock.
func waitFor(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// TestNothingOfADirectPathBeforeTheAccept: while a person thinks over an
// offer, longer than the connections opened ahead are held, neither device
// has offered the other an address, no try for a direct path was made and no
// packet went between them, nor has the sender asked the relay for its own
// address; a person who declines leaves it so. One who accepts gets a direct
// path, and the sender asks as soon as it knows, not when the receiver's
// request comes.
func TestNothingOfADirectPathBeforeTheAccept(t *testing.T) {
	t.Parallel()
	for name, accept := range map[string]bool{"accepted": true, "declined": false} {
		for leg, quic := range map[string]bool{"tcp": false, "quic": true} {
			for _, thinks := range []time.Duration{2 * time.Second, 40 * time.Second} {
				t.Run(name+"/"+leg+"/"+thinks.String(), func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						s := &sameLAN{quic: quic, unrated: true}
						l := s.lab(t)
						r := l.send(t, tree(t))
						in := l.claim(t, r.o.Code)
						linked := 0
						quiet := func(when string) {
							t.Helper()
							synctest.Wait()
							s.mu.Lock()
							defer s.mu.Unlock()
							for side, f := range map[string]agent.PathFacts{"sender": r.o.PathFacts(), "receiver": in.PathFacts()} {
								if f.Rounds+f.Attempts+len(f.Direct) != 0 || f.Own != (agent.PathOffer{}) || f.Peer != (agent.PathOffer{}) {
									t.Errorf("%s, the %s has tried a direct path: %+v", when, side, f)
								}
							}
							if s.between != 0 {
								t.Errorf("%s, %d datagrams went between the devices", when, s.between)
							}
							if n := len(s.asked); n != linked {
								t.Errorf("%s, the sender opened a connection to the relay: it asked for its address", when)
							}
						}
						s.mu.Lock()
						linked = len(s.asked) // the agent's link
						s.mu.Unlock()
						waitFor(thinks)
						quiet("before the answer")
						if !accept {
							in.Decline(l.ctx)
							<-r.done
							waitFor(time.Minute)
							quiet("after the refusal")
							return
						}
						if _, err := in.Accept(l.ctx, t.TempDir(), nil); err != nil {
							t.Error(err)
						}
						if err := <-r.done; err != nil {
							t.Error(err)
						}
						if f := r.o.PathFacts(); f.Attempts == 0 || !f.Own.Local {
							t.Errorf("the accepted share tried no direct path: %+v", f)
						}
						if quic { // the TCP leg's relay takes no question
							s.mu.Lock()
							asked := s.asked[linked:]
							s.mu.Unlock()
							if len(asked) == 0 {
								t.Error("the sender never asked for its address")
							} else if d := asked[0].Sub(s.accept); d > 200*time.Millisecond {
								t.Errorf("the sender asked for its address %v after the accept, want within 200ms: the accept takes 150ms to it", d)
							}
						}
						waitFor(time.Minute)
					})
				})
			}
		}
	}
}
