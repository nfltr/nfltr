// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// readyLab is a relay stand-in that serves l's address and counts its data
// connections and sessions.
type readyLab struct {
	l            *nf1.Listener
	cfg          Config
	dialed, open *atomic.Int32
	sessions     atomic.Int32
}

func newReadyLab(t *testing.T) *readyLab {
	t.Helper()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	r := &readyLab{l: l}
	r.cfg, r.dialed, r.open = everyConnRelay(t, func(_ *pb.TCPData, s *dataplane.Session) {
		r.sessions.Add(1)
		c, err := l.Accept(context.Background(), s)
		if err != nil {
			_ = s.Close()
			return
		}
		_, _ = io.Copy(c, c)
		_ = c.Close()
	})
	return r
}

// session opens a session to the lab's address and has a word echoed.
func (r *readyLab) session(t *testing.T, d *Dialer) *Conn {
	t.Helper()
	c, err := d.DialTarget(t.Context(), Target{Kind: AddressTarget, Address: r.l.Address()}, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("word")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	return c
}

func (r *readyLab) want(t *testing.T, when string, dialed, open, sessions int32) {
	t.Helper()
	synctest.Wait()
	if d, o, s := r.dialed.Load(), r.open.Load(), r.sessions.Load(); d != dialed || o != open || s != sessions {
		t.Errorf("%s: %d data connections (%d open) with %d sessions, want %d (%d) with %d", when, d, o, s, dialed, open, sessions)
	}
}

// TestReady: the data connection opened ahead carries no session until one
// is dialled, then the first one, and one only (relay spec/FirstWords.tla
// QuietUnpaired, OneSession).
func TestReady(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newReadyLab(t)
		d := dialer(t, r.cfg)
		d.Ready(t.Context(), "Relay.Example:443", DirectOff) // the address's relay.example:443
		r.want(t, "opened ahead", 1, 1, 0)
		bubbleWait(readyHold - time.Second)
		first := r.session(t, d)
		r.want(t, "the first session", 1, 1, 1)
		bubbleWait(readyHold) // its hold is over: the session stays
		if _, err := first.Write([]byte("more")); err != nil {
			t.Errorf("the session after the hold: %v", err)
		}
		second := r.session(t, d)
		r.want(t, "the second session", 2, 2, 2)
		_, _ = first.Close(), second.Close()
		_ = d.Close()
		bubbleWait(time.Minute)
	})
}

// TestReadyUnused: a data connection opened ahead that no session takes
// ends: at its hold's end, as the Dialer closes, as another is opened, and
// when the first session goes to another relay.
func TestReadyUnused(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(t *testing.T, r *readyLab, d *Dialer) (dialed, open, sessions int32){
		"its hold passes": func(*testing.T, *readyLab, *Dialer) (int32, int32, int32) {
			bubbleWait(readyHold)
			return 1, 0, 0
		},
		"the Dialer closes": func(_ *testing.T, _ *readyLab, d *Dialer) (int32, int32, int32) {
			_ = d.Close()
			return 1, 0, 0
		},
		"another is opened": func(t *testing.T, _ *readyLab, d *Dialer) (int32, int32, int32) {
			d.Ready(t.Context(), "relay.example:443", DirectOff)
			return 2, 1, 0
		},
		"the session is another relay's": func(t *testing.T, r *readyLab, d *Dialer) (int32, int32, int32) {
			d.Ready(t.Context(), "elsewhere.example:443", DirectOff)
			r.want(t, "opened to another relay", 2, 1, 0)
			c := r.session(t, d)
			t.Cleanup(func() { _ = c.Close() }) // after its data connections are counted
			return 3, 1, 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newReadyLab(t)
				d := dialer(t, r.cfg)
				d.Ready(t.Context(), "relay.example:443", DirectOff)
				r.want(t, "opened ahead", 1, 1, 0)
				dialed, open, sessions := end(t, r, d)
				r.want(t, name, dialed, open, sessions)
				_ = d.Close()
				d.Ready(t.Context(), "relay.example:443", DirectOff) // a closed Dialer opens none
				r.want(t, "closed", dialed, 0, sessions)
				bubbleWait(time.Minute)
			})
		})
	}
}

// TestReadyFailed: a data connection opened ahead that did not come up,
// hangs or ended while it waited costs the session nothing but, at most,
// readyJoin: it dials its own.
func TestReadyFailed(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		first func(ctx context.Context, dial func() (net.Conn, error)) (net.Conn, error) // the first dial
		wait  time.Duration                                                              // from Ready to the session
		bound time.Duration                                                              // the session's
	}{
		"refused": {first: func(context.Context, func() (net.Conn, error)) (net.Conn, error) { return nil, errors.New("refused") }},
		"hangs": {first: func(ctx context.Context, _ func() (net.Conn, error)) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
			wait: time.Second, bound: readyJoin - time.Second},
		"ended as it waited": {first: func(_ context.Context, dial func() (net.Conn, error)) (net.Conn, error) {
			c, err := dial()
			if err == nil {
				context.AfterFunc(within(2*time.Second), func() { _ = c.Close() })
			}
			return c, err
		}, wait: 3 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newReadyLab(t)
				dial, n := r.cfg.DialRelay, 0
				r.cfg.DialRelay = func(ctx context.Context, relay string) (net.Conn, error) {
					if n++; n > 1 {
						return dial(ctx, relay)
					}
					return tc.first(ctx, func() (net.Conn, error) { return dial(ctx, relay) })
				}
				d := dialer(t, r.cfg)
				d.Ready(t.Context(), "relay.example:443", DirectOff)
				bubbleWait(tc.wait)
				began := time.Now()
				c := r.session(t, d)
				if took := time.Since(began); took != tc.bound {
					t.Errorf("the session was up after %v, want %v", took, tc.bound)
				}
				if s := r.sessions.Load(); s != 1 {
					t.Errorf("%d sessions, want 1", s)
				}
				_ = c.Close()
				_ = d.Close()
				bubbleWait(time.Minute)
			})
		})
	}
}

// within is a context that ends d later on the bubble's clock.
func within(d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	context.AfterFunc(ctx, cancel)
	return ctx
}

// TestReadyDrained: the relay restarts with a data connection opened ahead
// at it: the session is the new process's (link.ErrGoAway: once more).
func TestReadyDrained(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	old, drained := drainingNF1Relay(t)
	cfg, srvc, _ := nf1Relay(t, l)
	var n atomic.Int32
	d := dialer(t, cfg)
	d.cfg.DialRelay = restartingRelay(old, cfg.DialRelay, &n)
	d.Ready(t.Context(), l.Address().Relay, DirectOff)
	<-drained
	c, err := dial(t, d, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	srv := <-srvc
	defer srv.Close() //nolint:errcheck
	echoAndHalfCloseWith(t, c, srv)
	if got := n.Load(); got != 2 {
		t.Errorf("%d data connections, want 2", got)
	}
}

// TestNF1DirectHellosGoWithTheOpen: a dial that wants direct paths sends
// its ClientHello, and its control session's mark and ClientHello, before
// the relay or the listener answered (TestNF1ClientHelloGoesWithOpen is a relayed
// only dial's), and no proof before the answer: nothing follows either.
func TestNF1DirectHellosGoWithTheOpen(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, _, err := nf1.Mint("relay.example:443")
		if err == nil {
			l, err = l.WithDirect()
		}
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan string, 2)
		cfg, _, _ := everyOpenRelay(t, func(o *pb.TCPData, s *dataplane.Session) {
			defer s.Close() //nolint:errcheck
			kind, mark := "session", 0
			if o.GetNf1Control() {
				kind, mark = "control", 1
			}
			b := make([]byte, 4096)
			n := 0
			for more := within(5 * time.Second); more.Err() == nil; { // no answer all the while
				_ = s.SetReadDeadline(time.Now().Add(time.Second))
				m, _ := s.Read(b[n:])
				n += m
			}
			b = b[:n]
			if mark == 1 && (n == 0 || b[0] != 'C') {
				t.Errorf("the control session starts with %q", b)
			}
			if n < mark+5 || b[mark] != 0x16 || n != mark+5+int(binary.BigEndian.Uint16(b[mark+3:])) {
				t.Errorf("%s: %d bytes before the answer, want one ClientHello", kind, n)
			}
			got <- kind
		})
		d := dialer(t, cfg)
		udp := simnet.NewDatagrams(1, simnet.DatagramFaults{})
		ctx, cancel := context.WithTimeout(relaydial.WithUDP(t.Context(), func() net.PacketConn { return udp.Listen("198.51.100.2:40001") }), 10*time.Second)
		defer cancel()
		if c, err := d.DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: DirectOn, First: []byte("first")}); err == nil {
			_ = c.Reset()
			t.Error("a session with no answer is up")
		}
		if a, b := <-got, <-got; a == b {
			t.Errorf("two sessions of kind %s", a)
		}
		_ = d.Close()
		bubbleWait(time.Minute)
	})
}

// TestNF1OfferedFramingIsTheAnswers: a dial that wants direct paths offers
// the framing before it knows the answer, and the session is what the
// answer says: a listener without direct paths gets a plain one, and one
// that takes them a framed one, which stays relayed when this host opens no
// socket for them.
func TestNF1OfferedFramingIsTheAnswers(t *testing.T) {
	//serial: it replaces relaydial.DirectClient
	sockets := relaydial.DirectClient
	relaydial.DirectClient = func(context.Context, any) (any, error) { return nil, errors.New("no socket") }
	defer func() { relaydial.DirectClient = sockets }()
	for name, direct := range map[string]bool{"a listener without direct paths": false, "no socket here": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l, _, err := nf1.Mint("relay.example:443")
				if err == nil && direct {
					l, err = l.WithDirect()
				}
				if err != nil {
					t.Fatal(err)
				}
				kinds := make(chan byte, 1)
				cfg, _, _ := everyConnRelay(t, func(o *pb.TCPData, s *dataplane.Session) {
					defer s.Close() //nolint:errcheck
					if o.GetNf1Control() {
						<-s.Done()
						return
					}
					if err := l.WriteAnswer(s); err != nil {
						t.Error(err)
						return
					}
					kind := byte(nf1.KindPlain)
					var tc *tls.Conn
					var err error
					if direct { // as an agent serves it (client/agent serveNF1Session)
						tc, kind, err = l.AdmitKind(context.Background(), s)
					} else {
						tc, err = l.Admit(context.Background(), s)
					}
					if err != nil {
						t.Error(err)
						return
					}
					kinds <- kind
					_, _ = io.Copy(io.Discard, tc)
				})
				var why []string
				cfg.Events = func(e Event) {
					if e.Kind == "path" {
						why = append(why, e.Reason)
					}
				}
				d := dialer(t, cfg)
				wantKind, wantWhy := byte(nf1.KindPlain), agent.ReasonOff
				if direct {
					wantKind, wantWhy = nf1.KindFramed, "no_socket"
				}
				ctx := relaydial.WithUDP(t.Context(), func() net.PacketConn { return nil }) // no monitor of the host's network
				c, err := d.DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address(), Share: true}, DialOptions{Direct: DirectOn, First: []byte("first")})
				if err != nil {
					t.Fatal(err)
				}
				if k := <-kinds; k != wantKind {
					t.Errorf("a session of kind %q, want %q", k, wantKind)
				}
				if len(why) != 1 || why[0] != wantWhy {
					t.Errorf("the path events say %q, want %q", why, wantWhy)
				}
				_ = c.Reset()
				_ = d.Close()
				bubbleWait(time.Minute)
			})
		})
	}
}

// TestReadyDirect: with direct paths on, a second data connection is opened
// ahead, for the control session that goes beside the first session. Each
// carries one session, none before the dial, and one that nothing takes ends
// as the first one does (relay spec/FirstWords.tla QuietUnpaired, OneSession,
// NoneLeft).
func TestReadyDirect(t *testing.T) {
	t.Parallel()
	dial := func(t *testing.T, r *readyLab, d *Dialer, mode DirectMode) *Conn {
		t.Helper()
		c, err := d.DialTarget(t.Context(), Target{Kind: AddressTarget, Address: r.l.Address()}, DialOptions{Direct: mode})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for name, f := range map[string]func(t *testing.T, r *readyLab, d *Dialer){
		"both are taken": func(t *testing.T, r *readyLab, d *Dialer) {
			bubbleWait(readyHold - time.Second)
			c := dial(t, r, d, DirectOn)
			synctest.Wait()                                         // the control session's open is counted
			r.want(t, "the first session", 2, 1, r.sessions.Load()) // its control session ended: this listener takes no direct path
			_ = c.Close()
		},
		"a relayed session leaves the control session's": func(t *testing.T, r *readyLab, d *Dialer) {
			c := dial(t, r, d, DirectOff)
			r.want(t, "a relayed session", 2, 2, 1)
			bubbleWait(readyHold)
			r.want(t, "past the hold", 2, 1, 1)
			_ = c.Close()
		},
		"the person took too long": func(t *testing.T, r *readyLab, d *Dialer) {
			bubbleWait(readyHold)
			r.want(t, "past the hold", 2, 0, 0)
			_ = dial(t, r, d, DirectOn).Close()
			synctest.Wait()
			r.want(t, "its own ones", 4, 0, r.sessions.Load())
		},
		"the Dialer closes": func(t *testing.T, r *readyLab, d *Dialer) {
			_ = d.Close()
			r.want(t, "closed", 2, 0, 0)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newReadyLab(t)
				d := dialer(t, r.cfg)
				d.Ready(t.Context(), "relay.example:443", DirectOn)
				r.want(t, "opened ahead", 2, 2, 0)
				f(t, r, d)
				_ = d.Close()
				bubbleWait(time.Minute)
			})
		})
	}
}

// TestAWatchTakesNoSessionsPlace: a share's watch (agent direct_word.go) goes
// on a data connection of its own, which says that it is an extra one, so the
// relay counts it apart from the source's sessions (nf1.source_max), and it
// leaves the connections opened ahead, or kept (QUICAgain), to the sessions
// that wait for them.
func TestAWatchTakesNoSessionsPlace(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newReadyLab(t)
		var last atomic.Pointer[firstBytes]
		dial := r.cfg.DialRelay
		r.cfg.DialRelay = func(ctx context.Context, host string) (net.Conn, error) {
			c, err := dial(ctx, host)
			if err != nil {
				return nil, err
			}
			f := &firstBytes{Conn: c}
			last.Store(f)
			return f, nil
		}
		d := dialer(t, r.cfg)
		d.Ready(t.Context(), "relay.example:443", DirectOn)
		r.want(t, "opened ahead", 2, 2, 0)
		d.mu.Lock()
		d.kept, d.ready = d.ready, nil // as QUICAgain keeps one for the transfer's next session, an extra one's too
		d.mu.Unlock()
		c, err := d.nf1Relayed(r.l.Address(), false, nil)(relaydial.WithNF1Watch(t.Context()))
		if err != nil {
			t.Fatal(err)
		}
		r.want(t, "the watch", 3, 3, 1)
		if req, _, _ := strings.Cut(last.Load().sent(), "\r\n\r\n"); !strings.Contains(req+"\r\n", "\r\n"+dataplane.ExtraHeader+": 1\r\n") {
			t.Errorf("the watch's data connection asks as a session's:\n%s", req)
		}
		_ = c.Close()
		_ = d.Close()
		bubbleWait(time.Minute)
	})
}

// firstBytes keeps what was written on a connection.
type firstBytes struct {
	net.Conn
	mu sync.Mutex
	b  []byte
}

func (f *firstBytes) Write(p []byte) (int, error) {
	f.mu.Lock()
	f.b = append(f.b, p...)
	f.mu.Unlock()
	return f.Conn.Write(p)
}

func (f *firstBytes) sent() string { f.mu.Lock(); defer f.mu.Unlock(); return string(f.b) }

// TestReadyAcrossANetworkChange: the connections opened ahead are opened
// again at a change of the device's network, and the first session takes the
// new one: on the old one it sat until its liveness gave up, 15 s. So it is
// when the change broke them before it was told, and when none was taken yet
// at a second change. A change after the session began opens nothing.
func TestReadyAcrossANetworkChange(t *testing.T) {
	t.Parallel()
	for _, broke := range []bool{false, true} {
		t.Run("broken first "+strconv.FormatBool(broke), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newReadyLab(t)
				var last net.Conn
				dial := r.cfg.DialRelay
				r.cfg.DialRelay = func(ctx context.Context, addr string) (net.Conn, error) {
					c, err := dial(ctx, addr)
					last = c
					return c, err
				}
				dev := &agent.DeviceNet{}
				d := dialer(t, r.cfg)
				d.Ready(agent.WithDeviceNet(t.Context(), dev), "relay.example:443", DirectOff)
				r.want(t, "opened ahead", 1, 1, 0)
				for i := int32(2); i <= 3; i++ {
					if broke {
						_ = last.Close()
						r.want(t, "broken", i-1, 0, 0)
					}
					dev.Changed()
					bubbleWait(time.Second)
					r.want(t, "after the change", i, 1, 0)
				}
				c := r.session(t, d)
				r.want(t, "the session", 3, 1, 1)
				dev.Changed()
				bubbleWait(time.Second)
				r.want(t, "a change after it", 3, 1, 1)
				_ = c.Close()
				_ = d.Close()
				bubbleWait(time.Minute)
			})
		})
	}
}
