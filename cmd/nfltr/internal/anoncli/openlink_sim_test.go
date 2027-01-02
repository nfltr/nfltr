// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/send/xfer"
)

// linkMachine serves a tree at an address under its account, as nfltr up
// serves an inbox's link, on t's simulated network.
type linkMachine struct {
	t    *testing.T
	ctx  context.Context
	cfg  nfnet.Config
	l    *nf1.Listener
	path string // what it serves
	src  *xfer.Source
	ln   *nfnet.Listener

	mu       sync.Mutex
	refuse   *xfer.Refusal // every session, at once
	asking   func(string) *xfer.Refusal
	wrap     func(n int, c net.Conn) net.Conn // the nth session (from 1)
	sessions int
	sent     atomic.Int64 // file bytes written
	oks      atomic.Int64 // finished downloads
	serving  sync.WaitGroup
}

func newLinkMachine(t *testing.T) *linkMachine {
	t.Helper()
	nf1Viper()
	te, n := tenv(t), simNet(t)
	nr := relaycoretest.NewSim(t, n, "10.0.0.1")
	dial := func(ctx context.Context, _ string) (net.Conn, error) { return n.Dial(ctx, "tcp", nr.Proxy) }
	te.nf1Relay = func(string) nfnet.Config {
		return nfnet.Config{Relay: simNF1Host, AgentRelay: nr.GRPC, Plaintext: true, DialRelay: dial}
	}
	off := nfnet.DirectOff
	te.nf1Direct = &off
	m := &linkMachine{t: t, ctx: agenttest.WithDialRelay(tctx(t), n.Dial), path: tree(t)}
	m.cfg = te.nf1Relay("")
	m.cfg.Token, m.cfg.Agent = nr.Key, "link-1"
	var err error
	m.l, _, err = nf1.Mint(simNF1Host)
	must(t, err)
	m.src, err = xfer.NewSource([]string{m.path})
	must(t, err)
	m.src.Manifest.From = "nas"
	m.on()
	t.Cleanup(m.off)
	return m
}

// big makes what m serves n bytes more: xfer keeps whole MiB of a cut file.
func (m *linkMachine) big(n int) {
	m.t.Helper()
	b := make([]byte, n)
	_, _ = rand.Read(b)
	must(m.t, os.WriteFile(filepath.Join(m.path, "2026", "big.bin"), b, 0o600))
	var err error
	m.src, err = xfer.NewSource([]string{m.path})
	must(m.t, err)
}

func (m *linkMachine) on() {
	m.t.Helper()
	ln, err := nfnet.Listen(m.ctx, m.cfg, "link", nfnet.ListenOptions{Address: m.l, Direct: nfnet.DirectOff})
	must(m.t, err)
	m.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			m.mu.Lock()
			m.sessions++
			n, refuse, asking, wrap := m.sessions, m.refuse, m.asking, m.wrap
			m.mu.Unlock()
			m.serving.Go(func() {
				defer c.Close() //nolint:errcheck
				if refuse != nil {
					_ = xfer.RefuseWith(c, refuse)
					return
				}
				var s net.Conn = c
				if wrap != nil {
					s = wrap(n, c)
				}
				a, _, err := m.src.ServeWith(s, xfer.Serving{Asking: asking, File: func(_ int, n int64) { m.sent.Add(n) }})
				if err == nil && a.OK && !a.Part {
					m.oks.Add(1)
				}
			})
		}
	}()
}

func (m *linkMachine) off() {
	_ = m.ln.Close()
	m.serving.Wait()
}

func (m *linkMachine) set(f func()) { m.mu.Lock(); defer m.mu.Unlock(); f() }

func (m *linkMachine) opened() int { m.mu.Lock(); defer m.mu.Unlock(); return m.sessions }

func (m *linkMachine) look(claim string) *Linked {
	m.t.Helper()
	l, err := OpenLink(m.ctx, LinkOptions{Address: m.l.Address(), Claim: func() (string, error) { return claim, nil }})
	if err != nil {
		m.t.Fatal(err)
	}
	return l
}

// cutConn cuts its session once n more bytes were written to it.
type cutConn struct {
	net.Conn
	n    atomic.Int64
	then func() // once, beside it
	once sync.Once
}

func cutAt(c net.Conn, n int64, then func()) net.Conn {
	k := &cutConn{Conn: c, then: then}
	k.n.Store(n)
	return k
}

func (c *cutConn) Write(b []byte) (int, error) {
	if c.n.Add(-int64(len(b))) < 0 {
		_ = c.Conn.(*nfnet.Conn).Reset()
		c.once.Do(func() { go c.then() })
		return 0, errors.New("cut")
	}
	return c.Conn.Write(b)
}

func names(t *testing.T, dir string) (out []string) {
	t.Helper()
	es, err := os.ReadDir(dir)
	must(t, err)
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// TestOpenLinkReceives: a link's offer is read without asking for a byte, and
// Accept brings the whole of it, over this machine's own connection to the
// relay and over a browser's WebSocket; the machine counts one download.
func TestOpenLinkReceives(t *testing.T) {
	t.Parallel()
	for name, page := range map[string]bool{"native": false, "a page": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				m := newLinkMachine(t)
				if page {
					dial := m.cfg.DialRelay
					tenv(t).nf1Open = func(ctx context.Context, tg nfnet.Target, first []byte) (nf1Session, error) {
						return openNF1WS(ctx, dial, tg.Address, first)
					}
				}
				l := m.look("")
				if l.From != "nas" || l.Once || !slices.Equal(l.Offer.Names, []string{"photos"}) || l.Offer.Files != 2 || l.Offer.Bytes != 5+300<<10 {
					t.Fatalf("the offer: %+v from %q", l.Offer, l.From)
				}
				synctest.Wait()
				if m.sent.Load() != 0 || m.oks.Load() != 0 {
					t.Fatal("a look asked for bytes")
				}
				dir := t.TempDir()
				var last int64
				res, err := l.Accept(m.ctx, dir, func(n int64) { last = n })
				if err != nil || res.Files != 2 || last != l.Offer.Bytes {
					t.Fatalf("%+v %v, %d bytes told", res, err, last)
				}
				same(t, m.path, filepath.Join(dir, "photos"))
				synctest.Wait()
				if n := m.oks.Load(); n != 1 {
					t.Fatalf("the machine counts %d downloads", n)
				}
			})
		})
	}
}

// TestOpenLinkGoesOn: a session cut in the middle, and the machine off for a
// minute and on again: the receive goes on by itself, and nothing is sent
// twice but what the cut one had on its way.
func TestOpenLinkGoesOn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := newLinkMachine(t)
		m.big(4 << 20)
		l := m.look("")
		var said []string
		var saidMu sync.Mutex
		l.OnNetwork = func(r string) { saidMu.Lock(); defer saidMu.Unlock(); said = append(said, r) }
		m.set(func() {
			m.wrap = func(_ int, c net.Conn) net.Conn {
				m.wrap = nil
				return cutAt(c, 2500<<10, func() { m.off(); time.Sleep(time.Minute); m.on() })
			}
		})
		dir := t.TempDir()
		if _, err := l.Accept(m.ctx, dir, nil); err != nil {
			t.Fatal(err)
		}
		same(t, m.path, filepath.Join(dir, "photos"))
		if n := m.sent.Load(); n > l.Offer.Bytes+2<<20 {
			t.Fatalf("%d bytes sent for %d: it began again", n, l.Offer.Bytes)
		}
		saidMu.Lock()
		defer saidMu.Unlock()
		if len(said) == 0 || said[0] != ReasonPeerStalled || slices.Contains(said, ReasonNetworkStalled) || said[len(said)-1] != ReasonNetworkResumed {
			t.Fatalf("said %v, want the machine's silence, then that it goes on", said)
		}
	})
}

// TestOpenLinkMachineAway: a machine that is off is said at once when the
// link is opened, and after linkOutage in the middle; nothing in the
// directory passes for a file then, and the same link goes on once it is back.
func TestOpenLinkMachineAway(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := newLinkMachine(t)
		m.big(4 << 20)
		l := m.look("")
		m.set(func() {
			m.wrap = func(_ int, c net.Conn) net.Conn { return cutAt(c, 2500<<10, m.off) }
		})
		dir := t.TempDir()
		t0 := time.Now()
		_, err := l.Accept(m.ctx, dir, nil)
		var kept ErrKept
		if !errors.Is(err, ErrLinkNotServed) || !errors.As(err, &kept) || kept.Bytes == 0 {
			t.Fatalf("%v", err)
		}
		if d := time.Since(t0); d < linkOutage || d > linkOutage+time.Minute {
			t.Fatalf("it gave up after %s", d)
		}
		if ns := names(t, dir); len(ns) != 1 || !strings.HasPrefix(ns[0], xfer.StagePrefix) {
			t.Fatalf("in the directory: %v", ns)
		}
		t0 = time.Now()
		if _, err := OpenLink(m.ctx, l.o); !errors.Is(err, ErrLinkNotServed) || time.Since(t0) > openBound {
			t.Fatalf("opened while it is off: %v after %s", err, time.Since(t0))
		}
		m.set(func() { m.wrap = nil })
		m.on()
		before := m.sent.Load()
		var held int64
		l = m.look("")
		l.OnHeld = func(n int64) { held = n }
		if _, err := l.Accept(m.ctx, dir, nil); err != nil {
			t.Fatal(err)
		}
		if held != kept.Bytes || m.sent.Load()-before > l.Offer.Bytes-held {
			t.Fatalf("held %d of the %d kept; %d sent for %d", held, kept.Bytes, m.sent.Load()-before, l.Offer.Bytes)
		}
		same(t, m.path, filepath.Join(dir, "photos"))
	})
}

// TestOpenLinkRefused: the machine's reason reaches the person as it is, with
// its word for a program, when the link is opened and when it ends while the
// person decides or while the bytes come.
func TestOpenLinkRefused(t *testing.T) {
	t.Parallel()
	why := &xfer.Refusal{Word: "expired", Message: "this link has expired"}
	is := func(err error) bool {
		var r ErrLinkRefused
		return errors.As(err, &r) && r == ErrLinkRefused{why.Word, why.Message}
	}
	synctest.Test(t, func(t *testing.T) {
		m := newLinkMachine(t)
		l := m.look("")
		m.set(func() { m.refuse = why })
		if _, err := OpenLink(m.ctx, l.o); !is(err) {
			t.Fatalf("opened: %v", err)
		}
		dir := t.TempDir()
		if _, err := l.Accept(m.ctx, dir, nil); !is(err) || len(names(t, dir)) != 0 {
			t.Fatalf("accepted: %v, %v there", err, names(t, dir))
		}
		m.set(func() {
			m.refuse = nil
			m.wrap = func(_ int, c net.Conn) net.Conn { m.refuse = why; return cutAt(c, 150<<10, func() {}) }
		})
		if _, err := l.Accept(m.ctx, dir, nil); !is(err) || slices.Contains(names(t, dir), "photos") {
			t.Fatalf("in the middle: %v, %v there", err, names(t, dir))
		}
	})
}

// TestOpenLinkChanged: a link whose text was changed, its checksum made good
// again, shows nothing of an offer: the machine's key, its place at the relay
// or the secret is another's.
func TestOpenLinkChanged(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := newLinkMachine(t)
		for name, c := range map[string]struct {
			change func(*capaddr.Address)
			want   error
		}{
			"the key":    {func(a *capaddr.Address) { a.Pin[3] ^= 1 }, ErrLinkWrong},
			"the secret": {func(a *capaddr.Address) { a.Secret[3] ^= 1 }, ErrLinkWrong},
			"the place":  {func(a *capaddr.Address) { a.RID[3] ^= 1 }, nil},
		} {
			a := m.l.Address()
			c.change(&a)
			l, err := OpenLink(m.ctx, LinkOptions{Address: a})
			if l != nil || err == nil || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("%s changed: %+v, %v", name, l, err)
			}
		}
	})
}

// TestOpenLinkAnotherOffer: files that are not the ones the person was shown
// are never received.
func TestOpenLinkAnotherOffer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := newLinkMachine(t)
		l := m.look("")
		var err error
		m.src, err = xfer.NewSource([]string{tree(t)})
		must(t, err)
		dir := t.TempDir()
		if _, err := l.Accept(m.ctx, dir, nil); !errors.Is(err, ErrNotOffered) || len(names(t, dir)) != 0 || m.sent.Load() != 0 {
			t.Fatalf("%v, %v there, %d bytes", err, names(t, dir), m.sent.Load())
		}
	})
}

// TestOpenLinkForOneDevice: a link for one device is said to be when it is
// opened, and claimed by Accept alone, with this device's claim.
func TestOpenLinkForOneDevice(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := newLinkMachine(t)
		m.src.Manifest.Once = true
		var claims []string
		m.asking = func(c string) *xfer.Refusal { m.mu.Lock(); defer m.mu.Unlock(); claims = append(claims, c); return nil }
		l := m.look("mine")
		synctest.Wait()
		if m.mu.Lock(); !l.Once || len(claims) != 0 {
			t.Fatalf("once %v, claims %v", l.Once, claims)
		}
		m.mu.Unlock()
		// A name that is there already is found before the link is claimed.
		full := t.TempDir()
		must(t, os.Mkdir(filepath.Join(full, "photos"), 0o700))
		n := m.opened()
		if _, err := l.Accept(m.ctx, full, nil); !errors.As(err, new(ErrExists)) || m.opened() != n {
			t.Fatalf("a name that exists: %v, %d sessions", err, m.opened()-n)
		}
		if _, err := l.Accept(m.ctx, t.TempDir(), nil); err != nil {
			t.Fatal(err)
		}
		if m.mu.Lock(); len(claims) == 0 || slices.ContainsFunc(claims, func(c string) bool { return c != "mine" }) {
			t.Fatalf("claims %v", claims)
		}
		m.mu.Unlock()
	})
}

// TestOpenLinkStopped: a cancel keeps nothing; a stop keeps the parts.
func TestOpenLinkStopped(t *testing.T) {
	t.Parallel()
	for name, cause := range map[string]error{"cancelled": nil, "stopped": ErrStopped} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				m := newLinkMachine(t)
				m.big(3 << 20)
				ctx, cancel := context.WithCancelCause(m.ctx)
				dir := t.TempDir()
				l := m.look("")
				m.set(func() {
					m.wrap = func(_ int, c net.Conn) net.Conn { return slowConn{c, func() { time.Sleep(10 * time.Millisecond) }} }
				})
				_, err := l.Accept(ctx, dir, func(n int64) {
					if n > 1<<20 {
						cancel(cause)
					}
				})
				if err == nil || errors.As(err, new(ErrKept)) != (cause != nil) || len(names(t, dir)) == 0 != (cause == nil) {
					t.Fatalf("%v, %v there", err, names(t, dir))
				}
			})
		})
	}
}

// slowConn waits after each 64 KiB it writes.
type slowConn struct {
	net.Conn
	wait func()
}

func (c slowConn) Write(b []byte) (n int, err error) {
	for len(b) > 0 && err == nil {
		var k int
		k, err = c.Conn.Write(b[:min(len(b), 64<<10)])
		n, b = n+k, b[k:]
		c.wait()
	}
	return n, err
}
