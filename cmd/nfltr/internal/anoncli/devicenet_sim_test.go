// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// Two phones on one Wi-Fi: Android 11 and later refuse Go the interface
// listing (net.InterfaceAddrs), so the nf1 agent finds no host candidate
// of its own; the app gives the device's addresses (SetLocalAddrs: an
// env's DeviceNet) and its network changes (NetworkChanged).

// Each side's direct-path address on the share's sim network.
var (
	phoneSender   = netip.MustParseAddr("10.8.0.1")
	phoneReceiver = netip.MustParseAddr("10.8.0.2")
	phoneMoved    = netip.MustParseAddr("10.8.0.3") // the receiver after its network changed
)

// phoneLab is newNF1Lab with direct paths on: each side's direct socket
// on t's sim network at its address (20 ms each way), both refusing the
// interface listing as Android does; the sender's device is sender, the
// receiver's the env's (te.dev, what SetLocalAddrs sets). The sender's
// agent link to the relay carries 1 MiB/s, so a share's bytes take bubble
// time and a direct path forms while they move.
func phoneLab(t *testing.T, sender *agent.DeviceNet, recv *phonePC) *nf1Lab {
	n := simNet(t)
	n.Router = anonrelaytest.NewLossRouter(1, 0, 20*time.Millisecond)
	l := newNF1Lab(t)
	te := tenv(t)
	te.nf1Direct = nil // DirectOn
	slow := anonrelaytest.NewLossy(1, 0, time.Millisecond)
	slow.SetRate(1 << 20)
	t.Cleanup(slow.Stop)
	relayDial := slow.HTTPClient(n).Transport.(*http.Transport).DialContext
	te.nf1Agent = func(ctx context.Context) context.Context {
		ctx = agenttest.WithFailingInterfaces(agenttest.WithDialRelay(ctx, relayDial))
		ctx = agenttest.WithDirectNet(ctx, func() net.PacketConn { return n.ListenUDPAt(udpAt(phoneSender)) })
		return agent.WithDeviceNet(ctx, sender)
	}
	recv.n = n
	recv.cur = n.ListenUDPAt(udpAt(phoneReceiver))
	l.ctx = agenttest.WithFailingInterfaces(agenttest.WithDirectNet(l.ctx, func() net.PacketConn { return recv }))
	return l
}

// udpAt is a's direct socket address (4-byte IPv4: simnet routes by the
// IP's bytes).
func udpAt(a netip.Addr) *net.UDPAddr {
	return &net.UDPAddr{IP: a.AsSlice(), Port: 4000}
}

// pathLog records a side's PathFunc calls.
type pathLog struct {
	mu   sync.Mutex
	got  []string
	seen func(direct bool, reason string) // each call, after it is recorded (nil: none)
}

func (p *pathLog) on(direct bool, reason string) {
	p.mu.Lock()
	p.got = append(p.got, reason)
	f := p.seen
	p.mu.Unlock()
	if f != nil {
		f(direct, reason)
	}
}

func (p *pathLog) list() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.got)
}

// phoneShare runs tree(t)'s share (big.bin bigBytes long, 0: tree's)
// from the sender to the receiver, each end's path changes into its log,
// received called with each count received so far; it checks the bytes
// arrived as sent.
func phoneShare(t *testing.T, l *nf1Lab, bigBytes int, slog, rlog *pathLog, received func(int64)) {
	t.Helper()
	src := tree(t)
	if bigBytes > 0 {
		big := make([]byte, bigBytes)
		_, _ = rand.Read(big)
		must(t, os.WriteFile(filepath.Join(src, "2026", "big.bin"), big, 0o644))
	}
	o, err := Share(l.ctx, "", []string{src})
	must(t, err)
	o.OnPath = slog.on
	done := make(chan error, 1)
	// What the sender shows is never more than the receiver wrote, on
	// whatever path the share runs (send spec Delivered.tla Truth), and
	// the whole offer once it is done (EndsEqual).
	var got, shown atomic.Int64
	go func() {
		_, err := o.Run(l.ctx, nil, func(n int64) {
			if s, g := shown.Add(n), got.Load(); s > g {
				t.Errorf("the sender shows %d bytes; the receiver wrote %d", s, g)
			}
		})
		done <- err
	}()
	in := l.claim(t, o.Code)
	in.OnPath = rlog.on
	dir := t.TempDir()
	if _, err := in.Accept(l.ctx, dir, func(n int64) {
		got.Store(n)
		if received != nil {
			received(n)
		}
	}); err != nil {
		t.Fatalf("accept: %v (receiver's paths %v, sender's %v)", err, rlog.list(), slog.list())
	}
	accepted := time.Now()
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
	// The receiver resets every session it holds before it leaves, so no
	// Close of the sender's waits for a peer that went silent (15 s, and
	// its listener's grace after it).
	if late := time.Since(accepted); late >= closeGaveUp {
		t.Errorf("the sender ended %v after the receiver: a session of its was left without the receiver's reset", late)
	}
	if shown.Load() != o.Offer.Bytes {
		t.Errorf("the sender ends showing %d of %d bytes", shown.Load(), o.Offer.Bytes)
	}
	same(t, src, filepath.Join(dir, "photos"))
}

// TestPhonesDirectLANWithDeviceAddrs: two share peers whose interface
// listing fails, each given its address as its device's, pair on a direct
// path and both report direct-lan, on their path lines and to the relay
// at the end (with a measured direct speed).
func TestPhonesDirectLANWithDeviceAddrs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		sender := &agent.DeviceNet{}
		sender.SetAddrs([]netip.Addr{phoneSender})
		l := phoneLab(t, sender, &phonePC{})
		tenv(t).dev.SetAddrs([]netip.Addr{phoneReceiver})
		var mu sync.Mutex
		reports := map[string]anonshare.Counted{}
		l.relay.RV.OnReport = func(r anonshare.Counted) { mu.Lock(); reports[r.Role] = r; mu.Unlock() }
		var slog, rlog pathLog
		phoneShare(t, l, 4<<20, &slog, &rlog, nil)
		synctest.Wait()
		mu.Lock()
		for _, role := range []string{"send", "recv"} {
			if r := reports[role]; r.Path != ReasonDirectLAN || r.Reason != anonshare.ReportNone {
				t.Errorf("%s reported %+v, want %s", role, r, ReasonDirectLAN)
			}
		}
		mu.Unlock()
		if got := rlog.list(); !slices.Contains(got, ReasonDirectLAN) {
			t.Fatalf("receiver's paths %v, want %s", got, ReasonDirectLAN)
		}
		if got := slog.list(); !slices.Contains(got, ReasonDirectLAN) {
			t.Fatalf("sender's paths %v, want %s", got, ReasonDirectLAN)
		}
	})
}

// TestPhonesRelayedWithoutDeviceAddrs: the bug: the same peers given no
// addresses have no host candidate and stay relayed, each path line saying
// why (no-route) and none direct.
func TestPhonesRelayedWithoutDeviceAddrs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := phoneLab(t, &agent.DeviceNet{}, &phonePC{})
		var slog, rlog pathLog
		phoneShare(t, l, 4<<20, &slog, &rlog, nil)
		if got := append(rlog.list(), slog.list()...); len(got) == 0 || slices.ContainsFunc(got, func(r string) bool { return r != ReasonNoRoute }) {
			t.Fatalf("paths %v, want only %s (relayed throughout)", got, ReasonNoRoute)
		}
	})
}

// TestPhoneNetworkChangeMovesDirectPath: the receiver's network changes
// during the transfer (its socket's address moves, the device's new list
// and NetworkChanged follow): its direct path closes, the sessions go on
// relayed, and it punches again at once from the new address; every byte
// arrives once.
func TestPhoneNetworkChangeMovesDirectPath(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		sender := &agent.DeviceNet{}
		sender.SetAddrs([]netip.Addr{phoneSender})
		recv := &phonePC{}
		l := phoneLab(t, sender, recv)
		dev := tenv(t).dev
		dev.SetAddrs([]netip.Addr{phoneReceiver})
		var slog, rlog pathLog
		var once sync.Once
		rlog.seen = func(direct bool, _ string) {
			if direct {
				once.Do(func() {
					go func() {
						recv.rebind(phoneMoved)
						dev.SetAddrs([]netip.Addr{phoneMoved})
						dev.Changed()
					}()
				})
			}
		}
		phoneShare(t, l, 4<<20, &slog, &rlog, nil)
		got := rlog.list()
		want := []string{ReasonDirectLAN, ReasonDirectLost, ReasonDirectLAN}
		if len(got) < 3 || !slices.Equal(got[:3], want) {
			t.Fatalf("receiver's paths %v, want %v first", got, want)
		}
		if n := recv.sentFrom(phoneMoved); n == 0 {
			t.Fatalf("no direct byte sent from the new address %s", phoneMoved)
		}
	})
}

// phonePC is the receiver's direct socket on a sim network; rebind moves
// it to another address (the device joined another network).
type phonePC struct {
	n      *memnettest.Net
	mu     sync.Mutex
	cur    net.PacketConn
	rd     time.Time
	closed bool
	sent   map[netip.Addr]int
}

func (p *phonePC) socket() net.PacketConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cur
}

func (p *phonePC) rebind(a netip.Addr) {
	c := p.n.ListenUDPAt(udpAt(a))
	p.mu.Lock()
	o := p.cur
	p.cur = c
	_ = c.SetReadDeadline(p.rd)
	p.mu.Unlock()
	_ = o.Close() // a read on it ends; ReadFrom goes on with the new one
}

// sentFrom is the bytes written from address a.
func (p *phonePC) sentFrom(a netip.Addr) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sent[a]
}

func (p *phonePC) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		c := p.socket()
		k, a, err := c.ReadFrom(b)
		p.mu.Lock()
		moved, closed := p.cur != c, p.closed
		p.mu.Unlock()
		if err != nil && moved && !closed {
			continue
		}
		return k, a, err
	}
}

func (p *phonePC) WriteTo(b []byte, to net.Addr) (int, error) {
	c := p.socket()
	k, err := c.WriteTo(b, to)
	p.mu.Lock()
	if p.sent == nil {
		p.sent = map[netip.Addr]int{}
	}
	p.sent[c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()] += k
	p.mu.Unlock()
	return k, err
}

func (p *phonePC) Close() error {
	p.mu.Lock()
	p.closed = true
	c := p.cur
	p.mu.Unlock()
	return c.Close()
}

func (p *phonePC) LocalAddr() net.Addr              { return p.socket().LocalAddr() }
func (p *phonePC) SetDeadline(t time.Time) error    { return p.SetReadDeadline(t) }
func (p *phonePC) SetWriteDeadline(time.Time) error { return nil }
func (p *phonePC) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.rd = t
	c := p.cur
	p.mu.Unlock()
	return c.SetReadDeadline(t)
}

// TestSetLocalAddrsKeepsADesktopsAddresses: on a host that lists its
// interfaces (the desktop app and its tests, which give 127.0.0.1), the
// process's DeviceNet keeps answering them whatever list the app gave:
// the list stands in only where the OS refuses the listing (Android; the
// phone tests above), so a desktop share keeps its LAN candidates.
func TestSetLocalAddrsKeepsADesktopsAddresses(t *testing.T) {
	//serial: sets the process's env (procEnv), which the other tests do not read
	old, err := procEnv.dev.Addrs()
	if err != nil {
		t.Skip("this host refuses the interfaces:", err)
	}
	t.Cleanup(func() { SetLocalAddrs(nil) })
	SetLocalAddrs([]netip.Addr{phoneSender})
	NetworkChanged()
	if got, err := procEnv.dev.Addrs(); err != nil || !slices.Equal(got, old) {
		t.Fatalf("device addrs with a list %v %v, want the interfaces' %v", got, err, old)
	}
}
