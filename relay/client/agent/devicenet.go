// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"net/netip"
	"slices"
	"sync"

	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
)

// DeviceNet is a device's addresses and network changes as its platform
// reports them, for a platform where Go cannot read the interfaces:
// Android 11 and later refuse netlink, so net.InterfaceAddrs fails there
// and NewNetMonitor opens none. Direct paths made with it in their
// context (WithDeviceNet: nfnet.Listen's, a Dialer's) take its addresses
// as their host candidates, on their socket's port, and its changes as
// their host's network changes (beside the OS monitor's, where it opens).
// The list counts only where the OS refuses the interfaces: a host that
// lists them (desktop, CLI, iOS) keeps its own addresses whatever list it
// was given. The zero value has no list.
type DeviceNet struct {
	mu    sync.Mutex
	addrs []netip.Addr // sorted, unmapped; nil: no list
	subs  map[*deviceMonitor]struct{}
	quic  []*sync.Map // ForgetQUIC's
}

// SetAddrs is the device's addresses now: nil, no list (the interfaces');
// empty, none (no host candidate). A list other than the one before is a
// network change (Changed), as an address added or removed is to a
// desktop's monitor.
func (n *DeviceNet) SetAddrs(as []netip.Addr) {
	var list []netip.Addr
	if as != nil {
		list = make([]netip.Addr, 0, len(as))
		for _, a := range as {
			list = append(list, a.Unmap())
		}
		slices.SortFunc(list, netip.Addr.Compare)
	}
	n.mu.Lock()
	same := (n.addrs == nil) == (list == nil) && slices.Equal(n.addrs, list)
	n.addrs = list
	n.mu.Unlock()
	if !same {
		n.Changed()
	}
}

// Changed is the device's network changing (another default network, the
// same one back): every direct path made with n re-checks its paths and
// its relay connections at once, as on a desktop monitor's change. What
// this process knows of networks where QUIC failed is forgotten
// (quicfirst.Changed).
func (n *DeviceNet) Changed() {
	n.mu.Lock()
	defer n.mu.Unlock()
	quicfirst.Changed(&quicfirst.Failures)
	for _, f := range n.quic {
		quicfirst.Changed(f)
	}
	for m := range n.subs {
		m.fire()
	}
}

// ForgetQUIC has n's changes clear failures too: a Dialer's own on a test's
// network, where the process's is not used.
func (n *DeviceNet) ForgetQUIC(failures *sync.Map) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !slices.Contains(n.quic, failures) {
		n.quic = append(n.quic, failures)
	}
}

// Addrs is this host's interface addresses, else, where the OS refuses
// them, SetAddrs' list (the OS's error with no list).
func (n *DeviceNet) Addrs() ([]netip.Addr, error) {
	as, err := hostAddrs()
	if err == nil {
		return as, nil
	}
	if l, ok := n.list(); ok {
		return l, nil
	}
	return nil, err
}

// list is SetAddrs' list (a copy); false with none (or a nil n).
func (n *DeviceNet) list() ([]netip.Addr, bool) {
	if n == nil {
		return nil, false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.addrs), n.addrs != nil
}

// monitor is a NetMonitor of n's changes and os's (the OS's monitor; nil
// where it does not open); Close ends both.
func (n *DeviceNet) monitor(os NetMonitor) NetMonitor {
	m := &deviceMonitor{netSignal: newNetSignal(), n: n, os: os, done: make(chan struct{})}
	n.mu.Lock()
	if n.subs == nil {
		n.subs = map[*deviceMonitor]struct{}{}
	}
	n.subs[m] = struct{}{}
	n.mu.Unlock()
	if os == nil {
		close(m.done)
		return m
	}
	go func() {
		defer close(m.done)
		for range os.Changes() {
			m.fire()
		}
	}()
	return m
}

// Watch calls changed after each change of the device's network, once its
// burst settled, until ctx ends: n's changes, and os's (NewNetMonitor's; nil:
// none), which it closes. For a caller's own connections, beside those of the
// agents and direct paths made with n.
func (n *DeviceNet) Watch(ctx context.Context, os NetMonitor, changed func()) {
	m := n.monitor(os)
	context.AfterFunc(ctx, func() { _ = m.Close() })
	go eachSettled(m.Changes(), netSettle, changed)
}

// RouteSource is the address this host sends from toward peer now; false
// when no route goes there. A connection made from another one is on a
// network the host left, or that a VPN took the route from.
func RouteSource(peer netip.AddrPort) (netip.Addr, bool) { return routeSource(peer) }

// deviceMonitor is one subscriber of a DeviceNet's changes, and of the
// OS monitor's beside it.
type deviceMonitor struct {
	*netSignal
	n    *DeviceNet
	os   NetMonitor    // nil: none opened
	done chan struct{} // closed once nothing forwards os's changes
}

func (m *deviceMonitor) Changes() <-chan struct{} { return m.ch }

func (m *deviceMonitor) Close() error {
	m.n.mu.Lock()
	delete(m.n.subs, m)
	m.n.mu.Unlock()
	if m.os != nil {
		_ = m.os.Close()
	}
	<-m.done // no fire after end
	m.end()
	return nil
}

type deviceNetKey struct{}

// WithDeviceNet returns ctx carrying n: nfnet.Listen with it, and a
// nfnet.Dialer's first direct dial of an nf1 address with it, take their
// host candidates and network changes from n.
func WithDeviceNet(ctx context.Context, n *DeviceNet) context.Context {
	return context.WithValue(ctx, deviceNetKey{}, n)
}

// DeviceNetFrom is ctx's DeviceNet, nil if none.
func DeviceNetFrom(ctx context.Context) *DeviceNet {
	n, _ := ctx.Value(deviceNetKey{}).(*DeviceNet)
	return n
}
