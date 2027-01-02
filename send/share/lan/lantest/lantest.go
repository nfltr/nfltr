// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package lantest is an in-memory local network for tests of a share
// between two devices on it (send/share/lan), in a testing/synctest bubble.
package lantest

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/nfltr/link/simnet"
)

// Wifi is a network of devices, each at addresses of its own (Addrs).
type Wifi struct {
	*simnet.Datagrams
	mu     sync.Mutex
	next   uint16
	opened int
	taken  map[netip.AddrPort]bool
}

// New is a network with faults f, drawn from seed; its delay one way is 2 ms
// unless f says another.
func New(seed uint64, f simnet.DatagramFaults) *Wifi {
	if f.Delay == 0 {
		f.Delay = 2 * time.Millisecond
	}
	return &Wifi{Datagrams: simnet.NewDatagrams(seed, f), next: 40000, taken: map[netip.AddrPort]bool{}}
}

// Addrs is lan.Net's Addrs of a device at addrs (address/prefix length).
func Addrs(addrs ...string) func() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, a := range addrs {
		out = append(out, netip.MustParsePrefix(a))
	}
	return func() ([]netip.Prefix, error) { return out, nil }
}

// Open is how many sockets are open, Opened how many ever were.
func (w *Wifi) Open() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.taken)
}

// Opened is how many sockets ever were open.
func (w *Wifi) Opened() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.opened
}

// Listen is lan.Net's Listen.
func (w *Wifi) Listen(_ context.Context, a netip.AddrPort) (net.PacketConn, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if a.Port() == 0 {
		w.next++
		a = netip.AddrPortFrom(a.Addr(), w.next)
	}
	if w.taken[a] {
		return nil, errors.New("address in use")
	}
	w.taken[a] = true
	w.opened++
	return &socket{PacketConn: w.Datagrams.Listen(a.String()), end: func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		delete(w.taken, a)
	}}, nil
}

type socket struct {
	net.PacketConn
	once sync.Once
	end  func()
}

func (s *socket) Close() error {
	s.once.Do(s.end)
	return s.PacketConn.Close()
}
