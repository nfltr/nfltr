// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package lan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"time"
)

// Net is this device's side of the local network. The zero Net is the
// system's interfaces and sockets.
type Net struct {
	// Addrs are this device's addresses, each with its network's prefix
	// length, the one to share at first (nil: the interfaces'; Android
	// gives Go none, so its app does).
	Addrs func() ([]netip.Prefix, error)
	// Listen opens a UDP socket at a, one of Addrs' (nil: the system's). A
	// phone whose Wi-Fi has no internet may route by mobile data: its app
	// binds the socket to the Wi-Fi here. ErrNoNetwork: that network is gone.
	Listen func(ctx context.Context, a netip.AddrPort) (net.PacketConn, error)
	// Allowed asks the system whether this program may reach to, a host of
	// the network this device has the address from on: nil, or ErrRefused
	// (nil: allowed; with Listen set, a first datagram asks).
	Allowed func(ctx context.Context, from netip.Addr, to netip.AddrPort) error
}

// Where the system asks the person (iOS, macOS) it refuses until they
// answered, and does not say which it is: a refusal is believed after
// allowBound. That long an answer to the question is waited for.
const (
	allowBound = 10 * time.Second
	allowAgain = 250 * time.Millisecond
)

// allowed asks for the sender, before it shows a code nobody could use: a
// sender's answers need the permission as a receiver's first packet does.
// It names one host of each network and sends it nothing.
func (n Net) allowed(ctx context.Context, own []netip.Prefix) error {
	var hosts []candidate
	for _, p := range own {
		if !usable(p) {
			continue
		}
		host := u32(p.Addr())&mask(p.Bits()) + 1
		if v4(host) == p.Addr().Unmap() {
			host++
		}
		hosts = append(hosts, candidate{p.Addr().Unmap(), netip.AddrPortFrom(v4(host), FirstPort)})
	}
	if len(hosts) == 0 {
		return nil // the bind says why
	}
	return n.ask(ctx, hosts)
}

// ask is nil when the system lets this program reach one of hosts: one
// permission holds for them all.
func (n Net) ask(ctx context.Context, hosts []candidate) error {
	one := n.Allowed
	switch {
	case one != nil:
	case n.Listen != nil:
		return nil
	default:
		one = connectAllowed
	}
	return waitAllowed(ctx, func() (err error) {
		for _, h := range hosts {
			if err = one(ctx, h.from, h.to); err == nil {
				return nil
			}
		}
		return err
	})
}

// waitAllowed is try's answer once it is no refusal, or ErrRefused after
// allowBound.
func waitAllowed(ctx context.Context, try func() error) error {
	end := time.Now().Add(allowBound)
	for {
		err := try()
		if !errors.Is(err, ErrRefused) || !time.Now().Before(end) {
			return err
		}
		select {
		case <-time.After(allowAgain):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// connectAllowed connects a UDP socket, which sends nothing. An Apple
// system refuses that without its Local Network permission, with "no route
// to host", and asks the person the first time (its TN3179); elsewhere it
// says nothing.
func connectAllowed(_ context.Context, from netip.Addr, to netip.AddrPort) error {
	if runtime.GOOS != "darwin" && runtime.GOOS != "ios" {
		return nil
	}
	c, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(from, 0)), net.UDPAddrFromAddrPort(to))
	if err != nil {
		if errors.Is(err, syscall.EHOSTUNREACH) {
			return ErrRefused
		}
		return nil // the share's own socket says what else is wrong
	}
	_ = c.Close()
	return nil
}

// sendAllowed sends a host one byte, which its QUIC drops: Android refuses a
// program without the permission its packets with EPERM, which QUIC takes
// for loss.
func (n Net) sendAllowed(ctx context.Context, hosts []candidate) error {
	why := ErrRefused
	for _, h := range hosts {
		pc, err := n.listen(ctx, netip.AddrPortFrom(h.from, 0))
		if left(err) {
			why = ErrNoNetwork
			continue
		}
		if err != nil {
			return nil // the dial says why
		}
		_, err = pc.WriteTo([]byte{0}, net.UDPAddrFromAddrPort(h.to))
		_ = pc.Close()
		if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) {
			return nil
		}
	}
	return why
}

// left: err is a socket's for an address or a network this device has no
// more (its app's Listen says the latter with ErrNoNetwork).
func left(err error) bool {
	return errors.Is(err, ErrNoNetwork) || errors.Is(err, syscall.EADDRNOTAVAIL)
}

func (n Net) addrs() ([]netip.Prefix, error) {
	if n.Addrs != nil {
		return n.Addrs()
	}
	return interfaceAddrs()
}

func (n Net) listen(ctx context.Context, a netip.AddrPort) (net.PacketConn, error) {
	if n.Listen != nil {
		return n.Listen(ctx, a)
	}
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, "udp4", a.String())
}

// interfaceAddrs are the usable addresses of the interfaces that are up,
// the one the system would leave this device by first: that is the Wi-Fi's
// before a virtual machine's or a container's network.
func interfaceAddrs() ([]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil { // Android tells no program its interfaces
		return nil, fmt.Errorf("%w (%v)", ErrNoNetwork, err)
	}
	first := leavesBy()
	var out []netip.Prefix
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		as, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range as {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !usable(p) {
				continue
			}
			if p.Addr() == first {
				out = append([]netip.Prefix{p}, out...)
			} else {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// leavesBy is this device's address toward the rest of the world, by the
// system's routes (zero: none). A UDP connect sends nothing; the address is
// a documentation one (RFC 5737).
func leavesBy() netip.Addr {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return netip.Addr{}
	}
	defer func() { _ = c.Close() }()
	a, _ := netip.ParseAddrPort(c.LocalAddr().String())
	return a.Addr().Unmap()
}
