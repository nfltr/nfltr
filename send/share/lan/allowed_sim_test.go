// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package lan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/simnet"
)

// TestAllowed: a device whose system refuses the local network says so, at
// both sides and before a code or a dial; a refusal while the person is being
// asked is waited out.
func TestAllowed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{})
		start, answer := time.Now(), 3*time.Second
		var asked []netip.AddrPort
		device := func(at string) Net {
			n := w.at(at)
			n.Allowed = func(_ context.Context, _ netip.Addr, to netip.AddrPort) error {
				asked = append(asked, to)
				if time.Since(start) < answer {
					return ErrRefused
				}
				return nil
			}
			return n
		}
		l, err := Listen(t.Context(), device(senderAt))
		ok(t, err)
		if took := time.Since(start); took < answer || took > answer+time.Second || w.Opened() != 1 {
			t.Errorf("listening after %v with %d sockets; the person answered after %v", took, w.Opened(), answer)
		}
		if asked[0].String() != "192.168.1.1:28700" {
			t.Errorf("asked about %v, want a host of the network", asked[0])
		}
		off := offer(t, l)
		x, err := Dial(t.Context(), device(receiverAt), l.Number())
		ok(t, err)
		_, err = claim(t.Context(), x, words)
		ok(t, err)
		ok(t, (<-off).err)
		end(l, x)

		answer, start = time.Hour, time.Now()
		opened := w.Opened()
		if _, err := Listen(t.Context(), device(senderAt)); !errors.Is(err, ErrRefused) {
			t.Errorf("the sender: %v, want ErrRefused", err)
		}
		if _, err := Dial(t.Context(), device(receiverAt), "370"); !errors.Is(err, ErrRefused) {
			t.Errorf("the receiver: %v, want ErrRefused", err)
		}
		if took := time.Since(start); took < 2*allowBound || took > 2*allowBound+time.Second {
			t.Errorf("both said so after %v, want %v each", took, allowBound)
		}
		if w.Opened() != opened {
			t.Errorf("%d sockets opened without the permission", w.Opened()-opened)
		}
		w.quiet(t)
	})
}

// eperm is a socket of a program without Android's permission.
type eperm struct{ net.PacketConn }

func (e eperm) WriteTo([]byte, net.Addr) (int, error) {
	return 0, &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", syscall.EPERM)}
}

// TestSendRefused: where the system refuses the datagram itself, the
// receiver says that at once, and not that nobody answered.
func TestSendRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{})
		n := w.at(receiverAt)
		n.Listen = func(ctx context.Context, a netip.AddrPort) (net.PacketConn, error) {
			pc, err := w.Listen(ctx, a)
			return eperm{pc}, err
		}
		at := time.Now()
		if _, err := Dial(t.Context(), n, "370"); !errors.Is(err, ErrRefused) || time.Since(at) > time.Second {
			t.Errorf("%v after %v, want ErrRefused at once", err, time.Since(at))
		}
		w.quiet(t)
	})
}

// TestDialElsewhere: a code whose number is no other host here is of another
// network, said at once; one that nobody answers takes the dial's bound.
func TestDialElsewhere(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{})
		at := time.Now()
		for _, number := range []string{"40000", "50", "2550"} { // off the /24, this device, the broadcast address
			if _, err := Dial(t.Context(), w.at(receiverAt), number); !errors.Is(err, ErrElsewhere) {
				t.Errorf("%s: %v, want ErrElsewhere", number, err)
			}
		}
		if time.Since(at) != 0 || w.Opened() != 0 {
			t.Errorf("%v and %d sockets for codes of no host here", time.Since(at), w.Opened())
		}
		if _, err := Dial(t.Context(), w.at(receiverAt), "370"); !errors.Is(err, ErrNotFound) || time.Since(at) < dialBound {
			t.Errorf("%v after %v, want ErrNotFound after %v", err, time.Since(at), dialBound)
		}
		w.quiet(t)
	})
}

// TestNetworkLeft: a socket of a network the device has left says that this
// device is on none, at both sides; another network of its own is used.
func TestNetworkLeft(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{})
		device := func(addrs ...string) Net {
			n := w.at(addrs...)
			n.Listen = func(ctx context.Context, a netip.AddrPort) (net.PacketConn, error) {
				if a.Addr() == netip.MustParseAddr("10.0.0.7") {
					return nil, os.NewSyscallError("bind", syscall.EADDRNOTAVAIL)
				}
				return w.Listen(ctx, a)
			}
			return n
		}
		if _, err := Listen(t.Context(), device("10.0.0.7/24")); !errors.Is(err, ErrNoNetwork) {
			t.Errorf("the sender: %v, want ErrNoNetwork", err)
		}
		if _, err := Dial(t.Context(), device("10.0.0.7/24"), "370"); !errors.Is(err, ErrNoNetwork) {
			t.Errorf("the receiver: %v, want ErrNoNetwork", err)
		}
		l, err := Listen(t.Context(), device("10.0.0.7/24", senderAt))
		ok(t, err)
		if l.Number()[:2] != "37" {
			t.Errorf("number %s, want this network's host 37", l.Number())
		}
		end(l, nil)
		w.quiet(t)
	})
}
