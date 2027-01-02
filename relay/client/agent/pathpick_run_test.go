// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"
)

// TestDirectLANIsOurSubnet: a private address is on a LAN only in the subnet
// of an interface of this machine that is no tunnel.
func TestDirectLANIsOurSubnet(t *testing.T) {
	t.Parallel()
	tun := netip.MustParsePrefix("10.8.0.2/24")
	d := &DirectClient{ep: &DirectEndpoint{ifaces: ifacesOf("192.168.1.2/24", "2001:db8:1::2/64", tun.String()), tunnel: func(p netip.Prefix) bool { return p == tun }}}
	for a, want := range map[string]bool{
		"192.168.1.9": true, "10.8.0.2": true, "2001:db8:1::9": true, "fe80::9": true, "127.0.0.1": true,
		"10.8.0.9": false, "192.168.2.9": false, "172.16.0.9": false, "fd00::9": false, "9.9.9.9": false, "2001:db8:2::9": false,
	} {
		if got := d.lanPeer(netip.AddrPortFrom(netip.MustParseAddr(a), 9)); got != want {
			t.Errorf("%s on a LAN: %v, want %v", a, got, want)
		}
	}
}

// slowConn is a socket whose way to and from its peers carries one large
// packet each 3 ms (some 400 kB/s); the others wait.
type slowConn struct{ wayConn }

func (c *slowConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := c.wayConn.ReadFrom(b)
	if n > 500 {
		pause(3 * time.Millisecond)
	}
	return n, a, err
}

func (c *slowConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if len(b) > 500 {
		pause(3 * time.Millisecond)
	}
	return c.wayConn.WriteTo(b, a)
}

// TestDirectListedAddressesAreNoWideLAN: a device names its addresses without
// their subnets: a private one is taken for a /24's, a public one's
// neighbours are other people's, compared with the relay as any other peer
// and never taken for a broadcast.
func TestDirectListedAddressesAreNoWideLAN(t *testing.T) {
	t.Parallel()
	dev := &DeviceNet{}
	dev.SetAddrs([]netip.Addr{netip.MustParseAddr("192.168.1.2"), netip.MustParseAddr("198.51.100.1")})
	d := &DirectClient{ep: &DirectEndpoint{noHost: true, dev: dev}}
	for a, want := range map[string]bool{"192.168.1.9": true, "198.51.100.1": true, "198.51.100.2": false, "192.168.2.9": false} {
		if got := d.lanPeer(netip.AddrPortFrom(netip.MustParseAddr(a), 9)); got != want {
			t.Errorf("%s on a LAN: %v, want %v", a, got, want)
		}
	}
	for a, want := range map[string]bool{"198.51.100.255": true, "192.168.1.255": false} {
		if got := sendable(netip.MustParseAddr(a), d.ep.networks()); got != want {
			t.Errorf("%s is sent to: %v, want %v", a, got, want)
		}
	}
}

// TestDirectSlowPathGoesBackToTheRelay: a session to a service whose first
// seconds ran over the relay comes on a direct path far slower than it, over
// a tunnel's private address: it goes back to the relay, whichever way its
// bytes go. On a LAN the path stays.
func TestDirectSlowPathGoesBackToTheRelay(t *testing.T) {
	t.Parallel()
	for _, k := range []struct {
		name         string
		sending, lan bool
	}{{"sending", true, false}, {"receiving", false, false}, {"on a LAN", true, true}} {
		t.Run(k.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r := newDirectRig(t, DirectOn, rigMem)
				r.lag = 20 * time.Millisecond
				r.d.punchBound = 2 * time.Second
				r.d.ep.lan = func(netip.AddrPort) bool { return k.lan }
				sc := &slowConn{wayConn: wayConn{PacketConn: r.host.listen(t)}}
				table := r.l.targets.services
				old := table.direct
				ds, err := newDirectServerOn(&DirectEndpoint{pc: sc, tr: &quic.Transport{Conn: sc}, loopback: true}, old.org, old.services, old.modes, old.logger)
				if err != nil {
					t.Fatal(err)
				}
				table.direct = ds
				t.Cleanup(func() { closeTestDirect(ds) })
				buf := make([]byte, 64<<10)
				table.dial = func(context.Context, string, string) (net.Conn, error) {
					c, s := memPipe(t)
					go func() {
						if k.sending {
							_, _ = io.Copy(io.Discard, s)
						} else {
							for err := error(nil); err == nil; pause(20 * time.Millisecond) {
								_, err = s.Write(buf)
							}
						}
						_ = s.Close()
					}()
					return c, nil
				}

				sc.deaf.Store(true)
				_, tc, events := r.session(t)
				go func() {
					if !k.sending {
						_, _ = io.Copy(io.Discard, tc)
						return
					}
					for {
						if _, err := tc.Write(buf); err != nil {
							return
						}
					}
				}()
				pause(5 * time.Second)
				sc.deaf.Store(false)
				for e := range events {
					if e.Path != PathRelayed { // on this machine a path may count as punched
						break
					}
				}
				back := false
				for end := time.After(30 * time.Second); !back; {
					select {
					case e := <-events:
						back = e.Reason == ReasonRelayFaster
						continue
					case <-end:
					}
					break
				}
				if back == k.lan {
					t.Errorf("back on the relay: %v, want %v", back, !k.lan)
				}
				_ = tc.Close()
			})
		})
	}
}
