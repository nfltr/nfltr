// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"net"
	"net/netip"
	"testing"
)

// A PCP gateway's mapped address is offered to a peer only when it is one a
// peer can dial, as a NAT-PMP gateway's: a unicast address and a port.
func TestPCPMappedAddressIsUnicast(t *testing.T) {
	t.Parallel()
	for ext, ok := range map[string]bool{
		"192.0.2.1:9":       true,
		"[2001:db8::1]:9":   true,
		"10.0.0.7:9":        true, // a second NAT
		"192.0.2.1:0":       false,
		"0.0.0.0:9":         false,
		"127.0.0.1:9":       false,
		"224.0.0.1:9":       false,
		"255.255.255.255:9": false,
		"[::]:9":            false,
		"[fe80::1]:9":       false,
	} {
		t.Run(ext, func(t *testing.T) {
			t.Parallel()
			want := netip.MustParseAddrPort(ext)
			gw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer gw.Close() //nolint:errcheck
			go func() {
				b := make([]byte, 1100)
				for {
					n, from, err := gw.ReadFromUDPAddrPort(b)
					if err != nil || n < pcpLen {
						return
					}
					b[1] |= 0x80 // the request, answered
					b[3] = 0
					b[42], b[43] = byte(want.Port()>>8), byte(want.Port())
					a := want.Addr().As16()
					copy(b[44:], a[:])
					_, _ = gw.WriteToUDPAddrPort(b[:pcpLen], from)
				}
			}()
			pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close() //nolint:errcheck
			e := &DirectEndpoint{pc: pc}
			got, err := e.askPCP(gw.LocalAddr().(*net.UDPAddr).AddrPort(), [12]byte{1}, 60)
			if ok != (err == nil) || ok && got != want {
				t.Fatalf("mapped %v, %v; want it taken: %v", got, err, ok)
			}
		})
	}
}
