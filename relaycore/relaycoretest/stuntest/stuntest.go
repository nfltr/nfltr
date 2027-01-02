// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package stuntest is a STUN client for tests (core/stunserve's answers
// on a relay's ports): a Binding request and the mapped address of its
// answer, decoded by hand (RFC 8489), no library.
package stuntest

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// Binding sends a Binding request from pc to to and returns the
// XOR-MAPPED-ADDRESS of its success answer (RFC 8489 sections 6, 14.2);
// it fails t without one within 5 s.
func Binding(t testing.TB, pc net.PacketConn, to net.Addr) *net.UDPAddr {
	t.Helper()
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:2], 0x0001) // Binding request, no attribute
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	copy(req[8:20], "stun-txn-id1")
	if _, err := pc.WriteTo(req, to); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no STUN answer from %s: %v", to, err)
	}
	res := buf[:n]
	if n < 20 || binary.BigEndian.Uint16(res[0:2]) != 0x0101 || !bytes.Equal(res[4:20], req[4:20]) {
		t.Fatalf("answer % x is no Binding success to the request", res)
	}
	for a := res[20:]; len(a) >= 4; {
		typ, l := binary.BigEndian.Uint16(a[0:2]), int(binary.BigEndian.Uint16(a[2:4]))
		if len(a) < 4+l {
			break
		}
		if v := a[4 : 4+l]; typ == 0x0020 && l == 8 && v[1] == 0x01 { // XOR-MAPPED-ADDRESS, IPv4
			ip := make(net.IP, 4) // the address XOR the magic cookie
			binary.BigEndian.PutUint32(ip, binary.BigEndian.Uint32(v[4:8])^0x2112A442)
			return &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(v[2:4]) ^ 0x2112)}
		}
		a = a[4+(l+3)&^3:]
	}
	t.Fatalf("answer % x has no IPv4 XOR-MAPPED-ADDRESS", res)
	return nil
}
