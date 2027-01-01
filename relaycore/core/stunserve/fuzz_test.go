// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package stunserve

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/pion/stun/v4"
)

// FuzzAnswer feeds an arbitrary UDP datagram (what any internet host can
// send to the relay's STUN port) and an arbitrary sender address to
// Answer: no panic; an answer is given exactly when the datagram is a
// well-formed Binding request (type, cookie, 4-aligned length matching the
// datagram); the answer is at most 52 bytes, decodes with pion/stun as a
// Binding success echoing the transaction id, its FINGERPRINT checks, and
// its XOR-MAPPED-ADDRESS decodes back to the sender.
func FuzzAnswer(f *testing.F) {
	v4 := []byte{203, 0, 113, 7}
	v6 := net.ParseIP("2001:db8::7")
	for _, req := range []*stun.Message{
		stun.MustBuild(stun.TransactionID, stun.BindingRequest),
		stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.NewSoftware("x"), stun.Fingerprint),
		stun.MustBuild(stun.TransactionID, stun.NewType(stun.MethodBinding, stun.ClassIndication)),
		stun.MustBuild(stun.TransactionID, stun.BindingSuccess),
	} {
		f.Add(req.Raw, v4, uint16(40000))
		f.Add(req.Raw, []byte(v6), uint16(1))
	}
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest).Raw
	f.Add(req[:10], v4, uint16(1))
	f.Add(append(append([]byte(nil), req...), 0, 0, 0, 0), v4, uint16(1))
	f.Add(append(append([]byte(nil), req...), 0, 0), v4, uint16(1))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"), v4, uint16(80))
	f.Add(req, []byte{1, 2, 3}, uint16(0))
	f.Add(req, []byte(nil), uint16(0))
	f.Fuzz(func(t *testing.T, req, ip []byte, port uint16) {
		from := &net.UDPAddr{IP: net.IP(ip), Port: int(port)}
		raw := Answer(req, from)
		wellFormed := len(req) >= headerSize &&
			binary.BigEndian.Uint16(req[0:2]) == bindingReq &&
			binary.BigEndian.Uint32(req[4:8]) == magicCookie &&
			int(binary.BigEndian.Uint16(req[2:4]))%4 == 0 &&
			headerSize+int(binary.BigEndian.Uint16(req[2:4])) == len(req)
		validIP := len(ip) == net.IPv4len || len(ip) == net.IPv6len
		if raw == nil {
			if wellFormed && validIP {
				t.Fatalf("no answer to a well-formed Binding request %x from %v", req, from)
			}
			return
		}
		if !wellFormed || !validIP {
			t.Fatalf("answered %x from %v", req, from)
		}
		if len(raw) > 52 {
			t.Fatalf("answer of %d bytes; at most 52", len(raw))
		}
		res := &stun.Message{Raw: append([]byte(nil), raw...)}
		if err := res.Decode(); err != nil {
			t.Fatalf("answer %x: %v", raw, err)
		}
		if res.Type != stun.BindingSuccess || !bytes.Equal(res.TransactionID[:], req[8:20]) {
			t.Fatalf("answer %v %x; want a Binding success for %x", res.Type, res.TransactionID, req[8:20])
		}
		if err := stun.Fingerprint.Check(res); err != nil {
			t.Fatalf("fingerprint: %v", err)
		}
		var xa stun.XORMappedAddress
		if err := xa.GetFrom(res); err != nil || !xa.IP.Equal(from.IP) || xa.Port != from.Port {
			t.Fatalf("mapped %v:%d (%v); want %v", xa.IP, xa.Port, err, from)
		}
	})
}
