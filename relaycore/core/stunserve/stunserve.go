// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package stunserve is a share relay's STUN responder: it answers STUN
// Binding requests (RFC 8489 section 7.3) with the sender's address as the
// relay saw it (XOR-MAPPED-ADDRESS, section 14.2) and a FINGERPRINT
// (section 14.7), so a browser or nfltr behind a NAT learns its
// server-reflexive ICE candidate from the share's own relay, never a third
// party's STUN server (core/relaylist Relay.STUN names the port).
// Stateless: no allocation, no credential, no TURN.
//
// Standard library only: the relay binary links no pion (its link table),
// and pion/stun would bring DTLS along. The encoding is RFC 8489's
// fixed 20-byte header and two attributes; its tests decode every answer
// with pion/stun and run two NATed WebRTC peers through it (pion vnet).
package stunserve

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net"
)

const (
	headerSize    = 20
	magicCookie   = 0x2112A442
	bindingReq    = 0x0001
	bindingOK     = 0x0101
	attrXORMapped = 0x0020
	attrFinger    = 0x8028
	fingerXOR     = 0x5354554e
	maxRequest    = 1500 // a larger datagram is not ours
)

// Serve answers Binding requests on pc until pc is closed (nil then).
// Anything else (not STUN, an indication, a response, another method) is
// dropped unanswered (RFC 8489 section 6.3). An answer echoes no
// attribute: at most 52 bytes to a request of at least 20.
func Serve(pc net.PacketConn) error {
	buf := make([]byte, maxRequest)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		if res := Answer(buf[:n], addr); res != nil {
			_, _ = pc.WriteTo(res, addr)
		}
	}
}

// NonQUIC is a QUIC socket's other datagrams: quic-go Transport's
// ReadNonQUICPacket (a datagram whose first two bits are 0, as STUN's are:
// RFC 7983's demux) and WriteTo.
type NonQUIC interface {
	ReadNonQUICPacket(ctx context.Context, b []byte) (int, net.Addr, error)
	WriteTo(b []byte, addr net.Addr) (int, error)
}

// ServeNonQUIC answers Binding requests among t's non-QUIC datagrams, as
// Serve does on a socket of its own, until ctx ends or t is closed: a
// relay's STUN on the UDP port its QUIC already listens on, so no port
// or firewall rule of its own.
func ServeNonQUIC(ctx context.Context, t NonQUIC) {
	buf := make([]byte, maxRequest)
	for {
		n, addr, err := t.ReadNonQUICPacket(ctx, buf)
		if err != nil {
			return
		}
		if res := Answer(buf[:n], addr); res != nil {
			_, _ = t.WriteTo(res, addr)
		}
	}
}

// Answer is the Binding success response to req from addr; nil when req is
// not a well-formed Binding request or addr is not UDP.
func Answer(req []byte, addr net.Addr) []byte {
	ua, ok := addr.(*net.UDPAddr)
	if !ok || len(req) < headerSize ||
		binary.BigEndian.Uint16(req[0:2]) != bindingReq ||
		binary.BigEndian.Uint32(req[4:8]) != magicCookie {
		return nil
	}
	if l := int(binary.BigEndian.Uint16(req[2:4])); l%4 != 0 || headerSize+l != len(req) {
		return nil
	}
	ip, family := ua.IP.To4(), byte(0x01)
	if ip == nil {
		ip, family = ua.IP.To16(), 0x02
	}
	if ip == nil {
		return nil
	}
	xa := make([]byte, 4+4+len(ip)) // attribute header, reserved/family/port, address
	binary.BigEndian.PutUint16(xa[0:2], attrXORMapped)
	binary.BigEndian.PutUint16(xa[2:4], uint16(4+len(ip))) // #nosec G115 -- 8 or 20
	xa[5] = family
	binary.BigEndian.PutUint16(xa[6:8], uint16(ua.Port)^(magicCookie>>16)) // #nosec G115 -- a UDP port fits 16 bits
	// key: the cookie, then the transaction id (IPv6's XOR).
	key := make([]byte, 16)
	binary.BigEndian.PutUint32(key[0:4], magicCookie)
	copy(key[4:], req[8:20])
	for i := range ip {
		xa[8+i] = ip[i] ^ key[i]
	}
	res := make([]byte, headerSize, headerSize+len(xa)+8)
	binary.BigEndian.PutUint16(res[0:2], bindingOK)
	copy(res[4:20], req[4:20]) // the cookie and transaction id
	res = append(res, xa...)
	binary.BigEndian.PutUint16(res[2:4], uint16(len(res)-headerSize+8)) // #nosec G115 -- at most 32; FINGERPRINT counts in the length it covers
	crc := crc32.ChecksumIEEE(res) ^ fingerXOR
	res = binary.BigEndian.AppendUint16(res, attrFinger)
	res = binary.BigEndian.AppendUint16(res, 4)
	return binary.BigEndian.AppendUint32(res, crc)
}
