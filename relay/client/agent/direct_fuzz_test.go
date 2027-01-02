// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"

	"github.com/nfltr/link/peerlink/quiclink"
)

// FuzzDirectLines feeds the peer's half of a direct path's control
// exchange (its JSON lines: a request, an offer, then candidates as they
// come) to its readers: no panic, no hang; each candidate they give is a
// unicast address and port, at most quiclink.MaxCandidates a line.
func FuzzDirectLines(f *testing.F) {
	for _, s := range []string{
		`{"service":"web"}` + "\n" + `{"candidates":["192.0.2.1:7","[2001:db8::1]:9"],"edm":true}` + "\n" + `{"aux":true}` + "\n" + `{"candidates":["192.0.2.2:7"]}` + "\n",
		`{"candidates":["0.0.0.0:1"],"qad":"x","error":"off"}` + "\n",
		`{"candidates":["[::ffff:192.0.2.1]:1","[fe80::1%25eth0]:2","224.0.0.1:3","127.0.0.1:4","1.2.3.4:0"]}` + "\n",
		"null\nnull\n[]\n",
		`{"candidates":["1.1.1.1:1","1.1.1.1:1","1.1.1.1:1","1.1.1.1:1","1.1.1.1:1","1.1.1.1:1","1.1.1.1:1","1.1.1.1:1","1.1.1.1:1"]}` + "\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		e := &DirectEndpoint{}
		check := func(as ...netip.AddrPort) {
			for _, a := range as {
				if !a.IsValid() || a.Port() == 0 || !a.Addr().IsGlobalUnicast() || a.Addr().Is4In6() {
					t.Fatalf("%q gave the candidate %v", in, a)
				}
			}
		}
		n := 0
		e.readLate(bufio.NewReader(bytes.NewReader(in)), new(ownAddrs), func(a netip.AddrPort) { check(a); n++ }, func() {})
		if lines := bytes.Count(in, []byte("\n")); n > lines*quiclink.MaxCandidates {
			t.Fatalf("%d candidates from %d lines", n, lines)
		}
		r := bufio.NewReader(io.LimitReader(bytes.NewReader(in), 8<<10))
		var req directRequest
		_ = readJSONLine(r, &req)
		var offer directOffer
		if readJSONLine(r, &offer) != nil {
			return
		}
		if as, err := e.candidates(offer.Candidates); err == nil {
			if len(as) == 0 || len(as) > quiclink.MaxCandidates {
				t.Fatalf("%d candidates", len(as))
			}
			check(as...)
		}
	})
}

// FuzzPCPMapAnswer feeds a gateway's datagram to the PCP answer's reader:
// no panic; a mapping it takes is the request's, whole.
func FuzzPCPMapAnswer(f *testing.F) {
	nonce, port := [12]byte{1, 2, 3}, uint16(4242)
	good := make([]byte, pcpLen)
	good[0], good[1] = pcpVersion, 0x80|pcpOpMap
	copy(good[24:], nonce[:])
	good[36] = pcpUDP
	binary.BigEndian.PutUint16(good[40:], port)
	binary.BigEndian.PutUint16(good[42:], 9)
	copy(good[44:], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1})
	f.Add(good)
	f.Add(good[:pcpLen-1])
	f.Add(good[:4])
	f.Add([]byte{0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := pcpMapAnswer(b, nonce, port)
		if err != nil {
			if a.IsValid() {
				t.Fatalf("refusal %v with %v", err, a)
			}
			return
		}
		if len(b) < pcpLen || !bytes.Equal(b[24:36], nonce[:]) || !a.Addr().IsValid() || a.Addr().Is4In6() {
			t.Fatalf("%x gave %v", b, a)
		}
	})
}
