// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"bytes"
	"crypto/tls"
	"net"
	"slices"
	"testing"

	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// helloBytes is what a client with c sends first.
func helloBytes(tb testing.TB, c *tls.Config) []byte {
	tb.Helper()
	x, y := net.Pipe()
	go func() { _ = tls.Client(x, c).Handshake(); _ = x.Close() }()
	b := make([]byte, 16<<10)
	n, err := y.Read(b)
	if err != nil {
		tb.Fatal(err)
	}
	_ = y.Close()
	return b[:n]
}

// FuzzClassify feeds any first bytes of a connection to the split of the
// relay's one port, which reads them before any check: no panic, no hang;
// the bytes it read are the connection's own, none lost or changed, and
// the agent side gets only a connection that names itself one: the agent
// link's magic, HTTP/2's preface, or a TLS hello with the agent ALPN or an
// E2EE name.
func FuzzClassify(f *testing.F) {
	for _, c := range []*tls.Config{
		{ServerName: "e2ee.example.test"},
		{ServerName: "relay.example.test", NextProtos: []string{"h2", "http/1.1"}},
		{ServerName: "relay.example.test", NextProtos: []string{dataplane.AgentALPN}},
	} {
		c.InsecureSkipVerify = true // #nosec G402 -- only its hello is read
		b := helloBytes(f, c)
		f.Add(b)
		f.Add(b[:len(b)/2])
	}
	f.Add([]byte(dataplane.AgentLinkMagic + "\x00\x01x"))
	f.Add([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Add([]byte{0x16, 3, 1, 0xff, 0xff, 1, 0xff, 0xff, 0xff})
	f.Add([]byte{0x16, 3, 1, 0, 0, 0x16, 3, 1, 0, 0})
	f.Add([]byte{})
	const name = "e2ee.example.test"
	s := &agentSplit{e2ee: func(sni string) bool { return sni == name }}
	f.Fuzz(func(t *testing.T, in []byte) {
		agent, peeked := s.classify(readOnlyConn{r: bytes.NewReader(in)})
		if !bytes.HasPrefix(in, peeked) {
			t.Fatalf("peeked %x of %x", peeked, in)
		}
		if !agent {
			return
		}
		named := bytes.HasPrefix(in, []byte(dataplane.AgentLinkMagic)) || bytes.HasPrefix(in, []byte("PRI "))
		if in[0] == 0x16 {
			hello := readClientHello(bytes.NewReader(in))
			named = hello != nil && (hello.ServerName == name || slices.Contains(hello.SupportedProtos, dataplane.AgentALPN))
		}
		if !named {
			t.Fatalf("%x went to the agent side", in)
		}
	})
}
