// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/tls"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
)

// A session on passed-on access offers its
// names with passALPNSuffix and no other. An agent of this release takes
// it, for a stream service and a datagram one, reads the same service from
// it, and checks its client as any other's; the client reads the mark back.
// A mark it does not know, as this one is to an agent from before it, ends
// the handshake by its name, before the client is checked: so a client can
// say "that machine's nfltr is too old for it", and no agent takes such a
// session for an ordinary one.
func TestPassedOnMark(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t)
	org := &gossipOrg{fakeOrg: o.agentOrg(o.machine(t, "web", []string{"web"}, time.Hour, false)), head: "h1"}
	cli := o.machine(t, "cli", []string{"db"}, time.Hour, false)
	for _, datagram := range []bool{false, true} {
		service := MachineALPN("web", "db")
		if datagram {
			service = DatagramALPN(service)
		}
		for _, mark := range []string{passALPNSuffix, vendorPassALPNSuffix, "", "+pass2", "+vpass2"} {
			names := sessionProtos(service+mark, !datagram)
			var adm orgAdmission
			var got tls.ConnectionState
			cfg, err := orgServerConfig(org, []string{"db"}, serviceBind{agent: "web", service: "db", datagram: datagram}, &adm, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			a, b := net.Pipe()
			done := make(chan error, 1)
			go func() {
				c := tls.Client(a, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: o.pool, ServerName: "web.org.internal", Certificates: []tls.Certificate{cli}, NextProtos: names})
				err := c.Handshake()
				got = c.ConnectionState()
				done <- err
			}()
			s := tls.Server(b, cfg)
			serr := s.Handshake()
			cerr := <-done
			_, _ = a.Close(), b.Close()
			if !strings.HasSuffix(mark, "2") {
				if serr != nil || cerr != nil || adm.certs == nil {
					t.Fatalf("%q: server %v, client %v", names, serr, cerr)
				}
				if got.NegotiatedProtocol != names[0] || NegotiatedService(got) != service || checkNegotiated(got, service+mark) != nil || !tellsInstance(got) {
					t.Fatalf("%q: negotiated %q, the service %q", names, got.NegotiatedProtocol, NegotiatedService(got))
				}
				continue
			}
			if cerr == nil || !strings.Contains(cerr.Error(), "no application protocol") {
				t.Fatalf("%q: the client read %v", names, cerr)
			}
			if serr == nil || adm.certs != nil {
				t.Fatalf("%q: the client was checked (%v)", names, serr)
			}
		}
	}
	if !strings.HasSuffix(sessionProtos(MachineALPN("web", "db")+passALPNSuffix, true)[0], "+pass1"+InstanceALPNSuffix+orggossip.GossipALPNSuffix) {
		t.Fatal("the mark stands before the session's own suffixes")
	}
}
