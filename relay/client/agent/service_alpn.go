// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/nfltr/nfltr/relay/client/orggossip"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// The service a session of organisation mode reaches is bound in its TLS,
// as one ALPN protocol (spec/proverif/e2ee_tcp.pv queries 30-35). The
// machine certificate names the machine, which all its agents and services
// share: without the binding a relay routes web/pg to web's vault. The
// client offers the protocol naming what it dialled (MachineALPN,
// GroupALPN) and requires it negotiated (BindServiceTLS); the agent
// accepts only the protocol of the service the session was routed to, for
// a group only one it publishes that service under (Service.Group) and its
// certificate's OU holds, else the handshake ends
// (no_application_protocol). ALPN is in the ClientHello and the agent's
// choice in EncryptedExtensions, both under the handshake's transcript: a
// relay that changes either fails it. No protocol, no session: a client
// that offers none is refused.

// ServiceALPNPrefix starts every stream service's protocol, and
// DatagramALPNPrefix every datagram (udp) service's: the protocol carries
// the kind, and the agent accepts only its service's (BIND:org.kind;
// e2ee_tcp.pv mutant agent-ignores-kind).
const (
	ServiceALPNPrefix  = "nfltr-svc/"
	DatagramALPNPrefix = "nfltr-dg/"
)

// DatagramALPN is proto (MachineALPN, GroupALPN) for a datagram service:
// its prefix DatagramALPNPrefix.
func DatagramALPN(proto string) string {
	return DatagramALPNPrefix + strings.TrimPrefix(proto, ServiceALPNPrefix)
}

// MachineALPN is the protocol a client offers for a machine dial of
// service on agent, as the client names it: "<agent>" or
// "<machine>.<agent>" (another account machine's agent); the protocol
// names the agent part, nfltr-svc/<agent>/<service> (BIND:org.service).
func MachineALPN(agent, service string) string {
	return ServiceALPNPrefix + alpnAgent(agent) + "/" + service
}

// GroupALPN is the protocol a client offers for a group dial,
// <service>@<group>: nfltr-svc/<service>@<group> (BIND:org.service).
func GroupALPN(service, group string) string {
	return ServiceALPNPrefix + service + "@" + group
}

// alpnAgent is the agent part of an agent as dialled.
func alpnAgent(agent string) string {
	if _, a, ok := strings.Cut(agent, "."); ok {
		return a
	}
	return agent
}

// ErrServiceNotNegotiated: the session's server did not negotiate the
// service protocol the client offered (another service, or none). The
// session is refused.
var ErrServiceNotNegotiated = errors.New("e2ee: the server did not negotiate the service dialled")

// BindServiceTLS makes cfg, a client's TLS of organisation mode, offer
// proto (MachineALPN, GroupALPN) as its only ALPN protocol and fail the
// handshake unless the server negotiated it, after cfg's own
// VerifyConnection (BIND:org.service; e2ee_tcp.pv mutant
// client-no-alpn-check). The checks of the server's certificate (chain,
// name or, for a group dial, OU, NotAfter, CRL) stay cfg's.
func BindServiceTLS(cfg *tls.Config, proto string) {
	cfg.NextProtos = []string{proto}
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if verify != nil {
			if err := verify(cs); err != nil {
				return err
			}
		}
		return checkNegotiated(cs, proto)
	}
}

// InstanceALPNSuffix marks a session's protocol whose agent tells its
// instance ahead of the path layer's first frame. It stands
// on the service's protocol itself, before the head exchange's
// GossipALPNSuffix, which stays the last: whether a session runs the head
// exchange is read the same way with it and without (HasSuffix), and a
// reader that takes only GossipALPNSuffix off meets a name it does not know
// and refuses. A route, no authority: a session without it re-attaches as
// any open does.
const InstanceALPNSuffix = "+inst1"

// passALPNSuffix marks a session whose client presents access that a member
// passed on. It
// stands on the service's protocol itself, before InstanceALPNSuffix. Such a
// client offers marked names only, so an agent from before it refuses the
// session by name, before it checks the client, and the client can say that
// that machine's nfltr is too old. No authority: what the client may do is
// CheckClient's to say, with the mark and without.
const passALPNSuffix = "+pass1"

// PassALPN is proto (MachineALPN, DatagramALPN) as a client that presents
// access passed on offers it.
func PassALPN(proto string) string { return proto + passALPNSuffix }

// vendorPassALPNSuffix marks, in passALPNSuffix's place, a session on access
// passed on to a machine of another organisation than the agent's: an agent
// that takes a member's pass and no outsider's refuses it by name.
const vendorPassALPNSuffix = "+vpass1"

// VendorPassALPN is PassALPN for a client of another organisation.
func VendorPassALPN(proto string) string { return proto + vendorPassALPNSuffix }

// trimPass is proto without the mark of access passed on.
func trimPass(proto string) string {
	return strings.TrimSuffix(strings.TrimSuffix(proto, passALPNSuffix), vendorPassALPNSuffix)
}

// sessionProtos are the names of proto (MachineALPN, GroupALPN,
// DatagramALPN) that both ends of a session take, the best first; gossip:
// with the head exchange (orggossip.GossipALPNSuffix). Every name of a
// session passes here, a client's offers and an agent's.
func sessionProtos(proto string, gossip bool) []string {
	told := proto + InstanceALPNSuffix
	// The names without InstanceALPNSuffix are an end's that was not updated
	// yet: they go once every machine of ours is.
	if gossip {
		return []string{told + orggossip.GossipALPNSuffix, told, proto + orggossip.GossipALPNSuffix, proto}
	}
	return []string{told, proto}
}

// NegotiatedService is the service's protocol (MachineALPN, GroupALPN,
// DatagramALPN) that cs negotiated, without the suffixes of its session.
func NegotiatedService(cs tls.ConnectionState) string {
	return trimPass(strings.TrimSuffix(strings.TrimSuffix(cs.NegotiatedProtocol, orggossip.GossipALPNSuffix), InstanceALPNSuffix))
}

// tellsInstance reports whether the framed session in the TLS of cs starts
// with its agent's instance, at both ends: an organisation session by the
// name negotiated; an address's always (a share's is StartUntold's).
func tellsInstance(cs tls.ConnectionState) bool {
	p := strings.TrimSuffix(cs.NegotiatedProtocol, orggossip.GossipALPNSuffix)
	if !strings.HasPrefix(p, ServiceALPNPrefix) && !strings.HasPrefix(p, DatagramALPNPrefix) {
		return true
	}
	return strings.HasSuffix(p, InstanceALPNSuffix)
}

// BindServiceTLSGossip is BindNameTLS for a stream session to the one
// service of proto, with the head exchange (root-held membership): the
// server negotiates any of its names, the same service.
func BindServiceTLSGossip(cfg *tls.Config, proto string) {
	BindNameTLS(cfg, []string{proto}, true)
}

// BindNameTLS is BindServiceTLS for a session: cfg offers the names of
// each of protos, with and without InstanceALPNSuffix (more than one for an open by name,
// <where>/<service>, BIND:org.open: the machine form and the group form,
// MachineALPN(where, service) and GroupALPN(service, where)), and fails the
// handshake unless the server negotiated one of them, after cfg's own
// VerifyConnection, which checks the server by the form negotiated.
func BindNameTLS(cfg *tls.Config, protos []string, gossip bool) {
	cfg.NextProtos = nil
	for _, p := range protos {
		cfg.NextProtos = append(cfg.NextProtos, sessionProtos(p, gossip)...)
	}
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if verify != nil {
			if err := verify(cs); err != nil {
				return err
			}
		}
		for _, p := range protos {
			if checkNegotiated(cs, p) == nil {
				return nil
			}
		}
		return fmt.Errorf("%w: offered %q, negotiated %q", ErrServiceNotNegotiated, protos, cs.NegotiatedProtocol)
	}
}

// checkNegotiated is the client's check: the negotiated protocol is the
// offer, with or without the suffixes of its session. A server picks one of
// the names offered, so an offer of marked names alone is answered marked.
func checkNegotiated(cs tls.ConnectionState, proto string) error {
	if NegotiatedService(cs) != trimPass(proto) {
		return fmt.Errorf("%w: offered %q, negotiated %q", ErrServiceNotNegotiated, proto, cs.NegotiatedProtocol)
	}
	return nil
}

// serviceBind is what an agent's session of organisation mode accepts:
// the agent's name, the service the session was routed to (the open's
// target's name), the group that service is published under ("": none),
// and its kind (datagram: udp).
type serviceBind struct {
	agent, service, group string
	datagram              bool
}

// protos are the protocols the agent accepts for b with cert, its
// machine certificate for the session: the machine dial of itself and the
// service, and the service under a group of cert's OU (BIND:org.group)
// that it is published under (BIND:org.publish; e2ee_tcp.pv mutants
// agent-no-alpn-check, agent-no-publish-check).
func (b serviceBind) protos(cert *tls.Certificate) []string {
	p := []string{MachineALPN(b.agent, b.service)}
	// The machine form also by cert's own machine name: the relay that
	// resolves <machine>/<service> at the open picks the agent, and the
	// client names the machine (BIND:org.open).
	if m := certMachine(cert); m != "" && m != alpnAgent(b.agent) {
		p = append(p, MachineALPN(m, b.service))
	}
	for _, g := range certGroups(cert) {
		if g != "" && g == b.group {
			p = append(p, GroupALPN(b.service, g))
		}
	}
	if b.datagram {
		for i := range p {
			p[i] = DatagramALPN(p[i])
		}
	}
	return p
}

// certGroups is cert's leaf's OU: the organisation groups the issuer
// certified; none when the leaf does not parse.
func certGroups(cert *tls.Certificate) []string {
	if leaf := certLeaf(cert); leaf != nil {
		return leaf.Subject.OrganizationalUnit
	}
	return nil
}

// certMachine is cert's leaf's machine name (its CN), "" when the leaf
// does not parse.
func certMachine(cert *tls.Certificate) string {
	if leaf := certLeaf(cert); leaf != nil {
		return leaf.Subject.CommonName
	}
	return ""
}

func certLeaf(cert *tls.Certificate) *x509.Certificate {
	leaf := cert.Leaf
	if leaf == nil && len(cert.Certificate) > 0 {
		leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	return leaf
}

// checkPublish: a service published under a group needs organisation
// mode and a certificate whose OU holds the group (the agent refuses to
// start one it lacks; BIND:org.publish).
func checkPublish(s Service) error {
	if s.Group == "" {
		return nil
	}
	if !agentservices.ValidLabel(s.Group) {
		return fmt.Errorf("service %q: invalid group %q (a lowercase DNS label)", s.Name, s.Group)
	}
	if s.Org == nil {
		return fmt.Errorf("service %q: group %q needs organisation mode", s.Name, s.Group)
	}
	cert, err := s.Org.Certificate()
	if err != nil {
		return fmt.Errorf("service %q: group %q: this machine's certificate: %w", s.Name, s.Group, err)
	}
	if !slices.Contains(certGroups(cert), s.Group) {
		return fmt.Errorf("service %q: group %q: this machine's certificate is not in it", s.Name, s.Group)
	}
	return nil
}
