// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package localnames answers the organisation's service names on this
// machine: a DNS stub for <service>.<where>.<org>.nfltr.internal
// that answers each name with a loopback address of its own and, before
// it answers, has the caller's Open listening there on the service's
// port, so an app keeps the service's real port and never races the
// listener. It is self-contained (no nfltr up state): nfltr up hosts it
// today, the per-machine agent later, unchanged.
//
// Addresses: 127.77.0.0/16 (all of 127/8 is on lo on Linux and Windows;
// on macOS an lo0 alias per address, the one-time install). Where an
// address cannot be bound (macOS without the alias) the name answers
// 127.0.0.1 and its listener takes a free port instead (Mapping.Port
// differs from the service's): the fallback nfltr up reports.
//
// No state machine (a stateless answer and a listener table): no TLA+.
package localnames

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/nfltr/nfltr/internal/platform/svcname"
)

// Lookup is a name's service port ("no such service" is ErrNoService).
type Lookup func(ctx context.Context, n svcname.Name) (port int, err error)

// Open serves the name's connections on ln until ctx ends (a session per
// connection: nfltr up's connect mapping); it owns ln.
type Open func(ctx context.Context, n svcname.Name, ln net.Listener)

// ErrNoService is a Lookup's answer for a name no machine or group serves.
var ErrNoService = errors.New("no such service")

// Config is a Server's.
type Config struct {
	Org    string // the organisation label of the names answered
	DNS    string // the stub's UDP address (host:port; port 0: any)
	Lookup Lookup
	Open   Open
	// Base is the first address handed out (default 127.77.0.1); Listen
	// binds a TCP listener (default net.Listen; tests may fake EADDRNOTAVAIL).
	Base   netip.Addr
	Listen func(network, addr string) (net.Listener, error)
	Logf   func(format string, args ...any)
}

// Mapping is one name's listener.
type Mapping struct {
	Name svcname.Name
	Addr netip.AddrPort // where its listener is
	Port int            // the service's port
}

// Server is a running stub.
type Server struct {
	cfg  Config
	ctx  context.Context
	pc   net.PacketConn
	mu   sync.Mutex
	next netip.Addr
	byN  map[svcname.Name]Mapping
}

// ttl is every answer's: an address stays the name's while the Server runs.
const ttl = 60

// Start runs the stub until ctx ends.
func Start(ctx context.Context, cfg Config) (*Server, error) {
	if !svcname.ValidLabel(cfg.Org) {
		return nil, fmt.Errorf("local names: invalid organisation label %q", cfg.Org)
	}
	if !cfg.Base.IsValid() {
		cfg.Base = netip.AddrFrom4([4]byte{127, 77, 0, 1})
	}
	if cfg.Listen == nil {
		cfg.Listen = net.Listen
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	pc, err := net.ListenPacket("udp", cfg.DNS)
	if err != nil {
		return nil, fmt.Errorf("local names: %w", err)
	}
	s := &Server{cfg: cfg, ctx: ctx, pc: pc, next: cfg.Base, byN: map[svcname.Name]Mapping{}}
	context.AfterFunc(ctx, func() { _ = pc.Close() })
	go s.serve()
	return s, nil
}

// DNSAddr is the stub's bound address.
func (s *Server) DNSAddr() string { return s.pc.LocalAddr().String() }

// Mappings are the names answered so far.
func (s *Server) Mappings() []Mapping {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Mapping, 0, len(s.byN))
	for _, m := range s.byN {
		out = append(out, m)
	}
	return out
}

func (s *Server) serve() {
	buf := make([]byte, 1232) // EDNS's safe UDP size; a query is far smaller
	for {
		n, from, err := s.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if resp := s.answer(buf[:n]); resp != nil {
			_, _ = s.pc.WriteTo(resp, from)
		}
	}
}

// answer is the response to one query, nil for a packet that is none.
func (s *Server) answer(q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		return nil
	}
	rh := dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired}
	var a *dnsmessage.AResource
	n, org, ok := svcname.ParseDNS(question.Name.String())
	switch {
	case question.Class != dnsmessage.ClassINET:
		rh.RCode = dnsmessage.RCodeRefused
	case !ok || org != s.cfg.Org:
		rh.RCode = dnsmessage.RCodeNameError
		if !inZone(question.Name.String()) {
			rh.RCode, rh.Authoritative = dnsmessage.RCodeRefused, false
		}
	default:
		m, err := s.ensure(n)
		switch {
		case errors.Is(err, ErrNoService):
			rh.RCode = dnsmessage.RCodeNameError
		case err != nil:
			s.cfg.Logf("local names: %s: %v", n, err)
			rh.RCode = dnsmessage.RCodeServerFailure
		case question.Type == dnsmessage.TypeA:
			a = &dnsmessage.AResource{A: m.Addr.Addr().As4()}
		} // AAAA and other types: the name exists, no record (NOERROR)
	}
	b := dnsmessage.NewBuilder(nil, rh)
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(question)
	_ = b.StartAnswers()
	if a != nil {
		_ = b.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: ttl}, *a)
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// inZone is whether name is under nfltr.internal (answered NXDOMAIN when
// not a service of the organisation), else refused (not this stub's).
func inZone(name string) bool {
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	return n == svcname.Suffix || strings.HasSuffix(n, "."+svcname.Suffix)
}

// ensure is n's mapping, made (looked up, bound, opened) on first use.
func (s *Server) ensure(n svcname.Name) (Mapping, error) {
	s.mu.Lock()
	defer s.mu.Unlock() // ponytail: one lock over the lookup; per-name locks if many names resolve at once
	if m, ok := s.byN[n]; ok {
		return m, nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	port, err := s.cfg.Lookup(ctx, n)
	cancel()
	if err != nil {
		return Mapping{}, err
	}
	if port < 1 || port > 65535 { // the relay's label, not trusted
		return Mapping{}, fmt.Errorf("%s: service port %d out of range", n, port)
	}
	addr := s.next
	ln, err := s.cfg.Listen("tcp", netip.AddrPortFrom(addr, uint16(port)).String())
	if err == nil {
		s.next = addr.Next()
	} else { // no address of its own here (macOS without the lo0 alias): the fallback
		addr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		if ln, err = s.cfg.Listen("tcp", "127.0.0.1:0"); err != nil {
			return Mapping{}, err
		}
	}
	bound := netip.MustParseAddrPort(ln.Addr().String())
	m := Mapping{Name: n, Addr: netip.AddrPortFrom(addr, bound.Port()), Port: port}
	s.byN[n] = m
	s.cfg.Logf("local names: %s -> %s", n.DNS(s.cfg.Org), m.Addr)
	go s.cfg.Open(s.ctx, n, ln)
	return m, nil
}
