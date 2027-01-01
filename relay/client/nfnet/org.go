// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/nfltr/nfltr/relay/client/orggossip"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	"github.com/nfltr/nfltr/relay/proto/pb"
)

// Organisation mode: TLS with the organisation's machine the target names
// (its certificate's chain, name and CRL), or for a group dial any machine
// of the group, never the relay's word for it (relay
// spec/proverif/e2ee_tcp.pv; mutant downgrade-plain: the relay's answer
// never changes the mode). Every such session is framed inside that TLS,
// as an nf1 session with direct paths is (relay spec/ConfirmedEnd.tla,
// spec/proverif/direct_once.pv): the handshake and the head exchange
// first, on the relayed stream, then link pathswitch on the TLS, so each
// acknowledgement, end and reset of the session is sealed between the two
// machines and a nil Close is the far machine's own word. A session that
// asks for direct paths moves to a QUIC connection straight to the
// agent's machine when one can be punched, back to the relay (a fresh TLS
// per re-attach) when it dies; any other has the one stream, whose end is
// its end.

// orgSession puts c's end-to-end TLS on ls. frame, called once the
// handshake and the head exchange are done, frames the session inside it
// and, when direct asks and this machine can make its direct paths,
// starts its moves; a machine that cannot keeps the session relayed, and
// says so (a path event). abandon ends what a session that failed before
// frame holds (its admission's watch).
func (c *Conn) orgSession(ctx context.Context, d *Dialer, ls net.Conn, t Target, org *orgid.Identity, direct DirectMode) (frame, abandon func()) {
	over := make(chan struct{}) // the session's end: Done, and its admission's watch ends
	var once sync.Once
	abandon = func() { once.Do(func() { close(over) }) }
	c.useOrgTLS(ls, t, org, over)
	frame = func() {
		var dc *agent.DirectClient
		if direct = sessionDirect(t, direct); direct != DirectOff {
			var err error
			if dc, err = d.orgDirect(ctx, org); err != nil {
				dc = nil
				c.onPath(agent.PathEvent{Path: agent.PathRelayed, Reason: "no_socket"})
			}
		}
		c.frameOrg(ls, dc)
		go func() { // its admission's watch lasts as long as the session, on whichever path
			<-c.ds.Done()
			abandon()
		}()
		if dc == nil {
			return
		}
		// The machine the session's certificate names: the one checked (a
		// machine dial), or the relay's pick (a group dial).
		cs := c.tc.ConnectionState()
		if err := c.ds.Run(cs, directName(t, cs), cs.PeerCertificates[0].Subject.CommonName, t.session(), direct, c.onPath); err != nil {
			c.onPath(agent.PathEvent{Path: agent.PathRelayed, Reason: "no_exporter"})
		}
	}
	return frame, abandon
}

// frameOrg frames c's session inside its TLS, which is up on ls: by dc's
// direct paths, or, dc nil, with the one stream (it never moves).
func (c *Conn) frameOrg(ls net.Conn, dc *agent.DirectClient) {
	if dc != nil {
		c.ds = dc.Start(ls, c.tc)
	} else {
		c.ds = agent.FixedSession(ls, c.tc)
	}
	c.s = c.ds.Conn().(session)
	c.peerEnd = true // its Close waits for pathswitch's acknowledgement of the end, sealed by the session's channels
	c.framed.Store(c.ds)
	if c.cut.Load() { // its admission ended as it was framed
		cutRaw(c.ds.Conn())
	}
}

// useOrgTLS makes c the end-to-end TLS client to t on raw (orgTLS), ended
// with done.
func (c *Conn) useOrgTLS(raw net.Conn, t Target, org *orgid.Identity, done <-chan struct{}) {
	c.tc = tlsend.Client(raw, c.orgTLS(func() { c.cutSession(raw) }, t, org, done))
	c.s, c.done = c.tc, done
}

// cutSession resets c's session at its admission's end: the framed
// session on whichever path it is now (its Reset: the ABORT there), or,
// before it is framed, raw, the stream its TLS runs on. Once a session
// moved, raw is a stream it left: cutting that alone ended nothing.
func (c *Conn) cutSession(raw net.Conn) {
	c.cut.Store(true)
	if ds := c.framed.Load(); ds != nil {
		cutRaw(ds.Conn())
		return
	}
	cutRaw(raw)
}

// orgTLS is the session's TLS client to t: the machine t names, or for a
// group dial (<service>@<group>) any machine of the group. Either way the
// session is bound to the service dialled by ALPN (agent.BindServiceTLS:
// BIND:org.service), which the server's certificate alone does not do (it
// names the machine, which serves every service on it). A session ends at
// its admission's end (orgid.Identity.Hold: the server certificate's NotAfter or the
// CRL's NextUpdate, or a change after which the check refuses it): cut
// resets it then (cutSession), at both ends.
func (c *Conn) orgTLS(cut func(), t Target, org *orgid.Identity, done <-chan struct{}) *tls.Config {
	changed := org.Changed() // before the check: a change after it is seen
	admitted := func(check func([]*x509.Certificate, time.Time) (time.Time, error)) func([]*x509.Certificate, time.Time) {
		return func(certs []*x509.Certificate, until time.Time) {
			go org.Hold(until, changed, func(now time.Time) (time.Time, error) { return check(certs, now) }, cut, done)
		}
	}
	if t.Org != "" {
		return c.crossTLS(cut, t, org, done, changed)
	}
	if t.Kind == NameTarget {
		return c.nameTLS(cut, t, org, done, changed)
	}
	var cfg *tls.Config
	if t.Kind == GroupTarget {
		cfg = org.GroupClientTLS(t.Group, admitted(func(certs []*x509.Certificate, now time.Time) (time.Time, error) {
			return org.CheckServerGroup(certs, t.Group, now)
		}))
		cfg.NextProtos = []string{agent.GroupALPN(t.Service, t.Group)}
		cfg.GetClientCertificate = org.ClientCertificate(t.Service, orgid.KindGroup+":"+t.Group) // a grant for it rides after the chain
	} else {
		name := orgServerName(t)
		cfg = org.ClientTLS(name, admitted(func(certs []*x509.Certificate, now time.Time) (time.Time, error) {
			return org.CheckServer(certs, name, now)
		}))
		cfg.NextProtos = []string{agent.MachineALPN(agentID(t), t.Service)}
		cfg.GetClientCertificate = org.ClientCertificate(t.Service, orgid.KindMachine+":"+name)
		if pass := c.usePass(t, org); pass != nil {
			cfg.NextProtos[0] = agent.PassALPN(cfg.NextProtos[0])
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return pass, nil }
		}
	}
	proto := cfg.NextProtos[0]
	if t.datagram {
		agent.BindNameTLS(cfg, []string{agent.DatagramALPN(proto)}, false) // BIND:org.kind
	} else {
		agent.BindServiceTLSGossip(cfg, proto) // the head exchange (gossip), when the server speaks it
	}
	c.recordRefused(cfg, nil)
	return cfg
}

// orgMachine is the machine of the organisation t may be served by: every
// kind but a group's.
func orgMachine(t Target) string {
	if t.Kind == NameTarget {
		return t.Where
	}
	return orgServerName(t)
}

// usePass is the certificate of c's session to t on access that a member
// passed on, nil when org holds none for it (orgid PassCertificate), and has
// c say what this machine's passes know of a refusal. A pass is for one
// machine, never a group.
func (c *Conn) usePass(t Target, org *orgid.Identity) *tls.Certificate {
	name := orgMachine(t)
	pass, id := org.PassCertificate(t.Service, name)
	c.pass = func() string { return org.PassWord(id, t.Service, name, time.Now()) }
	c.onPass = pass != nil
	return pass
}

// nameTLS is orgTLS of an open by name, <where>/<service>
// (BIND:org.open): the relay resolved where to a machine or a group; the
// session offers both forms (nameProtos) and checks the server by the one
// it negotiates, the machine named where or any machine of group where,
// and presents the grant for that form. Only a server refused under the
// group form is named for the next pick's exclude (retryGroup): a
// machine's refusal is final.
func (c *Conn) nameTLS(cut func(), t Target, org *orgid.Identity, done <-chan struct{}, changed <-chan struct{}) *tls.Config {
	machineP, groupP := nameProtos(t)
	isGroup := func(cs tls.ConnectionState) bool { return agent.NegotiatedService(cs) == groupP }
	group := false // the form negotiated: VerifyConnection runs before GetClientCertificate
	cfg := org.NameClientTLS(t.Where, isGroup, func(certs []*x509.Certificate, until time.Time, g bool) {
		group = g
		check := func(now time.Time) (time.Time, error) { return org.CheckServer(certs, t.Where, now) }
		if g {
			check = func(now time.Time) (time.Time, error) { return org.CheckServerGroup(certs, t.Where, now) }
		}
		go org.Hold(until, changed, check, cut, done)
	})
	cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		kind := orgid.KindMachine
		if group {
			kind = orgid.KindGroup
		}
		return org.ClientCertificate(t.Service, kind+":"+t.Where)(cri)
	}
	offer := []string{machineP, groupP}
	if pass := c.usePass(t, org); pass != nil {
		// The machine by the name with the mark, or the group of that name,
		// where a rule may let this machine in as ever.
		offer[0] = agent.PassALPN(machineP)
		plain := cfg.GetClientCertificate
		cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if group {
				return plain(cri)
			}
			return pass, nil
		}
	}
	agent.BindNameTLS(cfg, offer, !t.datagram)
	c.recordRefused(cfg, isGroup)
	return cfg
}

// sessionDirect is the direct mode of a session to t asked with direct:
// DirectOff for a session into another account (Target.Org). The relay
// opens the direct paths' control session and a lost path's re-attach by
// the agent's id, which it gives no other account, so such a session was
// never direct, and after a cut (the customer's revoke: the relay resets
// it) its client waited out the detach bound, 30 s, on re-attaches the
// relay refuses. Framed with the one stream (agent.FixedSession), its
// stream's end is its end.
func sessionDirect(t Target, direct DirectMode) DirectMode {
	if t.Org != "" { // relayed only
		return DirectOff
	}
	return direct
}

// crossTLS is orgTLS of a session to machine t.Where of the customer's
// organisation t.Org, on the cross-organisation grant this machine holds
// for it (orgid.Identity.CrossClientTLS; nfltr vendor access), or on a pass
// (CrossPassCertificate): the server
// checked under that organisation's verifier, the grant presented, and the
// head exchange that carries this machine's organisation to the server
// (orggossip.ServeVendor), so the machine form of the service alone.
func (c *Conn) crossTLS(cut func(), t Target, org *orgid.Identity, done, changed <-chan struct{}) *tls.Config {
	cfg := org.CrossClientTLS(t.Org, t.Where, t.Service, func(certs []*x509.Certificate, until time.Time) {
		go org.Hold(until, changed, func(now time.Time) (time.Time, error) { return org.CrossCheckServer(t.Org, t.Where, certs, now) }, cut, done)
	})
	proto := agent.MachineALPN(t.Where, t.Service)
	pass, id := org.CrossPassCertificate(t.Org, t.Service, t.Where)
	c.pass = func() string { return org.CrossPassWord(t.Org, id, t.Service, t.Where, time.Now()) }
	if c.onPass = pass != nil; c.onPass {
		proto = agent.VendorPassALPN(proto)
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return pass, nil }
	}
	if t.datagram {
		agent.BindNameTLS(cfg, []string{agent.DatagramALPN(proto)}, false)
	} else {
		agent.BindServiceTLSGossip(cfg, proto)
	}
	c.recordRefused(cfg, nil)
	return cfg
}

// nameProtos are an open by name's two forms: MachineALPN(where, service)
// and GroupALPN(service, where), its datagram kind's for a datagram dial.
func nameProtos(t Target) (machine, group string) {
	machine, group = agent.MachineALPN(t.Where, t.Service), agent.GroupALPN(t.Service, t.Where)
	if t.datagram {
		return agent.DatagramALPN(machine), agent.DatagramALPN(group)
	}
	return machine, group
}

// directName is the name a direct path's pair dials for t's session cs:
// t's own, or for an open by name the form the server negotiated, the
// group dial <service>@<where> or the name <where>/<service>.
func directName(t Target, cs tls.ConnectionState) string {
	if t.Kind != NameTarget {
		return agentID(t)
	}
	if _, groupP := nameProtos(t); agent.NegotiatedService(cs) == groupP {
		return t.Service + "@" + t.Where
	}
	return t.String()
}

// orgServerName is the organisation machine a machine dial checks: the
// machine of <machine>.<agent> (another relay machine's agent), else the
// agent itself.
func orgServerName(t Target) string {
	if t.Kind == MachineTarget {
		return t.Machine
	}
	return t.Agent
}

// cutRaw ends raw as a reset: a framed session's (its Reset: the ABORT
// on its current path, direct or relayed) or a link session's, else its
// Close. A framed session's Close is its clean end, which waits for the
// peer's: a revoked agent's bytes would flow meanwhile
// (TestCutRawResetsADirectSession).
func cutRaw(raw net.Conn) {
	if r, ok := raw.(interface{ Reset() error }); ok {
		_ = r.Reset()
		return
	}
	_ = raw.Close()
}

// orgDirect is the organisation sessions' direct paths, made at the first
// session that asks (its ctx: relaydial.DirectClient), with this machine's
// identity org.
func (d *Dialer) orgDirect(ctx context.Context, org *orgid.Identity) (*agent.DirectClient, error) {
	return d.directClient("", func() (*agent.DirectClient, error) {
		var mon agent.NetMonitor
		if relaydial.UDPFrom(ctx) == nil { // on a test's in-memory network: none
			mon = netMonitor()
		}
		dc, err := relaydial.DirectClient(ctx, agent.DirectClientConfig{
			Machine: org,
			Relayed: func(ctx context.Context, agentID string) (net.Conn, error) {
				return d.openAnswered(ctx, &pb.TCPData{AgentId: agentID, TargetAddr: agent.DirectServiceName, E2Ee: true, Instance: relaydial.Instance(ctx).Bytes()})
			},
			RelayedGroup: func(ctx context.Context, name string, exclude []string) (net.Conn, error) {
				if _, svc, ok := strings.Cut(name, "/"); ok { // an open by name's (directName)
					return d.openAnswered(ctx, &pb.TCPData{Name: name, TargetAddr: svc, E2Ee: true, Exclude: exclude})
				}
				svc, _, _ := strings.Cut(name, "@") // a group dial's, <service>@<group>
				return d.openAnswered(ctx, &pb.TCPData{AgentId: name, TargetAddr: svc, E2Ee: true, Exclude: exclude})
			},
			QADTLS:     func(string) *tls.Config { return d.relayTLS(d.cfg.Relay) },
			OwnQAD:     d.ownQAD(),
			NetMonitor: mon,
			NetChange:  d.relayChanged,
		})
		if err != nil {
			return nil, err
		}
		return dc.(*agent.DirectClient), nil
	})
}

// ownQAD is this machine's own relay's QAD address, taken when the
// agent's relay (the offer's) does not answer: its agent-link address,
// whose port number its QUIC agent link shares.
func (d *Dialer) ownQAD() string {
	if d.cfg.AgentRelay != "" {
		return d.cfg.AgentRelay
	}
	return d.cfg.Relay
}

// directClient is the Dialer's direct paths for key, made by mk at the
// first session that asks; refused once the Dialer is closed.
func (d *Dialer) directClient(key string, mk func() (*agent.DirectClient, error)) (*agent.DirectClient, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, errClosed
	}
	if dc := d.direct[key]; dc != nil {
		return dc, nil
	}
	dc, err := mk()
	if err == nil {
		d.direct[key] = dc
	}
	return dc, err
}

// openAnswered opens a session through the relay, answered: to an agent's
// reserved direct service (a control exchange, a re-attach), or to a group
// dial's service, the machines it excludes left out.
func (d *Dialer) openAnswered(ctx context.Context, open *pb.TCPData) (net.Conn, error) {
	ls, err := d.openData(ctx, open)
	if err != nil {
		return nil, err
	}
	if err := ls.Answered(ctx); err != nil {
		_ = ls.Close()
		return nil, err
	}
	return ls, nil
}

// gossip runs the session's head exchange when the server negotiated it
// (orggossip.ExchangeHeads, root-held membership section 2): org takes the
// server's entries and CRL of issuers, the server the client's. Its
// refusal after the exchange, or its check's alert read here, is the
// server's refusal of this machine (CodeE2EEClientRefused).
func (c *Conn) gossip(ctx context.Context, org *orgid.Identity) error {
	if !strings.HasSuffix(c.tc.ConnectionState().NegotiatedProtocol, orggossip.GossipALPNSuffix) {
		return nil
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.tc.SetDeadline(dl)
		defer func() { _ = c.tc.SetDeadline(time.Time{}) }()
	}
	_, err := orggossip.ExchangeHeads(c.tc, org, false, nil)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, orggossip.ErrGossipRefused):
		return c.passWord(&Error{Code: CodeE2EEClientRefused, Message: "the service refused this machine after the session's head exchange (the organisation's member log, or its CRL of issuers, no longer admits it): " + err.Error(), Err: err})
	case ctx.Err() != nil:
		return &Error{Code: CodeUnreachable, Message: "no head exchange within the open timeout (trace " + c.trace + ")", Err: ctx.Err()}
	}
	if e, ok := errors.AsType[*Error](clientRefused(err)); ok {
		return c.passWord(e)
	}
	return &Error{Code: CodeReset, Message: "the session's head exchange: " + err.Error(), Err: err}
}
