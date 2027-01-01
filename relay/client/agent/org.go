// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/nfltr/nfltr/relay/client/orggossip"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/nfltr/relay/client/dgram"
	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// Org is an organisation's identity for a tcp service in organisation mode
// (Service.Org), the
// only end-to-end encrypted tcp mode: the agent ends its sessions' TLS
// with this machine's certificate and admits a client only by its
// certificate, checked by CheckClient. The SDK holds no policy of its
// own; client/orgid's Identity is one (spec/proverif/e2ee_tcp.pv, the
// service's half).
type Org interface {
	// Certificate is this machine's certificate chain (its leaf, then its
	// issuer's certificate) and key, read at every handshake: a renewed
	// certificate serves the next session.
	Certificate() (*tls.Certificate, error)
	// CheckClient checks a client's certificates (its leaf, then its
	// issuer's) at now: the chain to the organisation's root, NotAfter,
	// the issuer's current CRL, and an organisation access rule that lets
	// it use one of services on this machine (the root's signed policy,
	// client/orgid TakeStatus). until is when the admission lapses: the
	// session ends then.
	CheckClient(certs []*x509.Certificate, services []string, now time.Time) (until time.Time, err error)
	// Changed is closed at the next change of what CheckClient checks
	// against (a CRL, a root, a certificate); open sessions are checked
	// again then, and a refused one ends.
	Changed() <-chan struct{}
}

// OrgAuditor is an Org that keeps an audit record of each session it
// admits (relay org orgmachine.Machine: a signed, numbered line of the
// machine's log at the session's open and at its end), and of each client
// it refuses. Audit is called in the handshake once CheckClient admitted
// certs to service (one of services), and the end it returns once the
// session ended; its error (the open record not written) refuses the
// session before any byte (spec/AuditLog.tla ServedIsDurable).
// AuditRefused once CheckClient refused certs service, why.
type OrgAuditor interface {
	Audit(certs []*x509.Certificate, service string, services []string, opened time.Time) (end func(orgaudit.End), err error)
	AuditRefused(certs []*x509.Certificate, service string, why error, at time.Time)
}

// OrgForeigner is an Org that lets in machines of other organisations:
// Foreign says of certs, which CheckClient admitted, whether they are such
// a one's. The names in them are then that organisation's word, and the
// target is told so (Service.Identity).
type OrgForeigner interface {
	Foreign(certs []*x509.Certificate) bool
}

// AuditReserver is an OrgAuditor that lists a session id in its owner
// file ahead of any session (orgaudit.Log.Reserve): a serving table calls
// it once at its start, so its first session's open waits for its open
// line only (spec/AuditLog.tla Intent).
type AuditReserver interface {
	ReserveAudit()
}

// ErrOrgSessionUnrecorded: the serving machine could not write the
// session's open record, so it refused the session. The client sees a TLS
// alert.
var ErrOrgSessionUnrecorded = errors.New("e2ee: the session's access record was not written: the machine refuses an unrecorded session")

// ErrOrgClientRefused: a session's client presented no certificate the
// organisation admits to the service. It sees a TLS alert.
var ErrOrgClientRefused = errors.New("e2ee: the organisation does not admit this client to the service")

// orgAdmission is what a session's handshake admitted: the client's
// certificates and when the admission lapses; with audit, end is its
// open record's close (OrgAuditor), written once the handshake admitted it.
type orgAdmission struct {
	certs  []*x509.Certificate
	until  time.Time
	audit  bool
	end    func(orgaudit.End)
	vendor bool // admitted, or not, once the head exchange brought the client's organisation (orggossip.ServeVendor)
	// check is what admits a client whose connection is no session of its
	// own (directServer.admits); nil: the organisation's CheckClient.
	check func(cs tls.ConnectionState, now time.Time) (time.Time, error)
}

// open writes the session's open record (OrgAuditor) for certs to
// service, now: an error refuses the session before any byte
// (spec/AuditLog.tla ServedIsDurable).
func (a *orgAdmission) open(o Org, certs []*x509.Certificate, service string, services []string, now time.Time, logger *slog.Logger) error {
	au, ok := o.(OrgAuditor)
	if !ok || !a.audit {
		return nil
	}
	end, err := au.Audit(certs, service, services, now)
	if err != nil {
		logger.Warn("e2ee tcp: session refused: its access record was not written", "service", service, "error", err)
		return fmt.Errorf("%w: %v", ErrOrgSessionUnrecorded, err)
	}
	a.end = end
	return nil
}

// vendorTaker is o when it takes a client's organisation from the head
// exchange (orggossip.ServeVendor).
func vendorTaker(o Org) (orggossip.Gossiper, orggossip.VendorTaker, bool) {
	g, ok := o.(orggossip.Gossiper)
	t, tok := o.(orggossip.VendorTaker)
	return g, t, ok && tok
}

// close writes the session's close record, when it has an open one.
func (a *orgAdmission) close(e orgaudit.End) {
	if a.end != nil {
		a.end(e)
		a.end = nil
	}
}

// errNoServiceProtocol: the client offered no service protocol (an old
// client): a hard cut, no session without the binding.
var errNoServiceProtocol = errors.New("e2ee: the client named no service (ALPN): a client of this release dials by service")

// orgServerConfig is TLS 1.3 with o's machine certificate (read once per
// session) and a client certificate required (crypto/tls checks its
// CertificateVerify against the certificate's key) and checked by o for
// groups, into adm; the session's service protocols only (bind.protos: an
// offer of another ends the handshake with no_application_protocol, and
// one without a protocol is refused). No other mode: a client without an
// organisation certificate is refused (e2ee_tcp.pv mutant
// downgrade-any-client). VerifyConnection, not VerifyPeerCertificate,
// runs on a resumed session too; tickets are off.
func orgServerConfig(o Org, services []string, bind serviceBind, adm *orgAdmission, logger *slog.Logger) (*tls.Config, error) {
	cert, err := o.Certificate()
	if err != nil {
		return nil, err
	}
	_, gossip := o.(orggossip.Gossiper)
	var protos []string
	for _, p := range bind.protos(cert) { // a client that offers the head exchange's name runs it (serverGossip), a datagram service has none
		g := gossip && !strings.HasPrefix(p, DatagramALPNPrefix)
		protos = append(append(protos, sessionProtos(p, g)...), sessionProtos(PassALPN(p), g)...)
		protos = append(protos, sessionProtos(VendorPassALPN(p), g)...)
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{*cert},
		NextProtos:             protos,
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol == "" {
				logger.Warn("e2ee tcp: client refused", "error", errNoServiceProtocol)
				return errNoServiceProtocol
			}
			now := time.Now()
			until, err := o.CheckClient(cs.PeerCertificates, services, now)
			if err != nil && adm.check != nil {
				until, err = adm.check(cs, now)
			}
			if _, _, ok := vendorTaker(o); ok && adm.audit && errors.Is(err, orggossip.ErrVendorUnheld) && strings.HasSuffix(cs.NegotiatedProtocol, orggossip.GossipALPNSuffix) {
				adm.certs, adm.vendor = cs.PeerCertificates, true // a vendor's engineer: decided after the head exchange (serveE2EETCP)
				return nil
			}
			if err != nil {
				logger.Warn("e2ee tcp: organisation client refused", "error", err)
				if a, ok := o.(OrgAuditor); ok && !errors.Is(err, errSessionOver) {
					a.AuditRefused(cs.PeerCertificates, bind.service, err, now)
				}
				return fmt.Errorf("%w: %v", ErrOrgClientRefused, err)
			}
			if err := adm.open(o, cs.PeerCertificates, bind.service, services, now, logger); err != nil {
				return err
			}
			adm.certs, adm.until = cs.PeerCertificates, until
			return nil
		},
	}, nil
}

// serverGossip runs the head exchange on an admitted session whose
// protocol asked for it (nfltr root-held-membership section 2): o takes the
// client's entries and CRL of issuers, then admit checks the client again
// before the session's first byte; its refusal is the session's.
func serverGossip(tc *tlsend.Conn, o Org, admit func() error) error {
	g, ok := o.(orggossip.Gossiper)
	if !ok || !strings.HasSuffix(tc.ConnectionState().NegotiatedProtocol, orggossip.GossipALPNSuffix) {
		return nil
	}
	_, err := orggossip.ExchangeHeads(tc, g, true, admit)
	return err
}

// holdAdmission is orggossip.Hold with why it cut: orgaudit.ReasonExpiry at
// until, ReasonRevoked at a change the check refuses.
func holdAdmission(until time.Time, changed <-chan struct{}, next func() <-chan struct{}, check func(now time.Time) (time.Time, error), cut func(reason string), done <-chan struct{}) {
	orggossip.Hold(until, changed, next, check, func(expired bool) {
		if expired {
			cut(orgaudit.ReasonExpiry)
			return
		}
		cut(orgaudit.ReasonRevoked)
	}, done, time.Now)
}

// revokedAbort ends a session whose client the organisation revoked,
// endedAbort one whose admission reached its own end (a grant's, a
// certificate's): the client is told which (nfnet's resetError).
var (
	revokedAbort = &link.Abort{Code: dataplane.AbortCode(relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED), Msg: "the organisation revoked this access"}
	endedAbort   = &link.Abort{Code: dataplane.AbortCode(relayv1.ErrorReason_ERROR_REASON_ACCESS_ENDED), Msg: "this access reached its end"}
)

// checkOrgTunnel is checkOrgService of Config's tunnel (TCPE2EEOrg needs
// TCPE2EEOnly, which needs TCPForwardAddr).
func checkOrgTunnel(cfg Config) error {
	e2ee := agentservices.E2EEDefault
	if cfg.TCPE2EEOnly {
		e2ee = agentservices.E2EEOn
	}
	return checkOrgService(Service{Name: "tcp tunnel", Kind: agentservices.TCP, E2EE: e2ee, Org: cfg.TCPE2EEOrg})
}

// checkOrgService: a tcp service with E2EE On is in organisation mode
// (Org), the only end-to-end encrypted tcp mode; Org is only that. Who may
// open it is the organisation's signed access rules (Org.CheckClient),
// never the service's own list.
func checkOrgService(s Service) error {
	switch {
	case s.Org == nil && s.NF1 == nil && s.Kind.Sessions() && s.E2EE == agentservices.E2EEOn:
		return fmt.Errorf("service %q: e2ee %q needs organisation mode (Org) or a capability address (NF1)", s.Name, agentservices.E2EEOn)
	case s.Org == nil:
		return nil
	case !s.Kind.Sessions() || s.E2EE != agentservices.E2EEOn:
		return fmt.Errorf("service %q: organisation mode needs a tcp or udp service with e2ee %q", s.Name, agentservices.E2EEOn)
	}
	return nil
}

// checkIdentity: Identity is an organisation-mode tcp service's.
func checkIdentity(s Service) error {
	switch {
	case s.Identity != IdentityOff && s.Identity != IdentityHTTP && s.Identity != IdentityProxyV2:
		return fmt.Errorf("service %q: identity %q (want %q or %q)", s.Name, s.Identity, IdentityHTTP, IdentityProxyV2)
	case s.Identity != IdentityOff && (s.Org == nil || s.Kind != agentservices.TCP):
		return fmt.Errorf("service %q: identity %q tells who called from the client's organisation certificate: it needs a tcp service in organisation mode", s.Name, s.Identity)
	}
	return nil
}

// serveE2EETCP serves an end-to-end encrypted session of a tcp service in
// organisation mode: TLS (orgServerConfig) on s, then, inside that TLS,
// the session framed as an nf1 session with direct paths is (link
// pathswitch on the TLS: relay spec/ConfirmedEnd.tla, spec/proverif
// direct_once.pv epoch 0), its bytes bridged to target, each side's end
// passed on as a half close (the path layer's END), and the session ended
// at its admission's end (holdAdmission): a cut is a reset to both ends.
// Every acknowledgement, end and reset of the session is sealed by a
// channel between the two machines, so the relay can neither write one
// nor drop one unseen: a stream that ends without them (the relay cut it)
// is a reset to the target, never its half close (see
// TestOrgSessionCutIsResetAtTarget); a target's reset is one to the client
// (Join calls the session's Reset, TestOrgSessionTargetResetIsResetAtClient).
// A refused client gets a TLS alert and the target is never dialled
// (dial runs once the handshake admitted the client: TestOrgRefusedSessionNeverDialsTarget).
//
// With Service.Direct on the session may move (direct_server.go): each
// later stream is a channel of its own, the direct QUIC connection or a
// fresh TLS per relayed re-attach (serveService). Without it (or for a
// client that never asks) the session is the same one with this one
// stream, whose end is the session's end.
//
// On a service with direct paths, a stream whose first byte is
// directControlMark is a control exchange (a group dial's first toward
// this agent), never a session: the target is not dialled.
func serveE2EETCP(s net.Conn, dial targetDial, p sessionPlan, logger *slog.Logger) {
	handshook := func() {}
	if p.direct != nil {
		first, peeked, err := peekFirst(s, e2eeHeaderTimeout)
		if err != nil {
			_ = s.Close()
			return
		}
		if first == directControlMark {
			p.direct.controlSession(s, p.org, p.services, p.bind, p.relay, logger, nil) // s: the mark read
			return
		}
		s = peeked
		// the session's OPEN on its direct path can come before it is
		// registered (TestDirectOpenBeforeTheAgentsHandshake): find waits
		handshook = p.direct.handshaking()
		defer handshook()
	}
	adm := orgAdmission{audit: true}
	unserved := func(reason string) { // an open record's session that carried no byte
		adm.close(orgaudit.End{Closed: time.Now(), Reason: reason, Path: PathRelayed})
	}
	changed := p.org.Changed() // before the check: a change after it is seen
	cfg, err := orgServerConfig(p.org, p.services, p.bind, &adm, logger)
	if err != nil {
		logger.Warn("e2ee tcp: this machine's certificate", "error", err)
		_ = s.Close()
		return
	}
	tc := tlsend.Server(s, cfg)
	_ = tc.SetDeadline(time.Now().Add(e2eeHeaderTimeout))
	if err := tc.Handshake(); err != nil {
		logger.Debug("e2ee tcp: handshake failed", "error", err)
		unserved(orgaudit.ReasonError)
		_ = s.Close()
		return
	}
	admit := func() error {
		u, err := p.org.CheckClient(adm.certs, p.services, time.Now())
		if err == nil {
			adm.until = u
		}
		return err
	}
	gerr := error(nil)
	if g, _, _ := vendorTaker(p.org); adm.vendor { // the client's organisation first, then its check and record
		gerr = orggossip.ServeVendor(tc, g, func() error {
			if err := admit(); err != nil {
				return err
			}
			return adm.open(p.org, adm.certs, p.bind.service, p.services, time.Now(), logger)
		})
	} else {
		gerr = serverGossip(tc, p.org, admit)
	}
	if err := gerr; err != nil {
		logger.Warn("e2ee tcp: organisation client refused after the head exchange", "error", err)
		if a, ok := p.org.(OrgAuditor); ok {
			a.AuditRefused(adm.certs, p.bind.service, err, time.Now())
		}
		unserved(orgaudit.ReasonRevoked)
		_ = tc.Close()
		return
	}
	_ = tc.SetDeadline(time.Time{})
	target := dial() // admitted and recorded: only now is the service reached
	if target == nil {
		unserved(orgaudit.ReasonError)
		return
	}
	// The head exchange ran on the TLS itself; from here the TLS carries
	// the path layer's frames and the session's bytes are pc's (its audit).
	c, pc := frameOrgSession(s, tc, target, p.direct, &directClient{org: p.org, certs: adm.certs, services: p.services})
	handshook()
	var reason atomic.Pointer[string] // why it ended, when not by either side
	var endAt time.Time               // when it ended, and its bytes then (stopped)
	var endIn, endOut int64
	stopped := func() { endAt = time.Now(); endIn, endOut = pc.Bytes() }
	defer func() {
		if endAt.IsZero() {
			stopped()
		}
		e := orgaudit.End{Closed: endAt, Reason: orgaudit.ReasonClosed, Path: c.Path()}
		e.In, e.Out = endIn, endOut
		if r := reason.Load(); r != nil {
			e.Reason = *r
		}
		adm.close(e)
	}()
	done, held := make(chan struct{}), make(chan struct{})
	unhold := sync.OnceFunc(func() { close(done) })
	defer unhold() // before the audit's end: the hold returns, and its reason is set
	go func() {
		defer close(held)
		holdAdmission(adm.until, changed, p.org.Changed,
			func(now time.Time) (time.Time, error) { return p.org.CheckClient(adm.certs, p.services, now) },
			func(why string) {
				reason.Store(&why)
				abort, flows := endedAbort, dgram.ReasonEnded
				if why == orgaudit.ReasonRevoked {
					abort, flows = revokedAbort, dgram.ReasonRevoked
				}
				reset := func() error { return pc.AbortWith(abort) }
				logger.Info("e2ee tcp: organisation admission ended, session cut")
				if endDatagrams(target, flows) {
					// its flows told why on the session, which then ends
					// cleanly; reset if the client holds it on.
					time.AfterFunc(directCutGrace, func() { _ = reset(); dropTarget(target) })
					return
				}
				_ = reset()
				dropTarget(target)
			}, done)
	}()
	sess, err := peerlink.Session(pc), error(nil)
	if p.ident != IdentityOff { // IdentityOff reads nothing of the caller
		sess, err = withIdentity(p.ident, pc, target, p.org, callerOf(p.org, adm.certs, p.bind.service))
	}
	if err != nil {
		logger.Warn("e2ee tcp: the caller's identity to the target", "error", err)
		why := orgaudit.ReasonError
		reason.Store(&why)
		_ = pc.Reset()
		dropTarget(target)
		return
	}
	_ = joinTarget(sess, pc, target)
	stopped()
	if reason.Load() == nil && !pc.PeerEnded() {
		// Not ended by the client: its program was interrupted, its
		// connection lost, or the relay cut it, perhaps on a revoke this
		// machine has not taken yet (a session from another relay account:
		// the relay ends it on the organisation's new status).
		changed := p.org.Changed()
		unhold()
		<-held // from here a refusal is judged by its time
		if reason.Load() == nil {
			why := cutReason(endAt, changed, p.org.Changed, func(now time.Time) error { _, err := p.org.CheckClient(adm.certs, p.services, now); return err })
			reason.Store(&why)
		}
	}
}

// cutReason is why a session ended at end without its client's end, as
// far as this machine learns it within cutSettle: orgaudit.ReasonRevoked
// when check refuses the client by a revocation signed by end, else
// orgaudit.ReasonCut. One signed later did not end it, and a refusal with
// no time may have come later: neither is given as the reason
// (CrossGrant.tla CutKnown, mutant cut-by-later-revoke). changed is the
// change after the last check, next the one after that.
func cutReason(end time.Time, changed <-chan struct{}, next func() <-chan struct{}, check func(now time.Time) error) string {
	settled := time.NewTimer(cutSettle)
	defer settled.Stop()
	for {
		var r interface{ RevokedBy() time.Time } // orgid.RevokedError
		if errors.As(check(time.Now()), &r) && !r.RevokedBy().After(end) {
			return orgaudit.ReasonRevoked
		}
		select {
		case <-changed:
			changed = next()
		case <-settled.C:
			return orgaudit.ReasonCut
		}
	}
}

// frameOrgSession frames an admitted organisation session inside its TLS
// tc (s the relayed stream under it): link pathswitch on tc, the session's
// bytes on the returned conn. With d (the service takes direct paths) it
// is registered to move by its TLS exporter's tokens, as an nf1 session
// (serveNF1Session); client, whom it was admitted for, then has its direct
// path on that admission (directServer.admits). Without, it never moves:
// its one stream's end is its end at once, not a detach bound's wait for a
// re-attach that has nowhere to arrive.
func frameOrgSession(s net.Conn, tc *tlsend.Conn, target net.Conn, d *directServer, client *directClient) (*pathswitch.Conn, *psConn) {
	cfg := pathswitch.Config{Linger: psLinger, Window: tcpDataWindow, MaxWindow: directMaxWindow}
	relayed := pathStream{Conn: tc, end: &streamEnd{}}
	if tellsInstance(tc.ConnectionState()) {
		relayed.first = d.tellInstance()
		defer relayed.first.send(tc) //nolint:errcheck // a stream that ended meanwhile: the session's end, or its fallback
	}
	if d == nil {
		c := pathswitch.Server(relayed, PathRelayed, cfg)
		pc := newPSConn(c, s)
		endsWithItsStream(relayed, pc)
		return c, pc
	}
	cfg.Detach = d.detach
	c := pathswitch.Server(relayed, PathRelayed, cfg)
	pc := newPSConn(c, s)
	if key, err := sessionKey(tc.ConnectionState()); err == nil {
		setDirect(target, d.registerSession(&directSession{c: c, key: key, client: client}))
	}
	return c, pc
}

// endsWithItsStream makes any end of relayed, pc's one stream, the
// session's, a clean one too (the client's TLS closed with no END: the
// session's end is its END, never the stream's): clean at this end
// already, it ends clean (pathswitch Abort), else reset. The path layer
// reads relayed before this is called: an end it read by then counts
// (streamEnd.set, TestFixedSessionEndsWithAStreamCutAtItsStart).
func endsWithItsStream(relayed pathStream, pc *psConn) {
	relayed.end.set(func(error) { pc.lose() })
}

// serveNF1 serves a session of a service under a capability address: the
// listener's rendezvous answer, pinned TLS and proof on s (nf1.Listener),
// then the plaintext bridged to the target dial reaches. A refused
// client's target is never dialled.
func serveNF1(ctx context.Context, s net.Conn, dial targetDial, p sessionPlan, logger *slog.Logger) {
	hctx, cancel := context.WithTimeout(ctx, e2eeHeaderTimeout)
	w, bind := tlsend.Wrap(s) // a target's reset reaches the client as one (TestNF1TargetResetIsResetAtClient)
	tc, err := p.nf1.Accept(hctx, w)
	cancel()
	if err != nil {
		logger.Debug("nf1: session refused", "error", err)
		return
	}
	target := dial()
	if target == nil {
		return
	}
	setLeg(target, p, nil, func() { abortSession(s, leftLegAbort) })
	_ = joinTarget(bind(tc.(*tls.Conn)), ackerOf(s), target) // Admit's
}

// cutSettle bounds how long the end of a session cut in transit waits for
// the change that may have caused the cut (serveE2EETCP): the relay pushes
// an organisation's new status to its machines as it takes it, and they
// learn it within 30 s (nfltr access approvers prints that bound).
var cutSettle = 30 * time.Second
