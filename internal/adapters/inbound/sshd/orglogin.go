// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sshd

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	proxyproto "github.com/pires/go-proxyproto"
	"golang.org/x/crypto/ssh"

	"github.com/nfltr/nfltr/relay/client/orggossip"
)

// Caller is who opened a session, as the agent that admitted it wrote it
// ahead of the session's bytes: the names of the organisation certificate
// its TLS verified, never anything the peer sent.
type Caller struct {
	Machine string
	Person  string // "" for a machine enrolled for no person
	Groups  []string
	Service string // the service the session was opened to
	// Foreign: the caller is of another organisation, let in by a grant.
	// Its names are that organisation's choice and may be a member's, so
	// no rule logs it in: only a key of authorized_keys does.
	Foreign bool
}

// OrgLogin logs a caller in with no SSH key, by the organisation's rules
// (Config.OrgLogin). Every connection given to ServeConn then starts with
// the agent's hand-off of its caller, a PROXY protocol v2 header (command
// LOCAL, no addresses, the caller in TLVs: relay client agent
// IdentityProxyV2), which the server reads before any SSH byte. The
// hand-off is the only source of the caller: a connection without one, or
// with one the server cannot read, or for another service, is closed
// unserved, key or no key (the relay server's GroupMirror spec
// ShellAdmits; mutant shell-absent-identity).
//
// The caller is logged in by SSH's "none" method when Check admits it, and
// by a key of authorized_keys as before when it does not: each is enough.
// The shell is the serving process's user's either way: the caller selects
// no account.
type OrgLogin struct {
	// Service is the service this server is: a hand-off naming another is
	// refused.
	Service string
	// Check admits c to a shell at now, until until: an access rule that
	// names c, this machine and Service themselves (relay client orgid
	// AdmitShell). Its error is why not.
	Check func(c Caller, now time.Time) (until time.Time, err error)
	// Changed is closed at the next change of what Check checks against;
	// a shell Check admitted is checked again then and at until, and ends
	// when Check refuses it: its connection closed, its processes and what they started killed.
	Changed func() <-chan struct{}
	// Denied, when set, is what c is told when it got no shell by any
	// method: its next step. A plain ssh has nobody else to tell it.
	Denied func(c Caller) string
}

// The TLV types of the hand-off (relay client agent TLVMachine, TLVPerson,
// TLVGroups, TLVService, TLVForeign; in the range the PROXY protocol
// leaves to applications).
const (
	tlvMachine = 0xE0
	tlvPerson  = 0xE1
	tlvGroups  = 0xE2
	tlvService = 0xE3
	tlvForeign = 0xE4
)

// handoffTimeout bounds the wait for the hand-off: the agent writes it
// before it joins the session, so it is there at once.
const handoffTimeout = 10 * time.Second

// errNoHandoff: the connection did not start with the agent's hand-off.
var errNoHandoff = errors.New("the session did not start with the agent's hand-off of its caller")

// errForeign: no rule names another organisation's caller.
var errForeign = errors.New("another organisation's machine gets a shell by an SSH key only, never by an access rule")

// readCaller reads the hand-off c starts with and returns its caller and
// the connection after it. Anything but one PROXY v2 header, command
// LOCAL, no addresses, each of the five TLVs at most once and no other,
// a machine and the service named service, is an error.
func readCaller(c net.Conn, service string) (Caller, net.Conn, error) {
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(handoffTimeout))
	h, err := proxyproto.Read(br)
	_ = c.SetReadDeadline(time.Time{})
	switch {
	case errors.Is(err, proxyproto.ErrNoProxyProtocol):
		return Caller{}, nil, errNoHandoff
	case err != nil:
		return Caller{}, nil, fmt.Errorf("the hand-off of the session's caller: %w", err)
	case h.Version != 2 || h.Command != proxyproto.LOCAL || h.TransportProtocol != proxyproto.UNSPEC:
		return Caller{}, nil, errors.New("the hand-off of the session's caller is not a PROXY v2 LOCAL header without addresses")
	}
	tlvs, err := h.TLVs()
	if err != nil {
		return Caller{}, nil, fmt.Errorf("the hand-off of the session's caller: %w", err)
	}
	var who Caller
	seen := map[proxyproto.PP2Type]bool{}
	for _, t := range tlvs {
		v := string(t.Value)
		if seen[t.Type] || v == "" || !utf8.ValidString(v) || strings.ContainsAny(v, "\x00\r\n") {
			return Caller{}, nil, fmt.Errorf("the hand-off of the session's caller: field %#x twice, empty or not a name", byte(t.Type))
		}
		seen[t.Type] = true
		switch t.Type {
		case tlvMachine:
			who.Machine = v
		case tlvPerson:
			who.Person = v
		case tlvGroups:
			who.Groups = strings.Split(v, ",")
		case tlvService:
			who.Service = v
		case tlvForeign:
			if v != "1" {
				return Caller{}, nil, errors.New("the hand-off of the session's caller: another organisation's mark is not 1")
			}
			who.Foreign = true
		default:
			return Caller{}, nil, fmt.Errorf("the hand-off of the session's caller: unknown field %#x", byte(t.Type))
		}
	}
	switch {
	case who.Machine == "":
		return Caller{}, nil, errors.New("the hand-off of the session's caller names no machine")
	case who.Service != service:
		return Caller{}, nil, fmt.Errorf("the hand-off is of a session to service %q, not this server's %q", who.Service, service)
	}
	return who, &handedConn{Conn: c, r: br}, nil
}

// handedConn is a connection after its hand-off: its reads are the bytes
// that followed it.
type handedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *handedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// orgLoginKey is the ssh.Permissions.ExtraData key of a login OrgLogin
// admitted: its value the time.Time the admission lapses.
type orgLoginKey struct{}

// noneAuth is the "none" method's decision for caller: logged in when
// OrgLogin.Check admits it, else refused (the client goes on to its keys).
// Check is never asked of another organisation's caller: a rule naming
// laptop names this organisation's (GroupMirror mutant shell-foreign-name).
func (s *Server) noneAuth(caller Caller) func(ssh.ConnMetadata) (*ssh.Permissions, error) {
	return func(ssh.ConnMetadata) (*ssh.Permissions, error) {
		if caller.Foreign {
			s.logger.Info("ssh: no login without a key: the caller is another organisation's, let in by a grant", "machine", caller.Machine, "person", caller.Person)
			return nil, errForeign
		}
		until, err := s.cfg.OrgLogin.Check(caller, time.Now())
		if err != nil {
			s.logger.Info("ssh: no login without a key", "machine", caller.Machine, "person", caller.Person, "why", err)
			return nil, err
		}
		return &ssh.Permissions{ExtraData: map[any]any{orgLoginKey{}: until}}, nil
	}
}

// errNoShell: every method refused the caller.
var errNoShell = errors.New("no rule and no key gave a shell")

// deniedAuth is the "keyboard-interactive" method, which admits nobody and
// asks nothing: OpenSSH tries it once publickey gave no login, with or
// without a key to offer, so its refusal is where a caller that got no
// shell (and no other) reads OrgLogin.Denied, as an SSH banner.
func (s *Server) deniedAuth(caller Caller) func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	return func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		return nil, &ssh.BannerError{Err: errNoShell, Message: s.cfg.OrgLogin.Denied(caller) + "\n"}
	}
}

// holdLogin ends a login OrgLogin admitted at its admission's end: cut is
// called at until, or at a change after which Check refuses caller; a
// change Check still admits moves until. changed was taken before the
// check that admitted the login, so no change between the two is missed.
// It returns when done is closed or after cut.
func (s *Server) holdLogin(caller Caller, until time.Time, changed <-chan struct{}, cut func(why error), done <-chan struct{}) {
	t := time.NewTimer(orggossip.Nap(until, time.Now())) // Check is asked again at each: a machine that slept past until ends it then
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		case <-changed:
			changed = s.cfg.OrgLogin.Changed()
		}
		u, err := s.cfg.OrgLogin.Check(caller, time.Now())
		if err != nil {
			cut(err)
			return
		}
		t.Reset(orggossip.Nap(u, time.Now()))
	}
}

// procs are the processes of one connection's sessions, for the end of a
// login OrgLogin admitted: kill ends each (and each later one).
type procs struct {
	mu     sync.Mutex
	live   map[*os.Process]func()
	killed bool
}

// add lists p, whose terminal hangup closes (nil: none), until the
// returned done is called.
func (ps *procs) add(p *os.Process, hangup func()) (done func()) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.killed {
		end(p, hangup)
		return func() {}
	}
	if ps.live == nil {
		ps.live = map[*os.Process]func(){}
	}
	ps.live[p] = hangup
	return func() {
		ps.mu.Lock()
		delete(ps.live, p)
		ps.mu.Unlock()
	}
}

func (ps *procs) kill() {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.killed = true
	for p, hangup := range ps.live {
		end(p, hangup)
	}
}

// signal sends sig to p's process group while p is listed.
func (ps *procs) signal(p *os.Process, sig ssh.Signal) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if _, ok := ps.live[p]; ok {
		signalGroup(p, sig)
	}
}

// end hangs up p's terminal (its session's processes get SIGHUP) and
// kills p's process group: this server ended the login, so what p started
// ends with it. A client that goes away by itself only hangs up its
// terminal: a command with no terminal then runs on, as under OpenSSH, and
// a process that left the group (setsid) outlives both.
func end(p *os.Process, hangup func()) {
	if hangup != nil {
		hangup()
	}
	killGroup(p)
}
