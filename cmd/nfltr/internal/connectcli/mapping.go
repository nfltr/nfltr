// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/localendpoint"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/metrics"
	relayagent "github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// Mapping is one connect: entry of nfltr up: a local endpoint whose every
// connection is one session to the remote service. The endpoint stays up
// for the life of the process; an open is held while the agent is offline
// (by the SDK, up to OpenTimeout); a connection whose session cannot open is
// then closed (TCP: reset) with an error event, so the application's own
// retry policy runs.
type Mapping struct {
	Name, Listen string
	Target       transportcli.Dest
	// Names resolves Target's name at each open (nil: Target is fixed, an
	// nf1 address).
	Names *transportcli.Names
	// Config is the relay and credential the mapping's sessions open with
	// (transportcli.DialConfig); its Org is organisation mode, this
	// machine's own (an enrolled machine, without plain: true): TLS with the
	// organisation's machine Target names; nil is plain. An nf1 target needs
	// none of it but the relay's TLS.
	Config      nfnet.Config
	OpenTimeout time.Duration
	Events      *Events
	// NoInspect turns the HTTP/2 inspection (inspect.go) off: inspect:
	// false for the mapping or the file.
	NoInspect bool
	// Direct asks for direct paths for the mapping's sessions (direct: on
	// the mapping; transportcli org_direct.go).
	Direct relayagent.DirectMode
	// UDP is a udp: listen's options (NewUDP); nil for a stream listen.
	UDP *UDP

	udp      *udpMapping // a udp: listen's state, once bound
	dmu      sync.Mutex
	dialer   *nfnet.Dialer // nil until a session or CheckRelay needs it, and again after idleClose
	users    int           // sessions (and CheckRelay) on dialer
	idle     *time.Timer   // closes dialer once it has had no user for idleClose
	idleFor  time.Duration // a test's idleClose (0: idleClose)
	hints    *hints
	ln       net.Listener
	mu       sync.Mutex
	state    string // degraded until a session opens; ready; failed once the endpoint is gone
	active   map[*nfnet.Conn]struct{}
	drained  bool // past the drain deadline: a session that opens now is closed
	opened   int64
	failed   int64
	lastErr  *LastError
	sessions sync.WaitGroup
	// instances are the machines a group dial's recent sessions used
	// (at most maxInstances, the least recently used dropped first).
	instances map[string]*InstanceUse
}

// maxInstances bounds a mapping's recent instances in /status.
const maxInstances = 16

// InstanceUse is one machine a group dial mapping's sessions used: the
// certificate's machine name, its sessions and the last one's open.
type InstanceUse struct {
	Machine  string `json:"machine"`
	Sessions int64  `json:"sessions"`
	LastOpen string `json:"last_open"`
	last     time.Time
}

// LastError is a mapping's last failure.
type LastError struct {
	Code    string `json:"code"`
	Reason  string `json:"reason,omitempty"` // the refusal's ErrorReason, or a reset's: drain_deadline, session_forgotten, holder_gone
	Message string `json:"message"`
	Time    string `json:"time"`
}

// MappingStatus is a mapping's row of /status.
type MappingStatus struct {
	Name        string     `json:"name"`
	Direction   string     `json:"direction"`
	Target      string     `json:"target"`
	Listen      string     `json:"listen"`
	State       string     `json:"state"`
	E2EE        bool       `json:"e2ee"`
	Sessions    int        `json:"sessions"`
	OpenedTotal int64      `json:"opened_total"`
	FailedTotal int64      `json:"failed_total"`
	LastError   *LastError `json:"last_error"`
	// Paths are its open sessions by path (direct, relayed) when it asks
	// for direct paths.
	Paths map[string]int `json:"paths,omitempty"`
	// Instances are, for a group dial (<group>/<service>), the machines
	// its recent sessions used, the most recent first: the relay picks
	// one per session.
	Instances []InstanceUse `json:"instances,omitempty"`
	// Inspect is what the sidecar reads of the application's sessions:
	// h2c (plaintext HTTP/2, hints below), opaque (its own TLS or another
	// protocol: no hints), off (inspect: false); absent before a session.
	Inspect string `json:"inspect,omitempty"`
	// Datagrams are a udp: listen's flows, datagrams and drops (its one
	// session is its association).
	Datagrams *DatagramStatus `json:"datagrams,omitempty"`
	GRPC      *GRPCCounts     `json:"grpc,omitempty"`
	Hints     []Hint          `json:"hints"`
}

// dial is the mapping's Dialer, made at its first use after none (its
// path events are the mapping's). A udp: listen's stays for its life; a
// stream listen's is held by acquire.
func (m *Mapping) dial() (*nfnet.Dialer, error) {
	m.dmu.Lock()
	defer m.dmu.Unlock()
	return m.dialLocked()
}

func (m *Mapping) dialLocked() (*nfnet.Dialer, error) {
	if m.dialer != nil {
		return m.dialer, nil
	}
	cfg := m.Config
	cfg.Events = func(e nfnet.Event) {
		if e.Kind != "path" {
			return
		}
		metrics.RecordDirectPath(e.Path, e.Reason, e.NAT)
		if m.udp != nil { // its one session: the association's path
			m.udp.path.Store(&e.Path)
		}
		ev := pathEvent(m.target(), e)
		ev.Mapping = m.Name
		m.Events.Emit(ev)
	}
	d, err := nfnet.NewDialer(cfg)
	if err != nil {
		return nil, err
	}
	m.dialer = d
	return d, nil
}

// idleClose is how long a stream mapping keeps its Dialer (its relay data
// connections, direct paths and their heartbeats) after its last session
// ends: an idle forward holds no connection, and the next session dials
// again (guard TestIdleMappingHoldsNoRelayConnection).
const idleClose = 30 * time.Second

// acquire is the Dialer for one session (or CheckRelay); release, once it
// ends, lets the Dialer close after idleClose without another.
func (m *Mapping) acquire() (d *nfnet.Dialer, release func(), err error) {
	m.dmu.Lock()
	defer m.dmu.Unlock()
	if d, err = m.dialLocked(); err != nil {
		return nil, nil, err
	}
	m.users++
	if m.idle != nil {
		m.idle.Stop()
		m.idle = nil
	}
	var once sync.Once
	return d, func() { once.Do(func() { m.releaseDialer(d) }) }, nil
}

func (m *Mapping) releaseDialer(d *nfnet.Dialer) {
	m.dmu.Lock()
	defer m.dmu.Unlock()
	if m.users--; m.users > 0 || m.dialer != d {
		return
	}
	after := cmp.Or(m.idleFor, idleClose)
	var t *time.Timer
	t = time.AfterFunc(after, func() {
		m.dmu.Lock()
		if m.idle != t || m.users > 0 { // a session came meanwhile
			m.dmu.Unlock()
			return
		}
		m.idle, m.dialer = nil, nil
		m.dmu.Unlock()
		_ = d.Close() // no Conn rides it
	})
	m.idle = t
}

// CheckRelay asks the relay (within OpenTimeout) for its end-to-end
// encryption policy before the mapping starts: a refused key, or a mapping
// whose mode the policy refuses, is an error, never a silent downgrade; an
// unreachable relay is not (the mapping is degraded until a session opens).
func (m *Mapping) CheckRelay(ctx context.Context) error {
	d, release, err := m.acquire()
	if err != nil {
		return fmt.Errorf("connect mapping %s: %w", m.Name, err)
	}
	defer release()
	if m.Target.IsAddress() {
		return nil // no account: the address's relay answers each open
	}
	ctx, cancel := context.WithTimeout(ctx, m.OpenTimeout)
	defer cancel()
	policy, err := d.E2EEPolicy(ctx)
	if err != nil {
		if nfnet.CodeOf(err) == nfnet.CodeAuth {
			return fmt.Errorf("connect mapping %s: %w", m.Name, err)
		}
		return nil
	}
	switch {
	case policy == "require" && m.Config.Org == nil:
		return fmt.Errorf("connect mapping %s: the relay requires end-to-end encrypted TCP sessions (tcp.e2ee_policy=require): open it from a machine enrolled in the organisation (nfltr join), without plain: true", m.Name)
	case policy == "forbid" && m.Config.Org != nil:
		return fmt.Errorf("connect mapping %s: the relay forbids end-to-end encrypted TCP sessions (tcp.e2ee_policy=forbid): set plain: true", m.Name)
	}
	return nil
}

// Bind opens the local endpoint.
func (m *Mapping) Bind() error {
	if m.UDP != nil {
		return m.bindUDP()
	}
	ln, err := localendpoint.Listen(m.Listen)
	if err != nil {
		return err
	}
	m.BindListener(ln)
	return nil
}

// BindListener takes ln, already bound, as the mapping's endpoint (a
// local name's listener, localnames), as Bind does its own.
func (m *Mapping) BindListener(ln net.Listener) {
	m.mu.Lock() // /status may already be served
	if _, p, _ := net.SplitHostPort(m.Listen); p == "0" {
		m.Listen = ln.Addr().String() // the kernel's pick, as a udp mapping reports its own
	}
	m.ln = ln
	m.state = "degraded"
	m.active = map[*nfnet.Conn]struct{}{}
	m.hints = newHints(m.Name)
	m.mu.Unlock()
	m.Events.Emit(Event{Event: "listening", Mapping: m.Name, Target: m.target(), Listen: m.Listen})
}

// target is the mapping's target as the file wrote it (an nf1 address
// redacted). allow:wrapper
func (m *Mapping) target() string { return m.Target.String() }

// e2eeOn is whether the mapping's sessions are end to end encrypted.
func (m *Mapping) e2eeOn() bool { return m.Config.Org != nil || m.Target.IsAddress() }

// Serve accepts connections until ctx ends, then stops accepting, lets the
// open sessions run for drain and closes the rest. It returns an error
// when the endpoint fails by itself (closed); any other accept error
// (EMFILE, ...) is retried after a backoff, as net/http does. A udp:
// listen serves datagrams instead (serveUDP: no drain, its error an
// *nfnet.Error when no open can succeed).
func (m *Mapping) Serve(ctx context.Context, drain time.Duration) error {
	if m.UDP != nil { // its association is held for its life, so is the organisation follower: until every other defer has run
		defer transportcli.FollowOrg(ctx, m.Config.Org)()
	}
	defer func() { // after the drain: the sessions still open are reset
		m.dmu.Lock()
		d := m.dialer
		if m.idle != nil {
			m.idle.Stop()
		}
		m.dialer, m.idle = nil, nil
		m.dmu.Unlock()
		if d != nil {
			_ = d.Close()
		}
	}()
	if m.UDP != nil {
		return m.serveUDP(ctx)
	}
	stop := context.AfterFunc(ctx, func() { _ = m.ln.Close() })
	defer stop()
	var delay time.Duration
	for {
		c, err := m.ln.Accept()
		if err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			select {
			case <-ctx.Done():
			case <-time.After(delay):
			}
			continue
		}
		delay = 0
		if err != nil {
			if ctx.Err() == nil {
				m.setState("failed")
				m.record(&nfnet.Error{Code: nfnet.CodeUsage, Message: "endpoint failed: " + err.Error()})
				_ = m.ln.Close()
			}
			m.drain(drain)
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		m.sessions.Go(func() {
			m.serveConn(ctx, c)
		})
	}
}

// drain waits up to d for the sessions, then resets those still open
// (a Close would wait for each peer's end).
func (m *Mapping) drain(d time.Duration) {
	done := make(chan struct{})
	go func() { m.sessions.Wait(); close(done) }()
	select {
	case <-done:
		return
	case <-time.After(d):
	}
	m.mu.Lock()
	m.drained = true
	for s := range m.active {
		_ = s.Reset()
	}
	m.mu.Unlock()
	<-done
}

func (m *Mapping) serveConn(ctx context.Context, c net.Conn) {
	accepted := time.Now()
	// The organisation follower (the CRL push) runs while a session does:
	// an idle mapping follows nothing (guard TestOrgFollowerRefreshesAfterAnIdleGap).
	defer transportcli.FollowOrgFresh(ctx, m.Config.Org)()
	s, release, err := m.open(ctx)
	if err != nil {
		oe, ok := errors.AsType[*nfnet.Error](err)
		if !ok {
			oe = &nfnet.Error{Code: nfnet.CodeUnreachable, Message: err.Error(), Err: err}
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0) // a reset: the client sees the failure at once
		}
		if ctx.Err() != nil {
			_ = c.Close()
			return // shutting down: not the remote's failure
		}
		m.record(oe) // in /status before the application sees the reset
		_ = c.Close()
		ev := errorEventIn(customerOf(m.Target, m.Config.Org), m.target(), oe, nfnet.CodeUnreachable)
		ev.Mapping = m.Name
		m.Events.Emit(ev)
		return
	}
	defer release() // after the session's close
	id := s.Info().Session
	m.mu.Lock()
	if m.drained {
		m.mu.Unlock()
		_ = s.Close()
		_ = c.Close()
		return
	}
	m.active[s] = struct{}{}
	m.opened++
	m.usedLocked(s.Info().Instance, time.Now())
	m.state = "ready"
	m.mu.Unlock()
	ms := metrics.RecordConnectOpened(m.Name, m.e2eeOn(), time.Since(accepted))
	m.Events.Emit(Event{Event: "open", Mapping: m.Name, Target: m.target(), Session: id, Path: s.Info().Path, E2EE: new(m.e2eeOn())})

	var in io.Reader = c
	var out io.Writer = c
	var hc *h2conn
	if !m.NoInspect {
		hc = m.hints.open(time.Now())
		in, out = hc.reader(c), hc.writer(c)
	}
	in, out = meteredReader{in, ms}, meteredWriter{out, ms}
	sent, received, perr := Pump(s, in, out, func() {
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	})
	_ = s.Close()
	if hc != nil {
		hc.close(time.Now())
	}
	m.mu.Lock()
	delete(m.active, s)
	m.mu.Unlock()
	oe, failed := perr.(*nfnet.Error)
	if failed = failed && ctx.Err() == nil; failed {
		m.record(oe) // in /status before the application sees its connection end
	}
	if tc, ok := c.(*net.TCPConn); ok && perr != nil {
		_ = tc.SetLinger(0) // the session was reset: so is the application's connection (guard TestRelayDrain)
	}
	_ = c.Close()
	metrics.RecordConnectClosed(m.Name)
	if failed {
		ev := errorEventIn(customerOf(m.Target, m.Config.Org), m.target(), oe, nfnet.CodeReset)
		ev.Mapping, ev.Session = m.Name, id
		m.Events.Emit(ev)
	}
	m.Events.Emit(Event{Event: "close", Mapping: m.Name, Session: id, BytesIn: &received, BytesOut: &sent})
}

// open opens one session within OpenTimeout (the SDK holds it while the
// agent is offline).
// The Conn holds the mapping's Dialer until release (acquire).
func (m *Mapping) open(ctx context.Context) (*nfnet.Conn, func(), error) {
	d, release, err := m.acquire()
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, m.OpenTimeout)
	defer cancel()
	t, err := m.resolve(ctx)
	if err != nil {
		release()
		return nil, nil, err
	}
	c, err := d.DialTarget(ctx, t, nfnet.DialOptions{Direct: m.Direct})
	if err != nil {
		release()
		return nil, nil, err
	}
	return c, release, nil
}

// resolve is the target this open dials (transportcli.Names).
func (m *Mapping) resolve(ctx context.Context) (nfnet.Target, error) {
	if m.Names == nil {
		return *m.Target.Fixed, nil
	}
	return m.Names.Target(ctx, m.Target)
}

// usedLocked counts a group dial's session against the machine serving
// it, instance (a machine dial's is "").
func (m *Mapping) usedLocked(instance string, now time.Time) {
	if instance == "" {
		return
	}
	if m.instances == nil {
		m.instances = map[string]*InstanceUse{}
	}
	u := m.instances[instance]
	if u == nil {
		if len(m.instances) == maxInstances {
			oldest := slices.MinFunc(slices.Collect(maps.Values(m.instances)), func(a, b *InstanceUse) int { return a.last.Compare(b.last) })
			delete(m.instances, oldest.Machine)
		}
		u = &InstanceUse{Machine: instance}
		m.instances[u.Machine] = u
	}
	u.Sessions++
	u.last, u.LastOpen = now, now.UTC().Format(time.RFC3339)
}

func (m *Mapping) record(oe *nfnet.Error) {
	metrics.RecordConnectFailed(m.Name, oe.Code.String(), oe.Reason)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failed++
	m.lastErr = &LastError{Code: oe.Code.String(), Reason: oe.Reason, Message: explain(oe), Time: time.Now().UTC().Format(time.RFC3339)}
	if m.state == "ready" && len(m.active) == 0 {
		m.state = "degraded"
	}
}

func (m *Mapping) setState(s string) {
	m.mu.Lock()
	m.state = s
	m.mu.Unlock()
}

// Status is the mapping's /status row. "e2ee" is true in organisation
// mode: every session it opened is TLS with the organisation's machine
// the target names (another failed, e2ee_pin_mismatch); false: the
// sessions' bytes are TLS to the relay only.
func (m *Mapping) Status() MappingStatus {
	st := MappingStatus{Inspect: "off", Hints: []Hint{}, Datagrams: m.datagramStatus()}
	m.mu.Lock()
	h := m.hints
	m.mu.Unlock()
	if !m.NoInspect && h != nil {
		st.Inspect, st.GRPC, st.Hints = h.status(time.Now())
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st.Name, st.Direction, st.Target, st.Listen = m.Name, "connect", m.target(), m.Listen
	st.State, st.E2EE, st.Sessions = m.state, m.e2eeOn(), len(m.active)
	if m.Direct != relayagent.DirectOff {
		st.Paths = map[string]int{relayagent.PathDirect: 0, relayagent.PathPunched: 0, relayagent.PathRelayed: 0}
		for s := range m.active {
			st.Paths[s.Info().Path]++
		}
		if ds, ok := m.directStats(); ok {
			metrics.SyncDirect(m, metrics.DirectCounts{DirectSent: ds.DirectSent, DirectReceived: ds.DirectReceived, PunchedSent: ds.PunchedSent, PunchedReceived: ds.PunchedReceived,
				RelayedSent: ds.RelayedSent, RelayedReceived: ds.RelayedReceived, Sessions: ds.Sessions})
		}
	}
	st.OpenedTotal, st.FailedTotal, st.LastError = m.opened, m.failed, m.lastErr
	if m.udp != nil {
		st.Sessions = 0
		if m.udp.cur != nil {
			st.Sessions = 1
		}
	}
	for _, u := range m.instances {
		st.Instances = append(st.Instances, *u)
	}
	slices.SortFunc(st.Instances, func(a, b InstanceUse) int {
		return cmp.Or(b.last.Compare(a.last), strings.Compare(a.Machine, b.Machine))
	})
	return st
}

// directStats are the mapping's direct-path counts; ok false before a
// session asked.
// (since its Dialer was made: an idle mapping's closes, idleClose).
func (m *Mapping) directStats() (relayagent.DirectStats, bool) {
	m.dmu.Lock()
	d := m.dialer
	m.dmu.Unlock()
	if d == nil {
		return relayagent.DirectStats{}, false
	}
	return d.DirectStats()
}

// meteredReader counts the application's bytes to the remote as they are
// read (nfltr_connect_bytes_total, direction out).
type meteredReader struct {
	r  io.Reader
	ms *metrics.ConnectSession
}

func (r meteredReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.ms.Out(n)
	return n, err
}

// meteredWriter counts the remote's bytes to the application as they are
// written (direction in, and the first-byte time).
type meteredWriter struct {
	w  io.Writer
	ms *metrics.ConnectSession
}

func (w meteredWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	w.ms.In(n)
	return n, err
}
