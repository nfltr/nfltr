// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/localendpoint"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/metrics"
	relayagent "github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/dgram"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// A udp: listen: one datagram
// socket, one association to the target's udp service at a time (the
// mapping's one session, opened at the start and again when one ended),
// one flow per source address inside it (relay client/dgram Forwarder:
// source admission, the amplification budget, drops never waits).

// UDP is a udp: listen's options.
type UDP struct {
	// Allow admits sources (allow_sources); nil admits every source, which
	// only a loopback listen may (NewUDP).
	Allow []netip.Prefix
	// Ratio and Burst are each source's reply budget per 10 s (a
	// non-loopback listen's: 10x plus 64 KiB; 0: none).
	Ratio, Burst int
	// Flows are the association's client bounds and timers.
	Flows dgram.Config
}

// Non-loopback budget defaults.
const (
	udpRatio = 10
	udpBurst = 64 << 10
)

// NewUDP checks a udp: listen's keys: a non-loopback listen needs
// allow_sources (a listener open to every source is a reflector) and gets
// the reply budget.
func NewUDP(listen string, u transportcli.UDPListen) (*UDP, error) {
	o := &UDP{Flows: dgram.Config{MaxFlows: u.MaxFlows, QueueLen: u.Queue, Idle: u.Idle, MaxDatagram: u.MaxDatagram}}
	switch {
	case u.MaxFlows < 0 || u.Queue < 0 || u.Idle < 0:
		return nil, errors.New("udp_max_flows, udp_queue and udp_idle take values >= 0")
	case u.MaxDatagram < 0 || u.MaxDatagram > dgram.MaxDatagram:
		return nil, fmt.Errorf("max_datagram: 0 to %d bytes", dgram.MaxDatagram)
	}
	for s := range strings.SplitSeq(u.AllowSources, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("allow_sources %q: want CIDRs (10.0.0.0/8) or addresses", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		o.Allow = append(o.Allow, p.Masked())
	}
	if !localendpoint.Loopback(listen) {
		if o.Allow == nil {
			return nil, fmt.Errorf("listen %s is not loopback: give allow_sources (--allow-sources), the source addresses it answers; a listener open to any source reflects its replies to spoofed ones", listen)
		}
		o.Ratio, o.Burst = udpRatio, udpBurst
	}
	return o, nil
}

func (o *UDP) admits(a netip.Addr) bool {
	for _, p := range o.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// udpMapping is a udp: listen's running state.
type udpMapping struct {
	pc *net.UDPConn
	fw *dgram.Forwarder // m.mu
	ms *metrics.ConnectDatagrams

	spare *dgram.Client // the start's association, for the first flow

	cur     *dgram.Client // the association now (m.mu)
	base    dgram.Stats   // the ended associations' counts (m.mu)
	fatal   error         // a failure no retry fixes: the mapping ends (m.mu)
	writeTL atomic.Uint64 // replies the kernel refused as too large
	out, in atomic.Uint64 // datagrams each way at the listener
	bout    atomic.Int64  // bytes to the remote
	bin     atomic.Int64  // bytes from it

	path atomic.Pointer[string] // the association's path now: its last path event (direct: asked)
}

// DatagramStatus is a udp: mapping's datagram counts in /status.
type DatagramStatus struct {
	Flows        int            `json:"flows"`
	FlowsTotal   uint64         `json:"flows_total"`
	FlowsRefused uint64         `json:"flows_refused"`
	Paths        map[string]int `json:"paths"`
	DatagramsOut uint64         `json:"datagrams_out"`
	DatagramsIn  uint64         `json:"datagrams_in"`
	BytesOut     int64          `json:"bytes_out"`
	BytesIn      int64          `json:"bytes_in"`
	// Direct counts the datagrams sent on the direct path, Spills those
	// too large for one packet there that went on the stream instead.
	Direct uint64            `json:"direct"`
	Spills uint64            `json:"spills"`
	Drops  map[string]uint64 `json:"drops"`
}

// DropCounts are the drops by reason as /status and /metrics name them.
func DropCounts(d dgram.Drops) map[string]uint64 {
	return map[string]uint64{"source_refused": d.SourceRefused, "flows_full": d.FlowsFull, "queue_full": d.QueueFull,
		"too_large": d.TooLarge, "budget": d.Budget, "target_full": d.TargetFull, "closed": d.Closed}
}

func (m *Mapping) bindUDP() error {
	_, addr, err := localendpoint.Parse(m.Listen)
	if err != nil {
		return err
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	pc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.udp = &udpMapping{pc: pc, ms: metrics.NewConnectDatagrams(m.Name)}
	m.state = "degraded"
	m.mu.Unlock()
	m.Events.Emit(Event{Event: "listening", Mapping: m.Name, Target: m.target(), Listen: "udp:" + pc.LocalAddr().String()})
	return nil
}

// serveUDP reads datagrams until ctx ends or a failure no retry fixes (a
// kind mismatch, a wrong pin, a refused credential), which it returns.
func (m *Mapping) serveUDP(ctx context.Context) error {
	u := m.udp
	cfg := dgram.ForwarderConfig{Ratio: m.UDP.Ratio, Burst: m.UDP.Burst, Flow: m.flowEvent}
	if m.UDP.Allow != nil {
		cfg.Allow = m.UDP.admits
	}
	fw := dgram.NewForwarder(cfg, m.forwarderDial, func(p []byte, to netip.AddrPort) {
		if _, err := u.pc.WriteToUDPAddrPort(p, to); err != nil {
			if errors.Is(err, syscall.EMSGSIZE) {
				u.writeTL.Add(1)
			}
			return
		}
		u.in.Add(1)
		u.bin.Add(int64(len(p)))
		u.ms.In.Inc()
	})
	m.mu.Lock() // /status reads it
	u.fw = fw
	m.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { _ = u.pc.Close() })
	defer stop()
	defer fw.Close() //nolint:errcheck
	// The start's open before the first read: run beside the reads, a
	// datagram read first opened its own association and the start's then
	// replaced it as cur (two opens, /status counting the idle one's flows).
	m.startAssoc(ctx)
	buf := make([]byte, dgram.MaxDatagram+1)
	for {
		n, src, err := u.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			m.mu.Lock()
			fatal := m.udp.fatal
			m.mu.Unlock()
			switch {
			case fatal != nil:
				return fatal
			case ctx.Err() != nil:
				return nil
			case errors.Is(err, net.ErrClosed):
				m.setState("failed")
				return err
			}
			continue // an ICMP error of an earlier write (Windows), a short buffer: the next datagram
		}
		u.out.Add(1)
		u.bout.Add(int64(n))
		u.ms.Out.Inc()
		fw.Handle(ctx, src, buf[:n])
	}
}

// startAssoc opens the association at the start, so a failure no retry
// fixes (the target serves a stream, a wrong pin) ends the mapping at
// once, and the first datagram finds it open.
func (m *Mapping) startAssoc(ctx context.Context) {
	if c, err := m.openAssoc(ctx); err == nil {
		m.udp.spare = c
	}
}

// forwarderDial is the forwarder's association: the start's, else a new
// one. It runs on serveUDP's read loop, as startAssoc did before it.
func (m *Mapping) forwarderDial(ctx context.Context) (*dgram.Client, error) {
	u := m.udp
	if c := u.spare; c != nil {
		u.spare = nil
		select {
		case <-c.Done():
		default:
			return c, nil
		}
	}
	return m.openAssoc(ctx)
}

// openAssoc opens an association within OpenTimeout (an offline agent is
// waited for until then); its failure is the mapping's last error.
func (m *Mapping) openAssoc(ctx context.Context) (*dgram.Client, error) {
	d, err := m.dial()
	if err != nil {
		return nil, err
	}
	octx, cancel := context.WithTimeout(ctx, m.OpenTimeout)
	defer cancel()
	opened := time.Now()
	var c *dgram.Client
	t, err := m.resolve(octx)
	if err == nil {
		c, err = d.DialAssociation(octx, t, nfnet.DialOptions{Direct: m.Direct}, m.UDP.Flows)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, err // shutting down
		}
		oe, ok := errors.AsType[*nfnet.Error](err)
		if !ok {
			oe = &nfnet.Error{Code: nfnet.CodeUnreachable, Message: err.Error(), Err: err}
		}
		m.record(oe)
		ev := errorEventIn(customerOf(m.Target, m.Config.Org), m.target(), oe, nfnet.CodeUnreachable)
		ev.Mapping = m.Name
		m.Events.Emit(ev)
		if permanent(oe.Code) {
			m.mu.Lock()
			m.udp.fatal = oe
			m.state = "failed"
			m.mu.Unlock()
			_ = m.udp.pc.Close()
		}
		return nil, err
	}
	m.mu.Lock()
	m.udp.cur = c
	m.opened++
	m.state = "ready"
	m.mu.Unlock()
	on := m.e2eeOn() // one read; &on, not new(m.e2eeOn()): semgrep's Go parser refuses the latter (release gates, v2.1.67)
	metrics.RecordConnectOpened(m.Name, on, time.Since(opened))
	m.Events.Emit(Event{Event: "open", Mapping: m.Name, Target: m.target(), E2EE: &on})
	go m.assocEnded(c)
	return c, nil
}

// permanent: a failure the next open repeats (exit 1, 2, 7, 10).
func permanent(c nfnet.Code) bool {
	switch c {
	case nfnet.CodeUsage, nfnet.CodeAuth, nfnet.CodeE2EEPinMismatch, nfnet.CodeE2EEClientRefused:
		return true
	}
	return false
}

// assocEnded keeps an ended association's counts and reports its end.
func (m *Mapping) assocEnded(c *dgram.Client) {
	<-c.Done()
	st := c.Stats()
	m.mu.Lock()
	b := &m.udp.base
	b.FlowsFull += st.FlowsFull
	b.QueueFull += st.QueueFull
	b.TooLarge += st.TooLarge
	b.TargetFull += st.TargetFull
	b.Closed += st.Closed
	b.Flows += st.Flows
	b.Refused += st.Refused
	b.Direct += st.Direct
	b.Spills += st.Spills
	if m.udp.cur == c {
		m.udp.cur = nil
		m.udp.path.Store(nil) // the next association's path comes with its events
		m.state = "degraded"
	}
	m.mu.Unlock()
	metrics.RecordConnectClosed(m.Name)
	ev := Event{Event: "close", Mapping: m.Name}
	if err := c.Err(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, dgram.ErrIdle) {
		ev.Reason = err.Error()
	}
	m.Events.Emit(ev)
}

// flowEvent is the forwarder's flow open and close as an event.
func (m *Mapping) flowEvent(src netip.AddrPort, closed bool, why dgram.Reason) {
	ev := Event{Event: "flow_open", Mapping: m.Name, Source: src.String()}
	if closed {
		ev.Event, ev.Reason = "flow_close", flowReason(why)
	}
	m.Events.Emit(ev)
}

// flowReason names why a flow closed, as the flow_close event says it.
func flowReason(why dgram.Reason) string {
	switch why {
	case dgram.ReasonIdle:
		return "idle"
	case dgram.ReasonBackstop, dgram.ReasonTarget, dgram.ReasonClosed:
		return "peer_closed"
	case dgram.ReasonFull, dgram.ReasonUnreachable:
		return "refused"
	case dgram.ReasonRevoked:
		return "revoked" // the agent revoked the association's right (an address replaced, a certificate revoked)
	case dgram.ReasonEnded:
		return "ended" // the access reached its own end (a grant's, a certificate's)
	}
	return "reset" // the association ended
}

// pathNow is the association's path: its last path event's, else relayed.
func (u *udpMapping) pathNow() string {
	if p := u.path.Load(); p != nil {
		return *p
	}
	return relayagent.PathRelayed
}

// datagramStatus is the /status row's datagram counts; nil for a stream
// listen. (The associations' and the forwarder's own locks are taken
// without m.mu: an open holds the forwarder's lock, then m.mu.)
func (m *Mapping) datagramStatus() *DatagramStatus {
	m.mu.Lock()
	u := m.udp
	var cur *dgram.Client
	var fw *dgram.Forwarder
	var st dgram.Stats
	if u != nil {
		cur, fw, st = u.cur, u.fw, u.base
	}
	m.mu.Unlock()
	if u == nil {
		return nil
	}
	if cur != nil {
		c := cur.Stats()
		st.Live = c.Live
		st.FlowsFull += c.FlowsFull
		st.QueueFull += c.QueueFull
		st.TooLarge += c.TooLarge
		st.TargetFull += c.TargetFull
		st.Closed += c.Closed
		st.Flows += c.Flows
		st.Refused += c.Refused
		st.Direct += c.Direct
		st.Spills += c.Spills
	}
	if fw != nil {
		f := fw.Stats()
		st.SourceRefused, st.Budget = f.SourceRefused, f.Budget
	}
	drops := DropCounts(st.Drops)
	drops["too_large"] += u.writeTL.Load()
	u.ms.Sync(st.Live, drops)
	return &DatagramStatus{Flows: st.Live, FlowsTotal: st.Flows, FlowsRefused: st.Refused,
		Paths:        map[string]int{u.pathNow(): st.Live},
		DatagramsOut: u.out.Load(), DatagramsIn: u.in.Load(), BytesOut: u.bout.Load(), BytesIn: u.bin.Load(),
		Direct: st.Direct, Spills: st.Spills, Drops: drops}
}
