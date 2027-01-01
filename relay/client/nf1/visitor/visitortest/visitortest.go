// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

// Package visitortest is tests' browser for nf1/visitor: the page's
// WebRTC connection on pion (a browser's is its own RTCPeerConnection)
// and pion's in-memory network for it and the agent's client/p2p
// BrowserDirect, both usable in a synctest bubble.
package visitortest

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1/visitor"
	"github.com/nfltr/nfltr/relay/client/p2p/rtc"
	"github.com/pion/datachannel"
	"github.com/pion/logging"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/vnet"
	"github.com/pion/webrtc/v4"
)

// errClosed is a read on a closed data channel: as a browser's (jsconn's
// CloseError for a channel), an error that wraps io.EOF and is not it.
var errClosed = fmt.Errorf("data channel closed: %w", io.EOF)

// maxMessage is the largest data channel message read (client/p2p
// BrowserMaxMessage).
const maxMessage = 64 << 10

var vnetMu sync.Mutex // vnet numbers each interface's MAC from an unguarded counter

// Lab is the page's and the agent's hosts on one vnet router; SetUDP's
// function decides each UDP packet's fate (none: all pass).
type Lab struct {
	Page, Agent *vnet.Net
	udp         atomic.Pointer[func() bool]
}

// NewLab is a lab whose packets are each delayed by delay; make it inside
// the test's bubble.
func NewLab(t *testing.T, delay time.Duration) *Lab {
	t.Helper()
	vnetMu.Lock()
	defer vnetMu.Unlock()
	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelDisabled
	r, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "10.0.0.0/24", MinDelay: delay, LoggerFactory: lf})
	if err != nil {
		t.Fatal(err)
	}
	n := &Lab{}
	r.AddChunkFilter(func(c vnet.Chunk) bool {
		if f := n.udp.Load(); f != nil && c.Network() == "udp" {
			return (*f)()
		}
		return true
	})
	for i, ip := range []string{"10.0.0.1", "10.0.0.2"} {
		h, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{ip}})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.AddNet(h); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			n.Page = h
		} else {
			n.Agent = h
		}
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Stop() })
	return n
}

// SetUDP makes f decide each UDP packet's fate from now on (false: dropped).
func (n *Lab) SetUDP(f func() bool) { n.udp.Store(&f) }

// pionPeer is the page's connection on pion.
type pionPeer struct{ pc *webrtc.PeerConnection }

// NewPeer is visitor.Config.NewPeer for a page on the network n (nil: the
// host's).
func NewPeer(n transport.Net) func(stun string, up, lost func()) (visitor.Peer, error) {
	return func(_ string, up, lost func()) (visitor.Peer, error) { return newPionPeer(n, up, lost) }
}

func newPionPeer(n transport.Net, up, lost func()) (visitor.Peer, error) {
	pc, err := rtc.NewPeerConnection(rtc.Config{Net: n})
	if err != nil {
		return nil, err
	}
	pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		switch s {
		case webrtc.PeerConnectionStateConnected:
			up()
		case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
			go lost()
		}
	})
	return &pionPeer{pc}, nil
}

func (p *pionPeer) Channel(label string) (net.Conn, error) {
	d, err := p.pc.CreateDataChannel(label, nil)
	if err != nil {
		return nil, err
	}
	c := &dcConn{d: d, ready: make(chan struct{}), closed: make(chan struct{})}
	d.OnOpen(func() {
		rwc, err := d.DetachWithDeadline()
		if err != nil {
			_ = c.Close()
			return
		}
		c.mu.Lock()
		c.rwc = rwc
		_ = rwc.SetReadDeadline(c.dl)
		_ = rwc.SetWriteDeadline(c.dl)
		c.mu.Unlock()
		close(c.ready)
	})
	d.OnClose(func() { _ = c.Close() })
	return c, nil
}

func (p *pionPeer) Offer(gather time.Duration) (string, error) {
	o, err := p.pc.CreateOffer(nil)
	if err != nil {
		return "", err
	}
	ld, err := rtc.SetLocal(p.pc, o, gather)
	if err != nil {
		return "", err
	}
	return ld.SDP, nil
}

func (p *pionPeer) Accept(answer string) error {
	return p.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer})
}

// ToHost: the selected pair's remote candidate is a host one.
func (p *pionPeer) ToHost() bool {
	pair, err := p.pc.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
	return err == nil && pair != nil && pair.Remote.Typ == webrtc.ICECandidateTypeHost
}

func (p *pionPeer) Close() error { return p.pc.Close() }

// dcConn is a data channel as a conn, usable before it is open (as a
// browser's: jsconn).
type dcConn struct {
	d      *webrtc.DataChannel
	ready  chan struct{}
	closed chan struct{}
	once   sync.Once
	mu     sync.Mutex
	rwc    datachannel.ReadWriteCloserDeadliner
	dl     time.Time
	rest   []byte
}

func (c *dcConn) open() (datachannel.ReadWriteCloserDeadliner, error) {
	select {
	case <-c.closed: // closed here: no read after it, whatever the channel still holds (as jsconn)
		return nil, net.ErrClosed
	default:
	}
	select {
	case <-c.ready:
		return c.rwc, nil
	case <-c.closed:
		return nil, net.ErrClosed
	}
}

func (c *dcConn) Read(b []byte) (int, error) {
	rwc, err := c.open()
	if err != nil {
		return 0, err
	}
	if len(c.rest) == 0 {
		buf := make([]byte, maxMessage)
		n, err := rwc.Read(buf)
		if err != nil {
			// As a browser's channel (jsconn): its close, the peer's or
			// this side's, wraps io.EOF but is never the bare value (pion
			// reads io.EOF there, which TLS would pass on as a clean end).
			return 0, errClosed
		}
		c.rest = buf[:n]
	}
	n := copy(b, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *dcConn) Write(b []byte) (int, error) {
	rwc, err := c.open()
	if err != nil {
		return 0, err
	}
	for n := 0; n < len(b); {
		m, err := rwc.Write(b[n:min(len(b), n+16<<10)])
		if err != nil {
			return n, err
		}
		n += m
	}
	return len(b), nil
}

func (c *dcConn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.mu.Lock()
		rwc := c.rwc
		c.mu.Unlock()
		if rwc != nil {
			_ = rwc.SetReadDeadline(time.Time{})
			_ = rwc.SetWriteDeadline(time.Time{})
			_ = rwc.Close()
		} else {
			_ = c.d.Close()
		}
	})
	return nil
}

func (c *dcConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dl = t
	if c.rwc != nil {
		return errors.Join(c.rwc.SetReadDeadline(t), c.rwc.SetWriteDeadline(t))
	}
	return nil
}
func (c *dcConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *dcConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }
func (c *dcConn) LocalAddr() net.Addr                { return dcAddr("page") }
func (c *dcConn) RemoteAddr() net.Addr               { return dcAddr("agent") }

type dcAddr string

func (a dcAddr) Network() string { return "webrtc" }
func (a dcAddr) String() string  { return string(a) }
