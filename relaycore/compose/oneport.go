// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/platform/readahead"
)

// SplitAgents splits the relay's one public port: a connection whose TLS
// ClientHello offers dataplane.AgentALPN (an agent's or client's gRPC and
// agent link), or names what e2ee reports (an E2EE share's name, the SNI
// frontend's passthrough: sni.E2EEName; nil: none), comes out of agents; on plaintext, one that
// starts with the agent link's magic or the HTTP/2 preface (gRPC) does.
// Every other connection (browsers, HTTP clients) comes out of web. Each
// comes out with the bytes read to classify it replayed, so TLS is still
// terminated behind the split (or not, for E2EE). The ALPN is read from
// the ClientHello as an SNI router reads the server name (RFC 7301 IDs);
// the agent side still negotiates h2.
//
// Closing either side stops the port accepting (the drain starts with the
// HTTP server's; a handover's next process then takes every connect, as it
// did each port's). A connection the port took before still comes out of
// its side (a drain answers what it took: the relay server's
// spec/Handover.tla Answer); once every one has, Accept on a closed side
// returns net.ErrClosed, and the other side's Accept waits for its own
// Close.
func SplitAgents(public net.Listener, e2ee func(sni string) bool, logger *slog.Logger) (agents, web net.Listener) {
	s := &agentSplit{inner: public, e2ee: e2ee, logger: logger, stopped: make(chan struct{}), failed: make(chan struct{}),
		loopDone: make(chan struct{})}
	s.agents, s.web = s.child(), s.child()
	go s.acceptLoop()
	return s.agents, s.web
}

type agentSplit struct {
	inner      net.Listener
	e2ee       func(sni string) bool
	logger     *slog.Logger
	agents     *splitSide
	web        *splitSide
	stopOnce   sync.Once
	stopped    chan struct{}  // closed once inner is closed by a side's Close
	loopDone   chan struct{}  // closed when acceptLoop returned
	reading    sync.WaitGroup // connections taken and not yet classified
	err        error          // inner's terminal Accept error (not from stop), set before failed closes
	failed     chan struct{}  // closed when inner fails (not stopped)
	failedOnce sync.Once
}

func (s *agentSplit) child() *splitSide {
	return &splitSide{s: s, conns: make(chan net.Conn), closed: make(chan struct{}), drained: make(chan struct{})}
}

func (s *agentSplit) stop() {
	s.stopOnce.Do(func() {
		close(s.stopped)
		_ = s.inner.Close()
		for _, side := range []*splitSide{s.agents, s.web} {
			go func() {
				<-s.loopDone
				s.reading.Wait() // no route picks a side after this
				side.pending.Wait()
				close(side.drained)
			}()
		}
	})
}

func (s *agentSplit) acceptLoop() {
	defer close(s.loopDone)
	var backoff time.Duration
	for {
		c, err := s.inner.Accept()
		if err != nil {
			select {
			case <-s.stopped:
				return // each side serves on until its own Close
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				s.failedOnce.Do(func() { s.err = err; close(s.failed) })
				return
			}
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			s.logger.Warn("one port: accept error; retrying", "error", err, "backoff", backoff)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		s.reading.Add(1)
		go s.route(c)
	}
}

// route classifies c (within session.SNIPeekTimeout; a slow or broken
// start goes to web, whose server answers or drops it) and hands it on.
// The web side's socket is read ahead below the replayed bytes, as
// tlsconfig.WrapListener reads a bare socket (readahead: else Linux never
// grows a share's window); the agent side's is passed as the agent port's
// was.
func (s *agentSplit) route(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(session.SNIPeekTimeout))
	agent, peeked := s.classify(c)
	_ = c.SetReadDeadline(time.Time{})
	side, inner := s.web, net.Conn(readahead.New(c))
	if agent {
		side, inner = s.agents, c
	}
	side.pending.Add(1)
	s.reading.Done()
	defer side.pending.Done()
	pc := &session.PrefixConn{Conn: inner, Prefix: peeked}
	select {
	case side.conns <- pc:
		return
	case <-s.failed:
	case <-side.closed:
		// Its server is draining and still takes what the port took
		// before; one that stopped taking gets a bounded wait, not a
		// goroutine for good.
		t := time.NewTimer(session.SNIPeekTimeout)
		defer t.Stop()
		select {
		case side.conns <- pc:
			return
		case <-t.C:
		}
	}
	_ = c.Close()
}

// classify reads c's first bytes and reports whether they are the agent
// side's, with every byte it read.
func (s *agentSplit) classify(c net.Conn) (agent bool, peeked []byte) {
	rec := &recordingReader{r: c}
	br := bufio.NewReader(rec)
	first, err := br.Peek(1)
	if err != nil {
		return false, rec.buf.Bytes()
	}
	if first[0] != 0x16 { // not a TLS handshake record: plaintext
		head, _ := br.Peek(len(dataplane.AgentLinkMagic))
		h := string(head)
		return h == dataplane.AgentLinkMagic || h == "PRI ", rec.buf.Bytes()
	}
	hello := readClientHello(br)
	if hello == nil {
		return false, rec.buf.Bytes()
	}
	if slices.Contains(hello.SupportedProtos, dataplane.AgentALPN) {
		return true, rec.buf.Bytes()
	}
	return s.e2ee != nil && hello.ServerName != "" && s.e2ee(hello.ServerName), rec.buf.Bytes()
}

var errHelloRead = errors.New("client hello read")

// readClientHello parses the TLS ClientHello at the start of r with
// crypto/tls itself (a server handshake stopped at GetConfigForClient,
// writing nothing); nil when r does not start with one.
func readClientHello(r io.Reader) *tls.ClientHelloInfo {
	var hello *tls.ClientHelloInfo
	_ = tls.Server(readOnlyConn{r: r}, &tls.Config{
		MinVersion: tls.VersionTLS12, // read the hello only; no handshake completes
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = h
			return nil, errHelloRead
		},
	}).Handshake()
	return hello
}

// recordingReader keeps every byte read through it.
type recordingReader struct {
	r   io.Reader
	buf bytes.Buffer
}

func (r *recordingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.buf.Write(p[:n])
	return n, err
}

// readOnlyConn is a net.Conn reading r and dropping writes (the alert the
// stopped handshake sends): the client sees nothing of the classification.
type readOnlyConn struct{ r io.Reader }

func (c readOnlyConn) Read(p []byte) (int, error)     { return c.r.Read(p) }
func (c readOnlyConn) Write(p []byte) (int, error)    { return len(p), nil }
func (readOnlyConn) Close() error                     { return nil }
func (readOnlyConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (readOnlyConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (readOnlyConn) SetDeadline(time.Time) error      { return nil }
func (readOnlyConn) SetReadDeadline(time.Time) error  { return nil }
func (readOnlyConn) SetWriteDeadline(time.Time) error { return nil }

// splitSide is one side of an agentSplit.
type splitSide struct {
	s       *agentSplit
	conns   chan net.Conn
	closed  chan struct{}
	once    sync.Once
	pending sync.WaitGroup // connections classified for this side, not yet taken or dropped
	drained chan struct{}  // closed once the port stopped and every one was
}

func (c *splitSide) Accept() (net.Conn, error) {
	select {
	case conn := <-c.conns:
		return conn, nil
	case <-c.s.failed:
		return nil, c.s.err
	case <-c.drained:
	}
	<-c.closed // the other side stopped the port: this one serves on until its Close
	return nil, net.ErrClosed
}

// Close stops the port accepting; Accept still returns the connections it
// took before (SplitAgents).
func (c *splitSide) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.s.stop()
	})
	return nil
}

// Addr implements net.Listener. allow:wrapper
func (c *splitSide) Addr() net.Addr { return c.s.inner.Addr() }
