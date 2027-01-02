// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"errors"
	"sync"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/quic-go"

	"github.com/nfltr/nfltr/relaycore/platform/metrics"
)

// ShareLink serves the agent link over QUIC on a socket of another QUIC
// Node, the share carriers' (anonshare.QUICConfig.Named), where a
// connection offers dataplane.AgentLinkALPN: a share relay's one UDP port
// (spec/SharePort.tla). The relay offers it to its agents in a word an
// agent from before it does not read (dataplane.AgentLinkShared), so that
// one stays on TCP. The socket, its Node and their limits stay the
// carriers': the connections are charged to their pool, and the agent
// link's drain ends none of the socket's others. The zero value is ready;
// a Core has one where its composition shares a socket (Core.ShareLink).
type ShareLink struct {
	mu   sync.Mutex
	l    *agentLink     // the relay's, once its agent port is set up
	node *quiclink.Node // nil: offered to no agent
	port int
}

var errNoShareLink = errors.New("agent link: this relay's agent port is not up")

// Peer names q, a connection that offered dataplane.AgentLinkALPN, by the
// bind token its first stream carries, as on the agent link's own port.
func (s *ShareLink) Peer(q *quic.Conn) (string, error) {
	s.mu.Lock()
	l := s.l
	s.mu.Unlock()
	if l == nil {
		return "", errNoShareLink
	}
	name, err := l.quicAgent(q)
	if err == nil { // the Node's own counts are the carriers' too: this connection's alone
		counted := metrics.TrackTransferConn(metrics.PathTCPQUIC, func() link.ConnStats {
			st := q.ConnectionStats()
			return link.ConnStats{BytesIn: st.BytesReceived, BytesOut: st.BytesSent}
		})
		go func() { <-q.Context().Done(); counted() }()
	}
	return name, err
}

// Offer offers the agent link on node's socket, at UDP port, to the agents
// that connect from now on; a nil node ends the offer. An agent port that
// has a QUIC port of its own (agent_link.quic.listen) offers that one.
func (s *ShareLink) Offer(node *quiclink.Node, port int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.node, s.port = node, port
}

func (s *ShareLink) attach(l *agentLink) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.l = l
}

// offered is the Node and port offered; nil: none.
func (s *ShareLink) offered() (*quiclink.Node, int) {
	if s == nil {
		return nil, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.node, s.port
}

// quicNode is the Node the link's QUIC connections are on: its own port's,
// else the shared socket's while the link does not drain (that Node goes
// on for the others, so it refuses no session itself). Under l.Mu.
func (l *agentLink) quicNode() *quiclink.Node {
	if l.quic != nil {
		return l.quic
	}
	if l.draining {
		return nil
	}
	n, _ := l.d.ShareLink.offered()
	return n
}
