// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package dataplane

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"google.golang.org/protobuf/proto"
)

// The agent link: an agent's sessions on a github.com/nfltr/link/peerlink
// Link to its relay, which opens them on the connections the agent dialled
// (reverse direction): link over TLS/TCP on the relay's gRPC port, or QUIC
// (peerlink/quiclink) on its UDP port. A connection authenticates with the
// bind token of the agent's ConnectTCP primary stream and lives no longer
// than that stream. A session's header is its open TCPData without session
// id and open flag (OpenHeader), as on a /connect data connection.
//
// The agent asks for it with AgentLinkHeader in its ConnectTCP request
// metadata (its transport: AgentLinkTCP, AgentLinkQUIC or "auto"); a relay
// that takes it answers with the same header in its response, one value
// per transport it takes, and AgentLinkQUICHeader its UDP port when it
// takes QUIC. A relay that answers neither leaves the agent on auxiliary
// gRPC streams (agent data connections are retired).
const (
	AgentLinkHeader     = "x-nfltr-agent-link"
	AgentLinkQUICHeader = "x-nfltr-agent-link-quic"
	AgentLinkTCP        = "tcp"
	AgentLinkQUIC       = "quic"
)

// AgentLinkShared in a relay's AgentLinkHeader answer offers QUIC on a UDP
// port other protocols share (a share relay's, beside the share carriers,
// QAD and the clients' data connection), at AgentLinkQUICHeader's port: the
// agent's TLS names AgentLinkALPN (RFC 7301) there. It is a word of its own,
// not AgentLinkQUIC, because an agent that does not know it would dial that
// port with quiclink's ALPN, the carriers'; it reads no QUIC and stays on
// TCP.
const (
	AgentLinkShared = "quic-alpn"
	AgentLinkALPN   = "nfltr-agent-link/1"
)

// The agent link is dialled lazily: an agent the relay offered it dials
// only when the relay asks, with a control frame on the primary stream
// (session id AgentLinkSID, data AgentLinkDial) when it needs a session for
// an agent with no agent-link connection; the link then lasts as long as
// the primary (or its resume). Frames whose session id starts with "_"
// belong to no session: an agent that does not know these ignores them.
const (
	AgentLinkSID  = "_link"
	AgentLinkDial = "dial"
)

// AgentLinkMagic opens an agent-link connection on the relay's gRPC port,
// after TLS and before the link hello: gRPC starts with "PRI ", and a bare
// link hello (Magic: an agent data connection, retired) is refused.
const AgentLinkMagic = "NFAL"

// AgentALPN, offered first in the TLS ClientHello of every connection an
// agent or client opens to the relay for gRPC or the agent link, tells the
// relay's one public port to hand the connection to its agent side (gRPC
// and AgentLinkMagic) rather than its HTTP server: browsers share that port
// and negotiate h2 too. The relay still negotiates h2, so the ALPN is only
// read from the ClientHello (RFC 7301 protocol IDs; the split is the
// relay's, as an SNI router splits by server name).
const AgentALPN = "nfltr-agent"

// AgentNextProtos is the ALPN list of a TLS connection to the relay's
// agent side: AgentALPN, then h2, which gRPC negotiates.
func AgentNextProtos() []string { return []string{AgentALPN, "h2"} }

// OpenHeader is a session's header for open: its fields without session id
// and open flag. An open whose exclude list is more than MaxExclude
// agent refs, or holds one that is not a lowercase DNS label or is
// repeated, is an error.
func OpenHeader(open *pb.TCPData) ([]byte, error) {
	if err := checkExclude(open.GetExclude()); err != nil {
		return nil, err
	}
	h := proto.CloneOf(open)
	h.SessionId, h.Open = "", false
	return proto.Marshal(h)
}

// ParseOpenHeader reads a session's header (OpenHeader): a TCPData whose
// exclude list OpenHeader would accept, and whose org (pb.TCPData.Org) is
// empty or one lowercase DNS label.
func ParseOpenHeader(header []byte) (*pb.TCPData, error) {
	f := &pb.TCPData{}
	if err := proto.Unmarshal(header, f); err != nil {
		return f, err
	}
	if o := f.GetOrg(); o != "" && !agentservices.ValidLabel(o) {
		return f, fmt.Errorf("dataplane: org: %q is no organisation id", o)
	}
	return f, checkExclude(f.GetExclude())
}

// MaxExclude bounds an open's exclude list (pb.TCPData.Exclude): the
// instances one open of a service name may have failed on.
const MaxExclude = 16

// checkExclude accepts an open's exclude list: at most MaxExclude agent
// refs, each a lowercase DNS label (agentservices.ValidLabel), none
// repeated.
func checkExclude(refs []string) error {
	if len(refs) > MaxExclude {
		return fmt.Errorf("dataplane: exclude of %d instances (at most %d)", len(refs), MaxExclude)
	}
	for i, r := range refs {
		if !agentservices.ValidLabel(r) {
			return fmt.Errorf("dataplane: exclude: %q is no agent ref", r)
		}
		if slices.Contains(refs[:i], r) {
			return fmt.Errorf("dataplane: exclude: %q twice", r)
		}
	}
	return nil
}

// BindToken is an agent's credential on a link connection to its relay:
// the bind token of its primary stream (link.MethodToken).
func BindToken(token string) link.Authenticator { return bindToken(token) }

// Status bytes of the relay's answer to a LinkHello.
const (
	linkHelloBound   = 0
	linkHelloRefused = 1
)

// ErrLinkHelloRefused is the relay's refusal of a LinkHello.
var ErrLinkHelloRefused = errors.New("dataplane: the relay refused the agent link's token")

// WriteLinkHello sends the bind token on a QUIC agent-link connection's
// first stream (QUIC carries no link hello): AgentLinkMagic, the token's
// length (2 bytes, big endian), the token; then reads the relay's status.
func WriteLinkHello(rw io.ReadWriter, token string) error {
	if len(token) > link.MaxAuth {
		return fmt.Errorf("dataplane: token of %d bytes", len(token))
	}
	b := binary.BigEndian.AppendUint16([]byte(AgentLinkMagic), uint16(len(token))) // #nosec G115 -- len <= MaxAuth
	if _, err := rw.Write(append(b, token...)); err != nil {
		return err
	}
	var st [1]byte
	if _, err := io.ReadFull(rw, st[:]); err != nil {
		return err
	}
	if st[0] != linkHelloBound {
		return ErrLinkHelloRefused
	}
	return nil
}

// ReadLinkHello reads a LinkHello's token (WriteLinkHello).
func ReadLinkHello(r io.Reader) (string, error) {
	var b [len(AgentLinkMagic) + 2]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", err
	}
	if string(b[:len(AgentLinkMagic)]) != AgentLinkMagic {
		return "", link.ErrFrame
	}
	n := int(binary.BigEndian.Uint16(b[len(AgentLinkMagic):]))
	if n > link.MaxAuth {
		return "", link.ErrFrame
	}
	token := make([]byte, n)
	if _, err := io.ReadFull(r, token); err != nil {
		return "", err
	}
	return string(token), nil
}

// AnswerLinkHello writes the relay's status for a LinkHello.
func AnswerLinkHello(w io.Writer, bound bool) error {
	st := byte(linkHelloRefused)
	if bound {
		st = linkHelloBound
	}
	_, err := w.Write([]byte{st})
	return err
}

// AgentLinkOffer is what a relay's ConnectTCP response header offers.
type AgentLinkOffer struct {
	TCP, QUIC bool
	QUICPort  int
	// Shared: the QUIC port is one other protocols share (AgentLinkShared):
	// a connection to it offers AgentLinkALPN.
	Shared bool
}

// ParseAgentLinkOffer reads the offer from the response header's values of
// AgentLinkHeader and AgentLinkQUICHeader.
func ParseAgentLinkOffer(link, quicPort []string) AgentLinkOffer {
	var o AgentLinkOffer
	for _, v := range link {
		for t := range strings.SplitSeq(v, ",") {
			switch strings.TrimSpace(t) {
			case AgentLinkTCP:
				o.TCP = true
			case AgentLinkQUIC:
				o.QUIC = true
			case AgentLinkShared:
				o.Shared = true
			}
		}
	}
	if len(quicPort) > 0 {
		if p, err := strconv.ParseUint(strings.TrimSpace(quicPort[0]), 10, 16); err == nil && p > 0 {
			o.QUICPort = int(p)
		}
	}
	o.Shared = o.Shared && !o.QUIC // a port of its own before a shared one
	o.QUIC = (o.QUIC || o.Shared) && o.QUICPort > 0
	o.Shared = o.Shared && o.QUIC
	return o
}
