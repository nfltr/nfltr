// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/orgid"
)

// Config is the caller's identity and how it reaches its relay. Zero values
// are omissions: nothing is read from the environment except where a field
// says so.
type Config struct {
	// Relay is the relay's address (host:port, "nfltr.xyz:443"; its one
	// port serves HTTP, gRPC and the agent link), whose data connections
	// carry every session but an nf1 address's (the address names its
	// relay).
	Relay string
	// AgentRelay is where Listen's agent dials the relay when that differs
	// from Relay as written (Relay is a name without port 443, as an nf1
	// address carries it; or a test relay's own listener), and direct
	// paths ask its QUIC port (the same number) for this machine's public
	// address; "": Relay.
	AgentRelay string
	// Agent is Listen's agent name (a DNS label): its Addr is
	// <agent>/<service>; a client dials the machine, <machine>/<service>.
	// Required by Listen, unused by Dial.
	Agent string
	// Token authenticates to the relay; ClientCert instead presents an
	// account machine certificate, read per handshake (a renewal swaps it).
	// One of them, never both (NewDialer refuses both).
	Token      string
	ClientCert func() (*tls.Certificate, error)
	// Org is this machine's organisation identity (orgid.Load): set, every
	// session is end-to-end encrypted in organisation mode
	// (DialOptions.Plain opens a plain one on purpose); nil, plain. The
	// relay's answer never changes it.
	Org *orgid.Identity
	// LoadOrg is Org read by Dial beside each open's data connection and
	// open, awaited only once the agent has answered (the identity is
	// needed first by the session's TLS): set, Dial is in organisation mode
	// as with Org, and its error fails the dial (CodeAuth), never a plain
	// session. Dial only (Listen refuses it); never with Org. The caller
	// memoises it (sync.OnceValues). A machine that holds another
	// organisation's grants (orgid.Identity.TakeCrossOrg) gives Org
	// instead: its open names that organisation (pb.TCPData.Org), which
	// only an identity read before the open can say.
	LoadOrg func() (*orgid.Identity, error)
	// RelayTLS verifies the relay (roots, a pin: relaytrust.WithPin); its
	// ServerName defaults to the relay's host. nil: the system roots.
	RelayTLS *tls.Config
	// Plaintext: the relay is a loopback dev relay without TLS. Refused
	// with ClientCert.
	Plaintext bool
	// DialRelay connects to a relay's address (host:port) for Dial; nil:
	// TCP, through the proxy HTTPS_PROXY and NO_PROXY name for it. Listen's
	// agent dials its relay itself.
	DialRelay func(ctx context.Context, addr string) (net.Conn, error)
	// Logger gets Listen's agent's logs (connections, refused sessions);
	// nil: none.
	Logger *slog.Logger
	// Events gets each session's events (open, path, close, error), on the
	// goroutine that caused them: it must not block.
	Events func(Event)
	// Remaining, when set, is the bytes a Dialer's transfer still has to
	// receive (< 0: not known): its sessions to nf1 addresses keep a
	// direct path only while the relay route is not clearly faster (a LAN
	// path always; agent.DirectClientConfig.Remaining). nil: direct
	// whenever it works.
	Remaining func() int64
	// Detach is how long a session with an nf1 address lasts with no path
	// to the other side before it ends, where it can attach again
	// (DirectOn, DirectRelayed): 0: 30 s. Dial's and Listen's.
	Detach time.Duration
	// PathLog, when set, collects what the Dialer or the Listener saw of
	// its paths: its connections to the relay, the direct ones, and why
	// none came up (agent.PathLog.Facts). An nf1 address's sessions only.
	// One Dialer's or Listener's own.
	PathLog *agent.PathLog
	// linkless makes Listen refuse as it does where the agent's relay
	// link cannot exist (linkless): a test's browser on any GOOS.
	linkless bool
}

// DirectMode is a session's direct-path mode: DirectOff (relayed only) or
// DirectOn (every candidate, a LAN path first), or, with an nf1 address,
// DirectRelayed (relayed only, and attached again when its connection to the
// relay is lost).
type DirectMode = agent.DirectMode

// The direct modes.
const (
	DirectOff     = agent.DirectOff
	DirectOn      = agent.DirectOn
	DirectRelayed = agent.DirectRelayed
)

// DialOptions are one dial's choices.
type DialOptions struct {
	// Plain opens a plain session though Config.Org is set: to a service
	// that is not in organisation mode, on purpose.
	Plain bool
	// Direct asks for a direct path (organisation mode or an nf1 address;
	// the service must take them too).
	Direct DirectMode
	// Early returns before the open's answer: bytes written meanwhile go
	// with the open; Conn.Answered tells its outcome. An early dial is not
	// held (its bytes may be gone).
	Early bool
	// Extra says the session is one more of a transfer that has or opens
	// another to the same nf1 address: the relay counts its connection
	// against this host's address apart from first ones, and refuses it
	// (nf1.ErrTooMany) sooner. A target that is not an nf1 address: no
	// effect.
	Extra bool
	// MoveAfter, when set, closes once the caller has the first bytes it can
	// use: a move to a direct path loses those on their way over the relay,
	// which come again on that path, so a session to an nf1 address whose
	// direct path came up as they arrive waits for them, six round trips
	// of that path at most: about what the loss would cost.
	MoveAfter <-chan struct{}
	// First are the session's first bytes, written by the dial. To an nf1
	// address they go right behind this side's proof, a round trip before
	// Dial returns; the listener's service reads them only once the proof
	// passed (nf1.ClientTLSFirst). A dial that fails says nothing of them,
	// and one that is held may send them again, on a new session.
	First []byte
	// Message opens a small message to an nf1 address: a session that stays
	// on the relay whether or not the address has an account behind it
	// (without one, only a ListenOptions.Parked listener takes it), at most
	// nf1.MaxMessage bytes each way. Direct is not used.
	Message bool
}

func (c Config) check() error {
	switch {
	case c.Token != "" && c.ClientCert != nil:
		return usage("Config: Token and ClientCert both set: the relay takes one credential")
	case c.Org != nil && c.LoadOrg != nil:
		return usage("Config: Org and LoadOrg both set: give one")
	case c.Plaintext && c.ClientCert != nil:
		return usage("Config: a ClientCert needs TLS to the relay (Plaintext set)")
	}
	return nil
}
