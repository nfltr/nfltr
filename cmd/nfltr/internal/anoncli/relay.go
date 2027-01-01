// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/share/lan"
	"github.com/nfltr/nfltr/send/xfer"
)

// relayTrust is how this process trusts relays: the HTTP client that
// carries a share's two streams (relay-core's anonshare.Client; no Timeout,
// since a stream lasts as long as the share, up to 70 min: the transport's
// dial and TLS handshake timeouts only) and PinRelay's pin, which QAD
// (direct.go) uses so it trusts the relay as the share's HTTP calls do.
type relayTrust struct {
	http *http.Client
	pin  string
}

// newTrust trusts pin ("": the system's CAs). An env's trust is swapped
// whole by PinRelay while shares may be running (the app pins between
// shares), so readers load it once.
func newTrust(pin string) *relayTrust {
	return &relayTrust{http: relaytrust.Client(&http.Client{Transport: relaytrust.Transport(pin)}), pin: pin}
}

// PinRelay trusts only the relay certificate whose SHA-256 is pin
// (relaytrust's NFLTR_RELAY_CERT_SHA256 form; "": the system's CAs), as for
// a self-hosted or lab relay with a self-signed certificate.
func PinRelay(pin string) error { return procEnv.pinRelay(pin) }

func (e *env) pinRelay(pin string) error {
	if strings.TrimSpace(pin) != "" {
		if _, err := relaytrust.ParsePin(pin); err != nil {
			return err
		}
	}
	e.trust.Store(newTrust(pin))
	return nil
}

// relayClient is the share mailbox of the relay at host. Its carrier
// starts on TCP and moves once to QUIC on a lossy or far path (Select;
// relay-core anonshare select.go), logged with VERBOSE=1.
// Its MinWire is the held relay list's min_app_wire: a build the list
// retired is told to update before any request (spec WireVersion.tla);
// its Pin the listed relay's identity key (listPin).
func relayClient(ctx context.Context, host string) *anonshare.Client {
	e := envOf(ctx)
	return &anonshare.Client{HTTP: relayHTTP(e), Base: e.scheme() + host, Dial: e.dial(), MinWire: e.relays.minAppWire(), Pin: listPin(e, host),
		Net: e.net, Select: true, Moved: func(why string) { debugf("path: relay carrier moved to QUIC (%s)", why) }}
}

// boxNet is a device's network as a share's box asks for it: a change of it
// opens the box's next connection at once, as the agent and the direct paths
// do with theirs.
type boxNet struct{ dev *agent.DeviceNet }

func (boxNet) Source(relay netip.AddrPort) (netip.Addr, bool) { return agent.RouteSource(relay) }

func (n boxNet) Watch(ctx context.Context, changed func()) {
	os, err := agent.NewNetMonitor()
	if err != nil { // the OS refuses it (Android): the device's own word only
		os = nil
	}
	n.dev.Watch(ctx, os, changed)
}

// dialFunc is anonshare.Client's Dial.
type dialFunc = func(ctx context.Context, c *anonshare.Client, kind anonshare.Kind, tok string) (io.ReadWriteCloser, bool, error)

// carrier is a share's connection to the relay as this side last saw it:
// down from a dial of its carrier that did not open (no network, or no
// relay there) until one opens. That is all a browser learns of a
// WebSocket that failed, so the share's end while it is down is told as
// this side's lost connection, not as the sender's leaving.
type carrier struct{ down atomic.Bool }

// client is relayClient(ctx, host) whose carrier dials (d, nil: anonshare's
// ladder, QUIC raced against the HTTPS stream, watched through Dialed so
// the ladder stays) are watched.
func (w *carrier) client(ctx context.Context, host string, d dialFunc) *anonshare.Client {
	c := relayClient(ctx, host)
	if d == nil {
		c.Dialed = func(broke bool, err error) { w.down.Store(err != nil && broke) }
		return c
	}
	c.Dial = func(ctx context.Context, c *anonshare.Client, kind anonshare.Kind, tok string) (io.ReadWriteCloser, bool, error) {
		rwc, broke, err := d(ctx, c, kind, tok)
		w.down.Store(err != nil && broke)
		return rwc, broke, err
	}
	return c
}

// lost is err, except ErrSenderGone while the carrier is down: then this
// side's connection is what is known to be lost.
func (w *carrier) lost(err error) error {
	if errors.Is(err, ErrSenderGone) && w.down.Load() {
		return ErrConnLost{errors.New(relayBroke + " and could not be reopened")}
	}
	return err
}

// ErrUnreachable is a relay that did not answer an open or a claim.
type ErrUnreachable struct {
	Relay string
	Err   error
}

func (e ErrUnreachable) Error() string {
	return "could not reach the relay " + e.Relay + " (" + e.Err.Error() + ")"
}
func (e ErrUnreachable) Unwrap() error { return e.Err }

// ErrNotShareRelay is a host that answered, but not as a relay that
// serves shares without an account.
type ErrNotShareRelay struct {
	Relay string
	Err   error
}

func (e ErrNotShareRelay) Error() string {
	what, _, _ := strings.Cut(e.Err.Error(), "; ") // the relay's answer, not its next step
	what = strings.TrimSuffix(strings.TrimSpace(what), ":")
	return e.Relay + " answered, but not as an nfltr relay that serves shares without an account (" + what + ")"
}
func (e ErrNotShareRelay) Unwrap() error { return e.Err }

// ErrConnLost is this side's connection to the relay breaking during a
// share (the network, or the relay went away or restarted, losing the
// share: relays store nothing).
type ErrConnLost struct{ Err error }

// Error is relay-core's own sentence for a stream that did not come back
// (without its next step, which is for a receiver: each side words its
// own), else the transport's error.
func (e ErrConnLost) Error() string {
	if what, _, _ := strings.Cut(e.Err.Error(), "; "); strings.HasPrefix(what, relayBroke) || strings.HasPrefix(what, relayRestarted) || what == relayGone {
		return what
	}
	return "the connection to the relay broke (" + e.Err.Error() + ")"
}
func (e ErrConnLost) Unwrap() error { return e.Err }

// The other side is gone: the relay closed the share after its end was
// detached for a minute (anonshare.Abandon), or nothing moved for idle.
var (
	ErrReceiverGone = errors.New("the receiver left (gone from the relay for 20 s, or nothing from them for a minute), so the share stopped and nothing more is sent")
	ErrSenderGone   = errors.New("the sender left (gone from the relay for 20 s, or nothing from them for a minute), so the share stopped")
)

// ErrUnconfirmed is the sender's end after the receiver's OK (every file
// arrived, passed its checks and was committed) when the receiver's
// answer that it kept them did not come on the final session before that
// session ended (relaycore spec/ShareAddr.tla SenderBound): the receiver
// keeps what it committed unless its own check against the offer failed,
// so it most likely holds them; it is never "incomplete".
var ErrUnconfirmed = errors.New("the receiver did not confirm the end: every file reached it and passed its checks, but it did not say it kept them")

// The relay-core sentences this package words for its own side: the
// relay's END for an end that read nothing for a minute, and
// HTTPMailbox's stream that broke and did not come back, or came back to
// a relay that no longer knows the share (liveness_test.go's
// TestRelayNoProgress and TestConnectionDrop*, reissue_test.go's
// TestRelayLost* fail when they change). The peer gone (relay notice 4)
// and no acks are matched by identity.
const (
	relayNoProgress = "the other side stopped reading for a minute"
	relayBroke      = "the connection to the relay broke"
	relayRestarted  = "the share ended while the connection to the relay was down"
	relayNoReturn   = relayBroke + " and did not come back"
	relayGone       = "share ended: the relay went away"
)

// ErrRelayGone is the share's relay gone mid-share (relays are
// ephemeral): its connection did not come back, or came back to a relay
// without the share. Nothing moves the share to another relay; both
// sides say this. It is relay-core's anonshare.ErrRelayGone, matched by
// its text (relayGone), and the sentences it replaced (relayRestarted,
// relayNoReturn); ErrConnLost wraps it.
var ErrRelayGone = errors.New(relayGone + "; send again")

// netErr is a transport error: no answer, a reset, a dial or TLS failure.
// A disk's is none, though its errno is a net.Error too.
func netErr(err error) bool {
	if errors.As(err, new(*fs.PathError)) {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled)
}

// openErr words an open or claim that failed at relay: ctx's own end, a
// relay that did not answer, the relay's refusal as it is, else a host
// that is no share relay.
func openErr(ctx context.Context, relay string, err error) error {
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, anonshare.ErrClaimLost): // the relay was reached, and the code may be spent
		return err
	case netErr(err), errors.Is(err, context.DeadlineExceeded): // the dial's own bound: ctx has not ended
		return ErrUnreachable{relay, err}
	case errors.As(err, new(ErrUnreachable)): // openListed's: no answer in time
		return err
	}
	for _, k := range []error{anonshare.ErrUsedOrWrong, anonshare.ErrExpired, anonshare.ErrBudget, anonshare.ErrBusy, anonshare.ErrNotHere, anonshare.ErrIssuerDown, anonshare.ErrHeld, anonshare.ErrPass, anonshare.ErrPaused, anonshare.ErrFrame, anonshare.ErrUpdate, anonshare.ErrPeerUpdate} {
		if errors.Is(err, k) {
			return err
		}
	}
	return ErrNotShareRelay{relay, err}
}

// forgotten is sessionErr for a session the relay knew (the sender's, or
// either side's once paired): its token refused (ErrUsedOrWrong) is the
// relay that lost the share (it restarted: relays store nothing). Before
// pairing, the receiver's is its wrong code.
func forgotten(err, gone error) error {
	if errors.Is(err, anonshare.ErrUsedOrWrong) {
		return ErrConnLost{ErrRelayGone}
	}
	return sessionErr(err, gone)
}

// peerCut: err is an nf1 session the relay reset because its connection
// to the other end ended (link's CodeConnLost from the relay, not this
// side's own connection): the other device was killed or left the network.
func peerCut(err error) bool {
	a, ok := errors.AsType[*link.Abort](err)
	return ok && !a.Refused && a.Code == link.CodeConnLost
}

// goneBecause is the other side gone (gone: ErrReceiverGone, ErrSenderGone,
// whose words and identity it keeps) with what said so, for the transfer's
// record (GoneWhy): the user's line is the same for each, the next step too.
type goneBecause struct {
	gone error
	why  string
}

func (e goneBecause) Error() string { return e.gone.Error() }
func (e goneBecause) Unwrap() error { return e.gone }

// GoneWhy is what told this side the other one was gone ("": err is not
// that, or nothing more is known): no name and no address is in it.
func GoneWhy(err error) string {
	g, _ := errors.AsType[goneBecause](err)
	return g.why
}

// sessionErr words an error of a session for this side: the peer gone
// (the relay's END), this side's connection broken or the relay back
// without the share, else err.
func sessionErr(err, gone error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, anonshare.ErrPeerLeft):
		return goneBecause{gone, "it was off the relay for 20 s"}
	case errors.Is(err, anonshare.ErrPeerGone):
		return goneBecause{gone, "it was off the relay for a minute, and the relay closed the share"}
	case strings.HasPrefix(err.Error(), relayNoProgress):
		return goneBecause{gone, "it stopped reading for a minute, and the relay closed the share"}
	case errors.Is(err, lan.ErrGone):
		return goneBecause{gone, "its connection on the local network ended"}
	case peerCut(err):
		return goneBecause{gone, "its connection to the relay ended"}
	case strings.HasPrefix(err.Error(), relayGone), strings.HasPrefix(err.Error(), relayRestarted), strings.HasPrefix(err.Error(), relayNoReturn):
		return ErrConnLost{ErrRelayGone}
	case strings.HasPrefix(err.Error(), relayBroke):
		if c := errors.Unwrap(err); c != nil {
			return ErrConnLost{c}
		}
		return ErrConnLost{err}
	case netErr(err), pathBroke(err), errors.As(err, new(*xfer.OutageError)):
		return ErrConnLost{err}
	}
	return err
}
