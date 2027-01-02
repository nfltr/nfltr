// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package relaycoretest starts a relay core in the test's own process, on
// loopback ports the kernel picks, as net/http/httptest starts an HTTP
// server: one call, addresses and a token back, stopped when the test
// ends.
//
// The relay is compose.Serve with the frontends nfltr-relay-core links
// (HTTP ingress and SNI passthrough), TCP sessions on, no TLS, no metrics
// port and one generated token of its own provider (a test credential: the
// key file takes machine certificates only.
// Agents (github.com/nfltr/nfltr/relay/client/agent)
// connect to GRPC with Key; the key's clients reach those agents on Proxy
// (data connections, /connect/, HTTP ingress). Both are the relay's one
// public port, split by compose.SplitAgents as nfltr-relay-core splits it.
//
// The relay core reads its settings from the process's configuration
// (platform/config and viper). The first New registers that configuration
// if the process has not (platform/config.SetDefaultFlags), then sets
// tcp.enabled and a one-second drain for the whole process; relays started
// by New in one process share them.
package relaycoretest

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/compose"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/frontend"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	httpingress "github.com/nfltr/nfltr/relaycore/frontend/http"
	"github.com/nfltr/nfltr/relaycore/frontend/sni"
	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
	"github.com/nfltr/nfltr/relaycore/internal/replicahook"
	"github.com/nfltr/nfltr/relaycore/keyfile"
	"github.com/nfltr/nfltr/relaycore/platform/config"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
	flag "github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// Relay is a running relay core.
type Relay struct {
	// GRPC is the agents' address (host:port, plaintext gRPC and the agent
	// link): the one public port, the same address as Proxy.
	GRPC string
	// Proxy is the clients' address: data connections and /connect/
	// sessions to the key's agents, and the key's HTTP requests to them.
	Proxy string
	// QUIC is the public port's UDP address on a NewSim or NewSimReplicas
	// relay at an IPv4 host of a Net with RelayQUIC ("" otherwise): the
	// agent link over QUIC, which the relay offers its agents there, and
	// the clients' data connection over QUIC (dataplane.ConnectALPN). Its
	// certificate is a test's own: dial it with QUICTLS (and the
	// protocol's ALPN) from a socket of the test's Net (Net.ListenUDP,
	// ListenUDPAt).
	QUIC    string
	QUICTLS *tls.Config
	// Internal serves /ready and /health.
	Internal string
	// Key is the token agents and clients authenticate with (sent as the
	// SDK's key): one machine's (Machine); its agents register any
	// service, and its clients reach them by Ref.
	Key string
	// Machine is the key's machine.
	Machine identity.MachineID
}

// Ref is the agent ref of the key's machine's service: what a client opens.
func (r *Relay) Ref(service string) string {
	return identity.AgentRef{Machine: r.Machine, Service: service}.String()
}

var configure sync.Once

// New starts a relay core with one key's machine, and stops it when tb's test ends (tb.Cleanup):
// the run is cancelled and New's cleanup waits until it drained, at most
// about one second past the last open client session. A relay that cannot
// start fails the test (tb.Fatalf).
func New(tb testing.TB) *Relay {
	tb.Helper()
	return serve(tb, loopbackPorts(tb), readyClient())
}

// NewTLS is New with its one port serving TLS with cert behind the split
// (the agent side with ALPN h2), as a deployed relay does: a client that verifies its relay (an app's lab hook, which
// trusts a test CA and never speaks plaintext) reaches it.
func NewTLS(tb testing.TB, cert tls.Certificate) *Relay {
	tb.Helper()
	ls := loopbackPorts(tb)
	// The split reads the ClientHello before TLS, so TLS wraps each side.
	ls.Proxy = tls.NewListener(ls.Proxy, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	ls.GRPC = tls.NewListener(ls.GRPC, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12})
	return serve(tb, ls, readyClient())
}

// readyClient asks a loopback relay's /ready, on a transport of its own:
// http.DefaultTransport's connections close under it when a parallel test
// closes an httptest.Server.
func readyClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
}

func loopbackPorts(tb testing.TB) compose.Ports {
	tb.Helper()
	var public net.Listener
	var ls compose.Ports
	for _, l := range []*net.Listener{&public, &ls.Internal} {
		var err error
		if *l, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			tb.Fatalf("relaycoretest: %v", err)
		}
	}
	ls.GRPC, ls.Proxy = compose.SplitAgents(public, nil, slog.New(slog.DiscardHandler))
	return ls
}

// NewSim is New on n instead of loopback ports, for a testing/synctest
// bubble: the relay listens at host:443 (Proxy and GRPC, one port) and
// host:9000 (Internal), and its clients and agents dial those through n
// (n.Dial; an agent's gRPC resolves a name, so give an IP for host). With
// n.RelayQUIC, at an IPv4 host, it serves QUIC on n's UDP at host:443 too
// (Relay.QUIC).
// Call it inside the bubble; the test's cleanup stops it.
func NewSim(tb testing.TB, n *memnettest.Net, host string) *Relay {
	tb.Helper()
	return serveSim(tb, context.Background(), n, host, newKey(tb))
}

// NewSimShares is NewSim beside the share boxes of rv (a relay of
// anonrelaytest's), as a share relay is composed: the relayed legs of an address
// bound to a box are its box's, in its budget and ended with it.
func NewSimShares(tb testing.TB, n *memnettest.Net, host string, rv *anonshare.Rendezvous) *Relay {
	tb.Helper()
	return serveSim(tb, replicahook.WithShares(context.Background(), rv), n, host, newKey(tb))
}

// serveSim runs r's relay at host on n: its QUIC port its agent link's own,
// or a share relay's (n.ShareQUIC).
func serveSim(tb testing.TB, base context.Context, n *memnettest.Net, host string, r *Relay) *Relay {
	tb.Helper()
	ls := simPorts(tb, n, host)
	if ls.QUIC != nil {
		r.QUIC = ls.QUIC.LocalAddr().String()
		if n.ShareQUIC {
			base = replicahook.WithSharePort(base, sharePort(tb, ls.QUIC, ls.QUICTLS))
			ls.QUIC, ls.QUICTLS = nil, nil
		}
		r.QUICTLS = &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true} // #nosec G402 -- the test relay's self-signed certificate //nolint:gosec
	}
	return serveAs(tb, base, ls, n.HTTPClient(), r)
}

// simPorts are NewSim's listeners at host.
func simPorts(tb testing.TB, n *memnettest.Net, host string) compose.Ports {
	tb.Helper()
	var public net.Listener
	var ls compose.Ports
	for _, a := range []struct {
		l    *net.Listener
		port string
	}{{&public, "443"}, {&ls.Internal, "9000"}} {
		var err error
		if *a.l, err = n.Listen(net.JoinHostPort(host, a.port)); err != nil {
			tb.Fatalf("relaycoretest: %v", err)
		}
	}
	ls.GRPC, ls.Proxy = compose.SplitAgents(public, nil, slog.New(slog.DiscardHandler))
	// The 4-byte form: n's UDP routes by the IP's bytes.
	if ip := net.ParseIP(host).To4(); ip != nil && n.RelayQUIC {
		// A socket that holds what arrives until the relay reads it: a
		// SimConn of ListenUDPAt drops past 32 datagrams waiting, which
		// is loss by the test machine's scheduling, not the Router's.
		pc := qsimnet.NewBlockingSimConn(&net.UDPAddr{IP: ip, Port: 443}, n.Router)
		tb.Cleanup(func() { _ = pc.Close() }) // after the relay stopped (cleanups run last first)
		ls.QUIC, ls.QUICTLS = pc, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{testcert.Generate(tb)}}
	}
	return ls
}

func serve(tb testing.TB, ls compose.Ports, hc *http.Client) *Relay {
	tb.Helper()
	return serveAs(tb, context.Background(), ls, hc, newKey(tb))
}

// newKey is a relay's Key and Machine, its addresses not yet set.
func newKey(tb testing.TB) *Relay {
	tb.Helper()
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		tb.Fatalf("relaycoretest: %v", err)
	}
	return &Relay{Key: "rpc_" + hex.EncodeToString(secret), Machine: identity.NewMachineID()}
}

// serveAs runs r's relay on ls, compose.Serve's context made from base.
func serveAs(tb testing.TB, base context.Context, ls compose.Ports, hc *http.Client, r *Relay) *Relay {
	tb.Helper()
	configure.Do(func() {
		if flag.CommandLine.Lookup(config.ProxyServerPort) == nil {
			args := os.Args
			os.Args = os.Args[:1] // the configuration parses the process's argv; a test's flags are testing's
			config.SetDefaultFlags()
			os.Args = args
		}
		viper.Set("tcp.enabled", true)
		viper.Set("termination.grace.periodseconds", 1)
	})
	r.GRPC, r.Proxy, r.Internal = ls.GRPC.Addr().String(), ls.Proxy.Addr().String(), ls.Internal.Addr().String()

	ctx, cancel := context.WithCancel(base)
	done := make(chan error, 1)
	frontends := []frontend.Frontend{httpingress.Frontend{}, sni.Frontend{}}
	go func() {
		done <- compose.Serve(ctx, slog.New(slog.DiscardHandler), ls, frontends, token{r.Key, r.Machine})
	}()
	ready := make(chan error, 1)
	go func() {
		res, err := hc.Get("http://" + r.Internal + "/ready")
		if err == nil {
			_ = res.Body.Close()
		}
		ready <- err
	}()
	select {
	case err := <-done:
		cancel()
		tb.Fatalf("relaycoretest: the relay core did not start: %v", err)
	case err := <-ready:
		if err != nil {
			cancel()
			tb.Fatalf("relaycoretest: the relay core is not ready: %v", err)
		}
	}
	tb.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				tb.Errorf("relaycoretest: the relay core ended: %v", err)
			}
		case <-time.After(30 * time.Second):
			tb.Errorf("relaycoretest: the relay core did not stop within 30 s")
		}
	})
	return r
}

// token is the test relay's provider: its one token is machine m, its own
// account; any other token is unknown.
type token struct {
	key string
	m   identity.MachineID
}

func (token) Name() string { return keyfile.ProviderName }

func (t token) Authenticate(_ context.Context, c identity.Credential) (identity.Principal, error) {
	if c.Token == "" || c.Token != t.key {
		return identity.Principal{}, identity.ErrUnknownCredential
	}
	return identity.Principal{Owner: string(t.m), Machine: t.m, Subject: string(t.m), CacheTTL: keyfile.CredentialCacheTTL}, nil
}
