// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/localendpoint"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// TCPConnectConfig is a parsed connect: mapping of nfltr up, whose keys
// are these flags (nfltr forward is one mapping).
type TCPConnectConfig struct {
	Server, Listen, PinCert string
	// TLSCert and TLSKey are a client certificate the relay's mTLS
	// identity provider authenticates (instead of the machine certificate).
	TLSCert, TLSKey string
	// Plain (--plain, plain: true) reaches a plain service on purpose from
	// an enrolled machine, whose sessions are otherwise in organisation
	// mode (ClientOrg).
	Plain bool
	// Direct asks for direct paths (--direct, direct:; org_direct.go).
	Direct          agent.DirectMode
	DirectSet       bool // --direct given (off included): org_direct does not apply
	UseTLS, Verbose bool
	// Org (org:) is the organisation of the target, "" this machine's own.
	Org string
	// Target is the mapping's target (parseTarget).
	Target Dest
	// UDP are a udp: listen's keys (Listen udp:host:port).
	UDP UDPListen
}

// TCPConnectFlagSet is the connect: mapping keys as flags bound to c
// (defaults from the environment).
func TCPConnectFlagSet(c *TCPConnectConfig) *flag.FlagSet {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	cliutil.ServerFlagVar(fs, &c.Server,
		"relay `address` (host:port)")
	fs.StringVar(&c.Listen, "listen", ":0", "local `endpoint` to listen on: host:port (e.g. :5432; a host-less :PORT binds 127.0.0.1, name a host such as 0.0.0.0 to serve other machines), udp:host:port (a datagram listener for a udp service), unix:<path> (a 0600 socket in a directory only you can write to) or pipe:<name> (Windows named pipe, current user only)")
	fs.BoolVar(&c.UseTLS, "tls", cliutil.EnvOrBool("RPC_TLS", true),
		"use TLS for server connection")
	fs.StringVar(&c.PinCert, "cert-sha256", "",
		"accept only the relay certificate with this SHA-256 `fingerprint` (as nfltr relay serve prints it; colons and a SHA256: prefix are optional). Without it a pin saved by nfltr login --relay --cert-sha256 applies")
	fs.BoolVar(&c.Plain, "plain", false,
		"open plain sessions (the relay can read them) on purpose: on a machine enrolled in an organisation every session is otherwise end-to-end encrypted in organisation mode, TLS with the organisation's machine the target names (a service not in organisation mode, or not that machine, fails the session; pipe: exit 7). A machine not enrolled opens plain sessions")
	fs.StringVar(&c.Org, "org", "", OrgUsage)
	fs.Var(DirectFlag{M: &c.Direct, Was: &c.DirectSet}, "direct", DirectUsage)
	fs.BoolVar(&c.Verbose, "verbose", cliutil.EnvOrBool("VERBOSE", false),
		"log each connection's open and close (failures are always logged)")
	fs.StringVar(&c.TLSCert, "tls-cert", cliutil.EnvOrDefault("NFLTR_TLS_CERT_FILE", ""), "client certificate `file` the relay's mTLS identity provider authenticates (with --tls-key; instead of the machine certificate)")
	fs.StringVar(&c.TLSKey, "tls-key", cliutil.EnvOrDefault("NFLTR_TLS_KEY_FILE", ""), "client key `file` for --tls-cert")
	UDPFlagVars(fs, &c.UDP)
	return fs
}

// ParseTCPConnectArgs parses and validates a connect: mapping as a
// command line (flag errors to out); it binds and dials nothing.
func ParseTCPConnectArgs(args []string, out io.Writer) (*TCPConnectConfig, error) {
	c := &TCPConnectConfig{}
	fs := TCPConnectFlagSet(c)
	fs.SetOutput(out)
	if err := cliutil.ParseFlags(fs, cliutil.ReorderArgs(fs, args)); err != nil {
		return nil, err
	}
	c.Server = strings.TrimSpace(c.Server)
	if c.PinCert != "" {
		pin, err := relaytrust.ParsePin(c.PinCert)
		if err != nil {
			return nil, fmt.Errorf("--cert-sha256: %w", err)
		}
		c.PinCert = pin
	}
	kind, _, err := localendpoint.Parse(c.Listen)
	if err != nil {
		return nil, fmt.Errorf("--listen: %w", err)
	}
	if kind != localendpoint.UDP && c.UDP.set() {
		return nil, errors.New("allow_sources, udp_idle, udp_max_flows, udp_queue and max_datagram are a udp: listen's")
	}
	t, err := parseTarget(fs.Args())
	if err != nil {
		return nil, err
	}
	if c.Target, err = t.InOrg(c.Org); err != nil {
		return nil, err
	}
	if c.Org != "" && c.Plain {
		return nil, ErrOrgNeedsOrg
	}
	return c, nil
}

// parseTarget reads a mapping's target: a dial name or an nf1 address
// (ParseDest). nfltr up's tcp service without agent: is its own agent
// named like the service, dialled as <machine>/<service> like any other.
func parseTarget(args []string) (Dest, error) {
	if len(args) != 1 {
		return Dest{}, errors.New(svcname.Usage)
	}
	return ParseDest(args[0])
}

// DialConfig is the nfnet configuration of a client of the relay at server
// (its HTTP address, host:port): TLS verified by relayTLSConfig (pinCert,
// else the saved pin) unless useTLS is false; one credential, chosen once:
// clientCert (--tls-cert) when given, else the identity
// provider's token (--token-file, cliutil.TokenFile), else this machine's
// account certificate for server (machinecli.For). org is organisation
// mode (ClientOrg), nil plain. Direct paths ask the relay at server for
// this machine's public address, on its QUIC port of the same number.
func DialConfig(server string, useTLS bool, pinCert string, clientCert *tls.Certificate, org *orgid.Identity) nfnet.Config {
	cfg := AddressDialConfig(server, useTLS, pinCert)
	cfg.Org = org
	if !useTLS {
		return cfg
	}
	switch machine := machinecli.For(server, useTLS, false); {
	case clientCert != nil:
		cfg.ClientCert = func() (*tls.Certificate, error) { return clientCert, nil }
	case cliutil.TokenFile() != "":
		// An identity provider's token (--token-file) is the credential; an
		// unreadable one presents none, and the relay refuses the session.
		cfg.Token, _ = cliutil.Token()
	case machine != nil:
		get := machine.TLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}).GetClientCertificate
		cfg.ClientCert = func() (*tls.Certificate, error) { return get(nil) }
	}
	return cfg
}

// AddressDialConfig is DialConfig with no credential, a capability
// address's (nf1...: the address carries its own trust): it reads no
// account file, a lookup an address dial threw away on its way to the
// first byte (BenchmarkAddressDialConfig).
func AddressDialConfig(server string, useTLS bool, pinCert string) nfnet.Config {
	cfg := nfnet.Config{Relay: server, Plaintext: !useTLS}
	if useTLS {
		cfg.RelayTLS = relayTLSConfig(server, pinCert)
	}
	return cfg
}

// relayTLSConfig verifies the relay at serverAddr (host:port) by its name
// or the saved relay pin (relaytrust.PinEnv, `nfltr login --relay
// --cert-sha256`), as every other client does; with pinnedFingerprint
// (--cert-sha256) only that certificate is accepted.
func relayTLSConfig(serverAddr, pinnedFingerprint string) *tls.Config {
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		host = serverAddr
	}
	cfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}
	if pinnedFingerprint == "" {
		return relaytrust.WithPin(cfg, os.Getenv(relaytrust.PinEnv))
	}
	cfg.InsecureSkipVerify = true                             //nolint:gosec // cert pinning replaces CA verification
	cfg.VerifyConnection = certPinVerifier(pinnedFingerprint) // not VerifyPeerCertificate, which a resumed session skips
	return cfg
}

// certPinVerifier returns a VerifyConnection function that accepts only the
// leaf certificate whose fingerprint is pinned (relaytrust.ParsePin); a
// malformed pin accepts nothing.
func certPinVerifier(pinned string) func(tls.ConnectionState) error {
	want, err := relaytrust.ParsePin(pinned)
	return func(cs tls.ConnectionState) error {
		if err != nil {
			return fmt.Errorf("--cert-sha256: %w", err)
		}
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("no certificate presented by peer")
		}
		if got := relaytrust.Fingerprint(cs.PeerCertificates[0].Raw); got != want {
			return fmt.Errorf("certificate fingerprint mismatch: the relay presented %s, --cert-sha256 is %s", got, want)
		}
		return nil
	}
}

// SameRelay is whether relay (host:port, a relay's HTTP address) is the
// address's relay R; the HTTPS port 443 is the same as none.
func SameRelay(a capaddr.Address, relay string) bool {
	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ":443")) }
	return norm(a.Relay) == norm(relay)
}
