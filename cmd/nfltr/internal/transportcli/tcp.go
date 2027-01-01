// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/relay/client/agent"
)

// tcpFlags holds the parsed flag values of a tcp service entry of nfltr up's agent:.
type tcpFlags struct {
	server, name, tlsCert, tlsKey, tlsCA, labels, forward *string
	keepalive, transport                                  string
	useTLS, verbose, e2ee                                 *bool
	retries, retryWait, port, duration                    *int
}

// newTCPFlagSet registers every flag of a tcp service entry of nfltr up's agent: on a new flag set.
func newTCPFlagSet() (*flag.FlagSet, *tcpFlags) {
	fs := flag.NewFlagSet("tcp", flag.ContinueOnError)
	v := &tcpFlags{}
	v.server = cliutil.ServerFlag(fs,
		"relay gRPC `address` (host:port)")
	v.name = cliutil.AgentName(fs, cliutil.EnvOrDefault("AGENT_ID", cliutil.EnvOrDefault("AgentID", cliutil.DefaultAgentID())),
		"agent identity")
	v.useTLS = fs.Bool("tls", cliutil.EnvOrBool("RPC_TLS", true),
		"enable TLS")
	cliutil.KeepaliveFlagVar(fs, &v.keepalive)
	cliutil.TransportFlagVar(fs, &v.transport)
	v.tlsCert = fs.String("tls-cert", cliutil.EnvOrDefault("NFLTR_TLS_CERT_FILE", ""), "client cert `file` for mTLS")
	v.tlsKey = fs.String("tls-key", cliutil.EnvOrDefault("NFLTR_TLS_KEY_FILE", ""), "client key `file` for mTLS")
	v.tlsCA = fs.String("tls-ca", cliutil.EnvOrDefault("NFLTR_TLS_CA_FILE", ""), "CA bundle `file`")
	v.verbose = fs.Bool("verbose", cliutil.EnvOrBool("VERBOSE", false),
		"verbose logging")
	v.retries = fs.Int("retries", cliutil.EnvOrDefaultInt("CONNECT_RETRIES", 12),
		"retry `attempts`")
	v.retryWait = fs.Int("retry-wait", cliutil.EnvOrDefaultInt("RETRY_WAIT", 5),
		cliutil.RetryWaitUsage)
	v.labels = fs.String("labels", cliutil.EnvOrDefault("NFLTR_LABELS", ""),
		"comma-separated `key=value` labels for fleet matching (e.g. fleet=web,zone=us-east)")
	v.forward = fs.String("forward", cliutil.EnvOrDefault("NFLTR_TCP_FORWARD", ""),
		"forward TCP connections to `host:port` instead of localhost:<port>")
	v.e2ee = fs.Bool("e2ee", cliutil.EnvOrBool("NFLTR_E2EE", true),
		"end-to-end TLS in organisation mode (needs this machine enrolled: nfltr join): the agent serves its machine certificate and admits a client of the organisation an access rule lets use the port (nfltr access allow); a session that is not end to end encrypted is refused (the relay could read it); --e2ee=false serves plain sessions only")
	v.port = fs.Int("port", -1,
		"local TCP `port` to expose (alternative to positional <port>; 0: none, with --forward)")
	v.duration = fs.Int("duration", cliutil.EnvOrDefaultInt("DURATION", 0),
		"maximum runtime in `seconds` (0=unlimited)")

	return fs, v
}

// TCPFlagSet returns the flags of a tcp service entry of nfltr up's agent:, for callers that map their own
// option names onto them (`nfltr up`).
func TCPFlagSet() *flag.FlagSet {
	fs, _ := newTCPFlagSet()
	return fs
}

// TCPService is a parsed, validated tcp service entry of nfltr up's
// agent: (its services table takes Agent's target, Port and Forward).
type TCPService struct {
	Agent   agent.Config
	Port    int
	Forward string
}

// FlagError is a flag parsing error; the flag package has already written it
// and the usage to the flag set's output.
type FlagError struct{ Err error }

// Error is the flag package's message.
// allow:wrapper — the error interface.
func (e FlagError) Error() string { return e.Err.Error() }
func (e FlagError) Unwrap() error { return e.Err }

// ParseTCPArgs parses and validates a tcp service entry of nfltr up's agent: arguments, writing flag
// errors and usage to out. It does not connect.
func ParseTCPArgs(args []string, out io.Writer) (*TCPService, error) {
	return parseTCPArgs(args, out, true)
}

// ParseTCPNoCredentialArgs is ParseTCPArgs for a capability address's
// service, which an agent may serve with no account (anonymously).
func ParseTCPNoCredentialArgs(args []string, out io.Writer) (*TCPService, error) {
	return parseTCPArgs(args, out, false)
}

func parseTCPArgs(args []string, out io.Writer, credential bool) (*TCPService, error) {
	fs, v := newTCPFlagSet()
	fs.SetOutput(out)
	args = cliutil.ReorderArgs(fs, args)

	if err := cliutil.ParseFlags(fs, args); err != nil {
		return nil, FlagError{err}
	}
	cliutil.ResolveAgentID(v.name)
	liveness, err := cliutil.Liveness(v.keepalive)
	if err != nil {
		return nil, err
	}
	transport, err := cliutil.Transport(v.transport)
	if err != nil {
		return nil, err
	}

	// Resolve port: --port flag takes precedence; fall back to positional arg.
	var portNum int
	switch {
	case *v.port >= 0:
		portNum = *v.port
	case fs.NArg() >= 1:
		var err error
		portNum, err = strconv.Atoi(fs.Arg(0))
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", fs.Arg(0))
		}
	default:
		return nil, errors.New("port number required: tcp: <port>")
	}

	// Port 0 is valid with --forward.
	if portNum < 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %d", portNum)
	}

	// An identity provider's token (--token-file) is the credential
	// instead of this machine's certificate.
	tokenFile := cliutil.TokenFile()
	machine := machinecli.For(*v.server, *v.useTLS, *v.tlsCert != "" || tokenFile != "")
	if credential && *v.tlsCert == "" && machine == nil && tokenFile == "" {
		return nil, errors.New("no credential for the relay: enrol this machine: " + machinecli.FirstFix() + "; or authenticate with a client certificate (--tls-cert)")
	}

	level := slog.LevelInfo
	if *v.verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	// When --forward is set, E2EE sessions reverse-proxy to the forwarded
	// address rather than localhost (the agent has no local listener).
	backendURL := fmt.Sprintf("http://localhost:%d", portNum)
	if *v.forward != "" {
		backendURL = fmt.Sprintf("http://%s", *v.forward)
	}

	cfg := agent.Config{
		ServerAddr:     *v.server,
		AgentID:        *v.name,
		TLS:            *v.useTLS,
		TCPTunnel:      true,
		TCPForwardAddr: *v.forward,
		Retries:        cliutil.ConnectAttempts(*v.retries),
		RetryWait:      *v.retryWait,
		Logger:         logger,
		Capabilities:   []string{"tcp"},
		Liveness:       liveness,
		Transport:      transport,
		TokenFile:      tokenFile,
		Routes: []agent.Route{
			{Backend: backendURL},
		},
	}

	// mTLS
	if *v.tlsCert != "" && *v.tlsKey != "" {
		tlsCfg, err := cliutil.BuildMTLSConfig(*v.tlsCert, *v.tlsKey, *v.tlsCA)
		if err != nil {
			return nil, fmt.Errorf("mTLS config: %w", err)
		}
		cfg.TLSConfig = tlsCfg
	}
	// The machine certificate, when held for this relay, is the credential.
	if machine != nil {
		cfg.TLSConfig = machine.RelayTLS(false)
	}

	// End-to-end encryption is organisation mode: the organisation's TLS,
	// the port's bytes; a plain session is refused (E2EE_REQUIRED).
	e2ee := *v.e2ee
	cfg.TCPE2EEOnly = e2ee
	// Its sessions go only to a target this agent fixed: the relay names a
	// session's target (agent.ErrE2EENoFixedTarget),
	// and a plain tunnel's relay must not reach the agent's network either.
	// TestParseTCPArgsE2EEFixesTarget.
	// Port 0 names none.
	if *v.forward == "" && portNum > 0 {
		cfg.TCPForwardAddr = net.JoinHostPort("localhost", strconv.Itoa(portNum))
	}
	return &TCPService{Agent: cfg, Port: portNum, Forward: *v.forward}, nil
}
