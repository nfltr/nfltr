// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"os"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

// config holds all runtime configuration for the tunnel agent.
type Config struct {
	Server           string        // gRPC server address host:port
	AgentID          string        // unique agent identity
	Replace          bool          // --replace (nfltr http): take the agent over from another process on this machine (agenthold)
	Routes           string        // routing spec: bare URL = default, name=url = prefix route
	TLS              bool          // enable TLS for gRPC (one-way)
	TLSCert          string        // client certificate file for mTLS
	TLSKey           string        // client key file for mTLS
	TLSCA            string        // CA bundle file for server certificate verification
	HealthAddr       string        // health HTTP endpoint address
	Duration         int           // max runtime in seconds (0 = unlimited)
	Timeout          int           // local service request timeout in seconds
	Retries          int           // connection retry attempts
	Drain            time.Duration // at a stop, let the open TCP sessions run this long (agent.Config.Drain)
	RetryWait        int           // --retry-wait (cliutil.RetryLoopWaitUsage)
	SkipVerify       bool          // skip TLS verification for the local service
	RewriteHost      bool          // --host-header rewrite: the service gets its own host as Host, not the public one
	Verbose          bool          // enable verbose per-request logging
	QuietStart       bool          // no start log (version, server, health, timeout, routes): nfltr share, whose output is its share
	Share            bool          // request a public share URL after connecting
	HTTPAddr         string        // HTTP address of the relay for the share API
	DotFiles         bool          // --dotfiles: a directory target serves names starting with a dot
	BasicAuth        string        // optional Basic Auth credentials "user:password"
	AllowPaths       []string      // optional: forward only these path prefixes ("/github"); others get 404
	ShareAuth        string        // optional Basic Auth for share URL visitors: "user:password"
	ShareIPAllowlist string        // optional comma-separated IP/CIDR allowlist for share URL visitors
	ShareBearer      string        // optional Bearer token for share URL API/curl visitors
	ShareHeaders     []string      // optional required headers for share URL visitors "Name=Value"
	SharePreset      string        // optional share workflow preset: public, review, or webhook
	ShareTTL         string        // optional share lifetime without a visit (the relay caps it)
	ShareLogin       bool          // share visitors must sign in as the owner (or ShareLoginAllow)
	ShareLoginAllow  string        // optional comma-separated emails a sign-in share also admits
	Labels           string        // optional key=value,key=value labels for fleet matching
	TCPForwardAddr   string        // optional local host:port exposed through the same agent's TCP tunnel
	EnableTCPTunnel  bool          // keep the auxiliary ConnectTCP sidecar alive without overriding target addresses
	Record           bool          // capture requests/responses to a file
	RecordFile       string        // output file for captured traffic (JSON)
	Intercept        bool          // live-print request/response summaries to stderr
	E2EE             bool          // enable E2EE TLS termination
	TLSPassthrough   bool          // --mode passthrough: E2EE sessions go to TCPForwardAddr as TLS bytes; the service ends TLS
	E2EECert         string        // TLS certificate file for E2EE
	E2EEKey          string        // TLS key file for E2EE
	ACMEDomain       string        // ACME domain for Let's Encrypt E2EE certificates
	Capabilities     []string      // agent capabilities sent via x-agent-capabilities header

	// Liveness (--keepalive) is the heartbeat asked of the relay and the
	// wait past the interval it states; zero is agentwire.LivenessDefault.
	Liveness agentwire.Liveness
	// Transport (--transport) is the agent link's toward a relay that
	// takes it (agent.Transports); "" is tcp.
	Transport string

	// OnShareIssued, when set, is called once with the share request's
	// result (no URL on failure).
	OnShareIssued func(ShareIssueResult)
	// OnShareExpired, when set, hears that a share URL ended: no visit
	// within its lifetime (watchShare); service is the http service's
	// name, "" for the agent's own share.
	OnShareExpired func(service, url string)

	// OnConnected, when set, is called once after the first connection,
	// after any share request, with the relay-resolved agent ID.
	OnConnected func(agentID string)

	// Services, when set, makes the agent serve these named services under
	// its identity (services.go); Routes then names their http services
	// and Share is unused (each service asks for its own).
	Services []ServiceSpec
	// OnAgent, when set, is called with each agent the run makes, before
	// it connects (nfltr up's health labels: SetLabels).
	OnAgent func(agent.Agent)
	// OnServiceShare, when set, is called once per service share request.
	OnServiceShare func(service string, r ShareIssueResult)
	shareService   string // the service a share request is for
}

func Run(ctx context.Context, cfg *Config) error {
	var healthy atomic.Bool
	healthSrv, healthAddr := startHealthServer(cfg.HealthAddr, &healthy)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = healthSrv.Shutdown(shutCtx)
	}()

	logf := log.Printf
	if cfg.QuietStart {
		logf = func(string, ...any) {}
	}
	logf("nfltr %s starting", buildVersion)
	logf("  agent-id:     %s", cfg.AgentID)
	host, port := ParseGRPCServer(cfg.Server)
	logf("  server:       %s:%d (tls=%v)", host, port, cfg.TLS)
	logf("  health:       %s", cmp.Or(healthAddr, "none ("+cfg.HealthAddr+" is taken)"))
	logf("  timeout:      %ds", cfg.Timeout)
	if cfg.Duration > 0 {
		logf("  duration:     %ds", cfg.Duration)
	}
	cfg.Retries = cliutil.ConnectAttempts(cfg.Retries)
	restore, err := serveDirTargets(cfg)
	if err != nil {
		return err
	}
	defer restore()
	if len(cfg.Services) > 0 {
		cfg.Routes = serviceRoutes(cfg.Services)
	}
	routes := parseRoutes(cfg.Routes)
	for prefix, u := range routes {
		if prefix == "" {
			logf("  route:        (default) → %s", u)
		} else {
			logf("  route:        /%s/ → %s", prefix, u)
		}
	}

	// ── Startup header ──
	// Print version early so there is immediate feedback while connecting.
	// Agent ID and Forwarding URL are printed after the first successful
	// connection, when the server has resolved the scoped agent identity.
	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "%s                  %s\n", cliutil.Bold("nfltr"), cliutil.Dim(buildVersion))
	fmt.Fprintln(os.Stderr)

	t, err := newTunnelRun(cfg, routes, &healthy)
	if err != nil {
		return err
	}
	defer t.close()
	runCtx := ctx
	if cfg.Duration > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(cfg.Duration)*time.Second)
		defer cancel()
	}
	// The agent reconnects by itself; this loop starts a new one when its
	// first connection fails or a retryable error ended it.
	err = retryLoop(runCtx, time.Duration(cfg.RetryWait)*time.Second, t.runAgent)
	if cfg.Duration > 0 && ctx.Err() == nil && runCtx.Err() != nil {
		log.Printf("Duration reached. Processed %d requests.", t.transport.served.Load())
		return nil
	}
	return err
}

// retryLoop wraps a long-running function with automatic reconnection on
// retryable errors (cliutil.RetryLoop).
func retryLoop(ctx context.Context, initialWait time.Duration, fn func(ctx context.Context) error) error {
	return cliutil.RetryLoop(ctx, initialWait, fn)
}
