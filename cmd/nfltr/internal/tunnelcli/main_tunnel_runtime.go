// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/internal/platform/metrics"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// tunnelRun is one Run of the HTTP tunnel: the relay SDK's agent
// (client/agent, as nfltr serve and wg run), which reconnects and
// moves off a leaving relay replica make-before-break, and what nfltr http
// adds around it: the banner and share on the first connection, the
// health endpoint, E2EE set up once, the per-request filters.
type tunnelRun struct {
	cfg       *Config
	routes    routeMap
	transport *tunnelTransport
	e2ee      *agent.E2EESetup // nil: TLS does not end on the agent
	healthy   *atomic.Bool
	regs      registrations // connections up
	began     bool          // the start began, with the first connection (under cfgMu)
	started   chan struct{} // closed once the start is over: the shares are known (tunnel_start.go)
	logger    *slog.Logger
	// cfgMu guards what a connection writes into cfg (connected): the
	// resolved agent ID and the services as accepted.
	cfgMu sync.Mutex
	// shares are the services' shares, as issued by the start.
	shares map[string]ShareIssueResult
	// request asks the relay for a share; nil: RequestShareURL (a test's own).
	request func(context.Context, *Config) ShareIssueResult
	// watchCtx ends with the run (close): the shares' checks (watchShare).
	watchCtx context.Context
	endWatch context.CancelFunc
	watches  sync.WaitGroup
	// requested is the agent ID each connection asks for: the relay may
	// resolve it to another (connected keeps that one in cfg.AgentID for
	// the banner and shares), which a credential may not ask for itself
	// (pubcheck 2026-11-18: a redial with the resolved ID was refused
	// "agent name not allowed for this credential").
	requested string
	// machineID is the machine whose certificate the agent presents ("": none, a client certificate or no account).
	machineID string
	// table is the last connection's services table, whose direct paths
	// the next one continues (agent.ServiceTable.Continue).
	tableMu sync.Mutex
	table   *agent.ServiceTable
}

// newTunnelRun sets up what lasts across connections: E2EE (the agent's
// certificate and each service's own, so their fingerprints stay what
// clients pinned) and the request filters.
func newTunnelRun(cfg *Config, routes routeMap, healthy *atomic.Bool) (*tunnelRun, error) {
	t := &tunnelRun{cfg: cfg, routes: routes, healthy: healthy, requested: cfg.AgentID, started: make(chan struct{}),
		logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))}
	t.watchCtx, t.endWatch = context.WithCancel(context.Background())
	// --e2ee-cert/--e2ee-key or --acme-domain implies --e2ee.
	if cfg.E2EECert != "" && cfg.E2EEKey != "" || cfg.ACMEDomain != "" {
		cfg.E2EE = true
	}
	if cfg.E2EE {
		var err error
		switch {
		case cfg.ACMEDomain != "":
			t.e2ee, err = agent.NewACMEE2EESetup(cfg.AgentID, []string{cfg.ACMEDomain}, "", "", t.logger)
		case cfg.E2EECert != "" && cfg.E2EEKey != "":
			t.e2ee, err = agent.NewE2EESetup(cfg.AgentID, cfg.E2EECert, cfg.E2EEKey, t.logger)
		case cfg.Share || anyServiceShare(cfg.Services):
			// A share's host name is under the relay's domain, which gives
			// agents no certificate (by design, custom domains only): the
			// relay ends its TLS, so the agent claims no E2EE for it
			// (TestShareWithoutAgentCertificateIsRelayTerminated).
			cfg.E2EE = false
			log.Printf("share URL: the relay ends its TLS and can read its traffic; --e2ee-cert/--e2ee-key with a certificate for the share's host name end it on this agent")
		default:
			t.e2ee, err = agent.NewE2EESetup(cfg.AgentID, cfg.E2EECert, cfg.E2EEKey, t.logger)
		}
		if err != nil {
			return nil, fmt.Errorf("e2ee setup: %w", err)
		}
	}
	if err := setupServiceCerts(cfg, t.logger); err != nil {
		return nil, fmt.Errorf("e2ee setup: %w", err)
	}
	tr, err := newTunnelTransport(cfg)
	if err != nil {
		return nil, err
	}
	t.transport = tr
	return t, nil
}

func (t *tunnelRun) close() {
	t.endWatch()
	t.watches.Wait()
	t.transport.close()
}

// sdkConfig is the relay SDK's config of one agent: the requested agent
// ID, never the one a relay resolved it to.
func (t *tunnelRun) sdkConfig() agent.Config {
	cfg := t.cfg
	host, port := ParseGRPCServer(cfg.Server)
	return agent.Config{
		ServerAddr:             net.JoinHostPort(host, strconv.Itoa(port)),
		AgentID:                t.requested,
		Routes:                 agentRoutes(t.routes),
		TLS:                    cfg.TLS,
		Retries:                cfg.Retries,
		Drain:                  cfg.Drain,
		RetryWait:              cfg.RetryWait,
		RequestTimeout:         cfg.Timeout,
		SkipVerify:             cfg.SkipVerify,
		RewriteHost:            cfg.RewriteHost,
		Capabilities:           advertisedCapabilities(cfg.Capabilities, t.routes),
		Concurrency:            envOrDefaultInt("CONCURRENCY", 20),
		Liveness:               cfg.liveness(),
		Transport:              cfg.Transport,
		HeartbeatRecvThreshold: envOrDuration("NFLTR_HEARTBEAT_RECV_THRESHOLD", 0),
		Logger:                 t.logger,
		TokenFile:              cliutil.TokenFile(), // --token-file: the credential instead of the machine certificate
	}
}

// runAgent runs one agent until it stops: Connect's error, or the error
// that ended it (non-retryable) once connected.
func (t *tunnelRun) runAgent(ctx context.Context) error {
	cfg := t.cfg
	sdk := t.sdkConfig()
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		tlsCfg, err := BuildMTLSConfig(cfg.TLSCert, cfg.TLSKey, cfg.TLSCA)
		if err != nil {
			return cliutil.InvalidConfig(fmt.Errorf("mTLS config: %w", err))
		}
		sdk.TLSConfig = tlsCfg
	}
	// The machine certificate, when held for this relay, is the
	// credential (machinecli.ErrRefused ends the run).
	t.machineID = ""
	refusal := func(err error) error { return err }
	labels := serviceFactLabels(ParseLabels(cfg.Labels), cfg.Services)
	if mc := machineCredential(cfg); mc != nil {
		refusal = mc.Refusal
		mc.Run(ctx, t.logger)
		sdk.TLSConfig, t.machineID = mc.RelayTLS(false), mc.MachineID() // cfg.SkipVerify is the local service's
		labels = machineLabel(labels, mc.Name())
	}
	if _, err := agent.NewTunnelHandler(agent.Config{Routes: sdk.Routes}); err != nil {
		return cliutil.InvalidConfig(fmt.Errorf("routes: %w", err))
	}
	a := agent.New(sdk,
		agent.WithLabels(labels),
		agent.WithMetadata(t.metadata()...),
		agent.WithBackendTransport(t.transport.wrap),
		agent.WithConnected(t.connected),
		agent.WithLinkObserver(metrics.AgentLinkObserver),
	)
	if cfg.OnAgent != nil {
		cfg.OnAgent(a)
	}
	defer metrics.TrackAgent(a.Stats)()
	if err := a.Connect(ctx); err != nil {
		if e := servicesRefused(err, len(cfg.Services) > 0); e != err {
			return e
		}
		return refusal(err)
	}
	<-a.Done()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return refusal(a.Err())
}

// servicesRefused is a services agent's FailedPrecondition refusal as
// invalid configuration, any other error unchanged. A generation refusal
// (this nfltr or the relay too old, connend.FatalVersion) stays itself:
// its message names what to update (TestServicesRefusedKeepsVersionRefusals).
func servicesRefused(err error, services bool) error {
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.FailedPrecondition || !services {
		return err
	}
	if class, _ := cliutil.FatalClassOf(err); class == cliutil.FatalVersion {
		return err
	}
	return cliutil.InvalidConfig(fmt.Errorf("the relay refused the services: %s", st.Message()))
}

// agentRoutes are the routes as the SDK takes them; a services agent
// without http services has none (every request 404).
func agentRoutes(routes routeMap) []agent.Route {
	out := []agent.Route{}
	for prefix, u := range routes {
		out = append(out, agent.Route{Prefix: prefix, Backend: u.String()})
	}
	return out
}

// metadata is what each connection declares beyond the SDK's own keys:
// the services with their addresses' registration proofs, and the E2EE fingerprint (none while an --acme-domain
// certificate is not issued: the relay learns it at the first handshake).
func (t *tunnelRun) metadata() []string {
	var md []string
	if len(t.cfg.Services) > 0 {
		md = append(md, agentservices.Header, servicesDecl(t.cfg.Services))
		md = append(md, servicesRegs(t.cfg.Services)...)
	}
	if t.e2ee != nil {
		if fp := t.e2ee.Fingerprint(); fp != "" && !strings.HasPrefix(fp, "ACME:") {
			md = append(md, "x-tls-fingerprint", fp)
		}
	}
	return md
}

// connected sees each connection the relay accepted (agent.WithConnected)
// and says what its TCP streams serve, once the run's start is over; the
// first begins it (start). It never waits for the relay: nothing answers
// the relay's heartbeats before it returns.
func (t *tunnelRun) connected(c agent.Connection) (*agent.Tunnel, error) {
	t.cfgMu.Lock()
	defer t.cfgMu.Unlock()
	cfg := t.cfg
	if err := requireServicesAccepted(cfg, c.Header); err != nil {
		return nil, cliutil.Fatal(cliutil.FatalVersion, err) // a relay that cannot serve them; redialing finds the same one
	}
	if c.AgentID != "" && c.AgentID != cfg.AgentID {
		log.Printf("Resolved Agent ID: %s (requested %s)", c.AgentID, cfg.AgentID)
		cfg.AgentID = c.AgentID
	}
	tun, err := auxTunnel(cfg, t.e2ee, t.routes, c.HTTP)
	if errors.Is(err, errE2EENoGroups) {
		return nil, cliutil.InvalidConfig(err) // the relay's policy: a redial meets the same one
	}
	if err != nil {
		return nil, err
	}
	if tun != nil {
		t.continueTable(tun.Services)
		tun.Ready = func(ctx context.Context) {
			select {
			case <-t.started:
				requireServiceSharePolicies(tun.Services, t.shares)
			case <-ctx.Done():
			}
		}
	}
	t.regs.change(1)
	go func() {
		<-c.Done
		t.regs.change(-1)
		t.setHealthy()
	}()
	if t.began {
		t.showUp()
	} else {
		t.began = true
		t.watches.Go(func() { t.start(c.Header) })
	}
	return tun, nil
}

// continueTable gives a connection's table the last one's direct paths, so
// a session's re-attach after the old connection died finds it.
func (t *tunnelRun) continueTable(table *agent.ServiceTable) {
	if table == nil {
		return
	}
	t.tableMu.Lock()
	defer t.tableMu.Unlock()
	table.Continue(t.table)
	t.table = table
}

// auxTunnel is what a connection's TCP streams serve; nil: the SDK's own
// (HTTP on link sessions). Raw sessions dial a target only with
// --tcp-forward (its target, whatever the relay names) or EnableTCPTunnel
// (manage mode: the targets its relay manages, by design); --e2ee alone
// serves E2EE sessions and refuses raw ones, so a relay cannot reach the
// agent's network through it (guard
// TestAuxTunnelNeverDialsRelayNamedTarget).
func auxTunnel(cfg *Config, e2ee *agent.E2EESetup, routes routeMap, h http.Handler) (*agent.Tunnel, error) {
	if !needsAuxiliaryTunnel(cfg, e2ee) {
		return nil, nil
	}
	if len(cfg.Services) > 0 {
		table, err := serviceTable(cfg)
		if err != nil {
			return nil, err
		}
		return &agent.Tunnel{Services: table, E2EE: e2ee, HTTP: h}, nil
	}
	def := ""
	for prefix, u := range routes {
		if def = u.String(); prefix == "" {
			break
		}
	}
	raw := cfg.TCPForwardAddr != "" || cfg.EnableTCPTunnel
	return &agent.Tunnel{HTTP: h, RawTCP: raw, ForwardAddr: cfg.TCPForwardAddr, E2EE: e2ee, DefaultBackend: def}, nil
}

// banner prints what the first connection established and requests the
// shares (under the relay-resolved agent ID). The agent's share is asked
// for first, so a refusal (a relay without http.share_domain) is the first
// line, not under the banner (TestShareRefusalIsTheFirstLine).
func (t *tunnelRun) banner(header map[string][]string) {
	cfg := t.snapshot()
	shareResult := ShareIssueResult{}
	if cfg.Share {
		shareResult = t.askShare(cfg)
		t.watchShare(cfg, shareResult)
		if cfg.OnShareIssued != nil {
			cfg.OnShareIssued(shareResult)
		}
	}
	if vals := header["x-admin-message"]; len(vals) > 0 && vals[0] != "" {
		fmt.Fprintf(os.Stderr, "%s%s\n", bannerLabel("Notice"), cliutil.Yellow(vals[0]))
	}
	fmt.Fprintf(os.Stderr, "%s%s\n", bannerLabel("Agent ID"), cliutil.Bold(cfg.AgentID))
	if t.machineID != "" {
		fmt.Fprintf(os.Stderr, "%s%s\n", bannerLabel("Auth"), t.machineID+cliutil.Dim(" (machine certificate)"))
	} else if cfg.TLSCert != "" {
		fmt.Fprintf(os.Stderr, "%s%s\n", bannerLabel("Auth"), cliutil.Dim("mTLS certificate"))
	}
	printE2EEBanner(os.Stderr, t.routes)
	if t.e2ee != nil {
		fmt.Fprintf(os.Stderr, "%s%s\n", bannerLabel("Fingerprint"), cliutil.Dim(fingerprintLine(t.e2ee.Fingerprint())))
	}
	if cfg.TCPForwardAddr != "" {
		fmt.Fprintf(os.Stderr, "%s%s\n", bannerLabel("TCP sidecar"), cliutil.Dim(cfg.TCPForwardAddr))
	}
	printForwardingBanner(os.Stderr, buildTunnelURL(cfg), t.routes)
	if len(cfg.Services) > 0 {
		t.shares = requestServiceShares(cfg, t.askShare, t.watchShare)
	}
	if shareResult.URL != "" {
		printShareIssueDetails(os.Stderr, shareResult)
	}
	fmt.Fprintln(os.Stderr)
	if t.e2ee != nil {
		// The agent is the only hop that reads E2EE requests: --basic-auth
		// and the share's credentials are checked there too.
		if cfg.BasicAuth != "" {
			t.e2ee.RequireBasicAuth(cfg.BasicAuth)
		}
		if cfg.RewriteHost {
			t.e2ee.RewriteHost()
		}
		if _, err := requireIssuedSharePolicy(t.e2ee, shareResult); err != nil {
			log.Printf("WARNING: share URL: the agent cannot enforce the share's policy (%v); the relay refuses its end-to-end encrypted connections", err)
		}
	}
}

// liveness is --keepalive's agentwire.Liveness, the default when unset.
func (cfg *Config) liveness() agentwire.Liveness {
	if cfg == nil || cfg.Liveness == (agentwire.Liveness{}) {
		return agentwire.LivenessDefault
	}
	return cfg.Liveness
}

// buildTunnelURL constructs the public access URL from the server address
// and agent identity.
func buildTunnelURL(cfg *Config) string {
	return DefaultHTTPBase(cfg) + "/browse/" + cfg.AgentID + "/"
}

func needsAuxiliaryTunnel(cfg *Config, e2ee *agent.E2EESetup) bool {
	// Browser-oriented tunnels can require the auxiliary ConnectTCP sidecar for
	// either agent-side TLS termination (E2EE) or an explicitly requested raw
	// TCP capability like SSH/RDP via --tcp-forward.
	return e2ee != nil || cfg.TCPForwardAddr != "" || cfg.EnableTCPTunnel
}

// e2eeLines say who can read an http agent's paths, one of the two
// statements each: /browse/ and
// share links the relay, always (it ends their TLS, or a browser accepts its
// certificate for the share's name). Pinned sessions to the agent's own
// certificate are gone.
func e2eeLines() []string {
	return []string{"/browse/ and share links: " + cliutil.E2EEStatus(false)}
}

// printE2EEBanner prints e2eeLines for an agent with http routes; a
// services agent (nfltr serve: no /browse/ path, no share link) has none.
func printE2EEBanner(w io.Writer, routes routeMap) {
	if len(routes) == 0 {
		return
	}
	for i, l := range e2eeLines() {
		label := ""
		if i == 0 {
			label = "Encryption"
		}
		_, _ = fmt.Fprintf(w, "%s%s\n", bannerLabel(label), l)
	}
}

// bannerLabel is a banner line's label, padded so every value starts in
// one column, the share lines' (printShareIssueDetails)
// (TestBannerValuesShareOneColumn: Auth, Encryption and Forwarding were
// each in another).
func bannerLabel(label string) string {
	return cliutil.Dim(label) + strings.Repeat(" ", max(1, bannerColumn-len(label)))
}

const bannerColumn = len("Share URL              ")

func printForwardingBanner(w io.Writer, baseURL string, routes routeMap) {
	keys := make([]string, 0, len(routes))
	for key := range routes {
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return
	}

	label := bannerLabel("Forwarding")
	indent := bannerLabel("")
	sort.Slice(keys, func(i, j int) bool {
		if keys[i] == "" {
			return true
		}
		if keys[j] == "" {
			return false
		}
		return keys[i] < keys[j]
	})

	base := strings.TrimRight(baseURL, "/")
	for i, k := range keys {
		publicURL := baseURL
		if k != "" {
			publicURL = base + "/" + k + "/"
		}
		localURL := routes[k].String()
		pfx := label
		if i > 0 {
			pfx = indent
		}
		_, _ = fmt.Fprintf(w, "%s%s → %s\n", pfx, cliutil.Cyan(publicURL), localURL)
	}
}

// fingerprintLine is the banner's value for the agent's fingerprint fp: an
// ACME certificate not issued yet has none, and its placeholder is not one.
func fingerprintLine(fp string) string {
	if _, err := relaytrust.ParsePin(fp); err != nil {
		return "none: the ACME certificate is not issued yet (at the first TLS handshake)"
	}
	return fp
}
