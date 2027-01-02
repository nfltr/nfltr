// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
)

// httpFlags holds the `nfltr http` flag values that are not Config fields.
type httpFlags struct {
	mode, keepalive                  string
	transport, hostHeader            string
	noShare                          bool
	tokenFile                        string
	shareHeaders, routes, allowPaths StringSlice
}

// newHTTPFlagSet registers every `nfltr http` flag on a new flag set.
func newHTTPFlagSet(cfg *Config, v *httpFlags) *flag.FlagSet {
	fs := flag.NewFlagSet("nfltr http", flag.ContinueOnError)

	// Connection flags
	cliutil.ServerFlagVar(fs, &cfg.Server, "relay gRPC `address` (host:port)")
	cliutil.JobAgentVar(fs, &cfg.AgentID, "http", "agent identity")
	fs.BoolVar(&cfg.TLS, "tls", cliutil.EnvOrBool("RPC_TLS", true), "enable TLS for the gRPC connection")
	fs.BoolVar(&cfg.Replace, "replace", false, "take the agent over from another nfltr process serving it on this machine (that one exits 13); without it a second one is refused (exit 14)")
	cliutil.KeepaliveFlagVar(fs, &v.keepalive)
	cliutil.TransportFlagVar(fs, &v.transport)

	// mTLS flags
	fs.StringVar(&cfg.TLSCert, "tls-cert", cliutil.EnvOrDefault("NFLTR_TLS_CERT_FILE", ""), "client certificate `file` for mTLS")
	fs.StringVar(&cfg.TLSKey, "tls-key", cliutil.EnvOrDefault("NFLTR_TLS_KEY_FILE", ""), "client key `file` for mTLS")
	fs.StringVar(&v.tokenFile, "token-file", "", cliutil.TokenFileUsage)
	fs.StringVar(&cfg.TLSCA, "tls-ca", cliutil.EnvOrDefault("NFLTR_TLS_CA_FILE", ""), "CA bundle `file`")

	// Behavior flags
	RegisterSharedShareFlags(fs, cfg, &v.noShare, &v.shareHeaders)
	fs.BoolVar(&cfg.Verbose, "verbose", cliutil.EnvOrBool("VERBOSE", false), "enable verbose per-request logging")
	fs.StringVar(&cfg.HealthAddr, "health-addr", cliutil.EnvOrDefault("HEALTH_ADDR", DefaultHealthAddr), "health check HTTP endpoint `address`")
	fs.IntVar(&cfg.Duration, "duration", cliutil.EnvOrDefaultInt("DURATION", 0), "maximum runtime in `seconds` (0=unlimited)")
	fs.IntVar(&cfg.Timeout, "timeout", cliutil.EnvOrDefaultInt("REQUEST_TIMEOUT", 60), "local service request timeout in `seconds`")
	fs.IntVar(&cfg.Retries, "retries", cliutil.EnvOrDefaultInt("CONNECT_RETRIES", 12), "connection retry `attempts`")
	fs.IntVar(&cfg.RetryWait, "retry-wait", cliutil.EnvOrDefaultInt("RETRY_WAIT", 5), cliutil.RetryLoopWaitUsage)
	fs.StringVar(&v.hostHeader, "host-header", "preserve", "`Host` your service gets: preserve (the public host the visitor asked for) or rewrite (your service's own host, for dev servers and virtual hosts that accept only that); X-Forwarded-Host carries the public host either way")
	fs.BoolVar(&cfg.SkipVerify, "insecure-skip-verify", cliutil.EnvOrBool("INSECURE_SKIP_VERIFY", false), "skip TLS verification for local service")
	cliutil.SecretEnvStringVar(fs, &cfg.BasicAuth, "basic-auth", "NFLTR_BASIC_AUTH", "require HTTP Basic Auth `user:password` for all incoming requests (optional)")
	fs.StringVar(&cfg.Labels, "labels", cliutil.EnvOrDefault("NFLTR_LABELS", ""), "comma-separated `key=value` labels for fleet matching (e.g. fleet=web,zone=us-east)")
	fs.BoolVar(&cfg.Record, "record", cliutil.EnvOrBool("NFLTR_RECORD", false), "capture request/response traffic to a file for later replay; needs --mode inspectable")
	fs.StringVar(&cfg.RecordFile, "record-file", cliutil.EnvOrDefault("NFLTR_RECORD_FILE", ""), "output `file` for captured traffic (default: nfltr-capture-<timestamp>.json)")
	fs.BoolVar(&cfg.Intercept, "intercept", cliutil.EnvOrBool("NFLTR_INTERCEPT", false), "live-print request/response summaries to stderr (traffic inspector); needs --mode inspectable")
	RegisterSharedBrowserModeFlags(fs, cfg, &v.mode)
	fs.Lookup("mode").Usage = "tunnel mode: `verified`, `inspectable` or `passthrough` (preferred over --e2ee). passthrough: the relay and the agent pass the client's TLS on to your HTTPS service, which holds the certificate for the share host name"

	// Repeatable --route flag for path-based routing
	fs.Var(&v.routes, "route", "path route: `/prefix=port` or `/prefix=url` (repeatable); the prefix is stripped and the rest appended to the URL's path (/hook=http://localhost:9000/github sends /hook/x to /github/x); needs --mode inspectable")
	fs.Var(&v.allowPaths, "allow-path", "forward only requests under this path `/prefix` (repeatable; e.g. a single webhook endpoint); any other path gets 404 without reaching the local service. Every path by default. Turns off end-to-end TLS, since the agent must see each request")

	fs.BoolVar(&cfg.DotFiles, "dotfiles", false, "with a directory: serve names starting with a dot too (.well-known, but also .env and .git)")

	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `nfltr http — expose a local HTTP service

Usage:
  nfltr http [port|url|dir] [flags]

Arguments:
  [port]    Local port number (expands to http://localhost:PORT)
  [url]     Full local service URL (e.g. https://myapp.local:3000)
  [dir]     A directory to serve (a path starting with /, ./ or ../); names
            starting with a dot and links out of it are not served

  If omitted, defaults to http://localhost:8080.

Examples:
  nfltr http 8080                       Expose localhost:8080 (share URL included by default)
  nfltr http 8080 --no-share            Expose without a public share URL
  nfltr http ./public                   Serve a directory (static site)
  nfltr http 8080 --agent myapp         Custom agent name
  nfltr http 8080 --mode inspectable --route /api=3000     Multi-backend routing
  nfltr http 8080 --mode inspectable --route /api=3000 --route /ws=4000
  nfltr http 8000 --allow-path /github  Expose only the /github webhook endpoint
  nfltr http 3000 --basic-auth alice:secret    Protect with Basic Auth
  nfltr http 3000 --share-auth alice:s3cr3t                   Share URL with password
  nfltr http 3000 --share-bearer my-token                      Bearer token (API/curl)
  nfltr http 3000 --share-ip-allowlist 203.0.113.0/24          IP-restricted share
  nfltr http 3000 --mode inspectable --share-login             Share URL for signed-in visitors only
  nfltr http 3000 --share-header X-Api-Key=abc123              Required header
	nfltr http 3000 --share-preset review                        Auto-generate review credentials
	nfltr http 3000 --share-preset webhook --share-ttl 30m       Short-lived webhook share
  nfltr http 8080 --labels fleet=web,zone=us-east   Fleet labels
  nfltr http 3000 --mode inspectable --record                Capture traffic to file
  nfltr http 3000 --mode inspectable --intercept             Live request/response inspector
  nfltr http 3000 --mode inspectable --record --intercept    Both: capture + live view
	nfltr http 3000 --mode verified                  Explicit blind-relay mode
	nfltr http 3000 --mode inspectable               Explicit relay-visible mode
  nfltr http https://localhost:8443 --mode passthrough   TLS ends at your HTTPS service

  # Multi-backend: /api/* → :3000, /ws/* → :4000, everything else → :8080

Flags:
`)
		fs.PrintDefaults()
	}

	return fs
}

// HTTPFlagSet returns the `nfltr http` flags, for callers that map their own
// option names onto them (`nfltr up`).
// allow:wrapper — exports the unexported flag set builder with throwaway targets.
func HTTPFlagSet() *flag.FlagSet { return newHTTPFlagSet(&Config{}, &httpFlags{}) }

// FlagError is a flag parsing error; the flag package has already written it
// and the usage to the flag set's output.
type FlagError struct{ Err error }

// Error is the flag package's message.
// allow:wrapper — the error interface.
func (e FlagError) Error() string { return e.Err.Error() }
func (e FlagError) Unwrap() error { return e.Err }

// usageHintError marks an error after which the command points at its --help.
type usageHintError struct{ error }

func (e usageHintError) Unwrap() error { return e.error }

// ParseHTTPArgs parses and validates `nfltr http` arguments into the tunnel
// config, writing flag errors and usage to out. It does not connect.
func ParseHTTPArgs(args []string, out io.Writer) (*Config, error) {
	cfg, err := ParseNoCredentialArgs(args, out)
	if err == nil && !HasCredential(cfg) {
		return nil, usageHintError{errors.New("no credential for the relay: enrol this machine: " + machinecli.FirstFix() + "; or authenticate with a client certificate (--tls-cert)")}
	}
	return cfg, err
}

// HasCredential reports whether cfg's agent presents a credential to the
// relay: a client certificate or this machine's certificate.
func HasCredential(cfg *Config) bool {
	return cfg.TLSCert != "" || cliutil.TokenFile() != "" || machineCredential(cfg) != nil
}

// ParseNoCredentialArgs is ParseHTTPArgs for an agent that may hold no
// credential (one serving only capability addresses, anonymously); HasCredential tells.
func ParseNoCredentialArgs(args []string, out io.Writer) (*Config, error) {
	cfg := &Config{}
	v := &httpFlags{}
	fs := newHTTPFlagSet(cfg, v)
	fs.SetOutput(out)

	// Reorder args so the positional port/URL comes last.
	// Go's flag package stops at the first non-flag argument, so
	// "nfltr http 8080 --share" would fail without this.
	args = cliutil.ReorderArgs(fs, args)

	if err := cliutil.ParseFlags(fs, args); err != nil {
		return nil, FlagError{err}
	}
	cliutil.ResolveAgentID(&cfg.AgentID)
	if err := cliutil.UseTokenFile(v.tokenFile); err != nil {
		return nil, usageHintError{fmt.Errorf("--token-file: %w", err)}
	}
	var err error
	if cfg.Liveness, err = cliutil.Liveness(v.keepalive); err != nil {
		return nil, usageHintError{err}
	}
	if cfg.Transport, err = cliutil.Transport(v.transport); err != nil {
		return nil, usageHintError{err}
	}
	explicitFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})

	// --no-share overrides --share
	if v.noShare {
		cfg.Share = false
	}
	mode := v.mode
	passthrough := strings.EqualFold(strings.TrimSpace(mode), "passthrough")
	if passthrough {
		mode = ""
	}
	if err := ApplyHTTPModeSelection(cfg, mode, explicitFlags); err != nil {
		return nil, usageHintError{err}
	}
	switch v.hostHeader {
	case "preserve":
	case "rewrite":
		if passthrough {
			return nil, usageHintError{fmt.Errorf("--host-header rewrite does not apply to --mode passthrough: the agent does not read its requests")}
		}
		cfg.RewriteHost = true
	default:
		return nil, usageHintError{fmt.Errorf("--host-header %q: want preserve or rewrite", v.hostHeader)}
	}

	// ── Build routes from positional arg + --route flags ──

	target := "http://localhost:8080"
	if fs.NArg() > 0 {
		target = expandTarget(fs.Arg(0))
	}
	if err := checkDirTarget(target); err != nil {
		return nil, err
	}
	cfg.ShareHeaders = []string(v.shareHeaders)
	if passthrough {
		var err error
		if target, err = applyTLSPassthrough(cfg, target, len(v.routes) > 0 || len(v.allowPaths) > 0, explicitFlags); err != nil {
			return nil, err
		}
	}

	routeParts := []string{target}
	for _, r := range v.routes {
		routeParts = append(routeParts, expandRoute(r))
	}
	cfg.Routes = strings.Join(routeParts, ",")
	if cfg.DotFiles && !strings.Contains(cfg.Routes, dirScheme) {
		return nil, usageHintError{errors.New("--dotfiles is for a directory, and none is served: nfltr http ./public --dotfiles, or drop it")}
	}
	if err := checkAllowPaths(v.allowPaths, cfg, explicitFlags); err != nil {
		return nil, err
	}
	cfg.AllowPaths = []string(v.allowPaths)
	if err := checkReadsRequests(v.routes, cfg); err != nil {
		return nil, err
	}
	if err := CheckShareLogin(cfg); err != nil {
		return nil, usageHintError{err}
	}
	cfg.Capabilities = []string{"browse"}

	// ── Validate ──
	if cfg.BasicAuth != "" && !strings.Contains(cfg.BasicAuth, ":") {
		return nil, errors.New("--basic-auth must be in user:password format (e.g. alice:secret)")
	}
	if cfg.ShareAuth != "" && !strings.Contains(cfg.ShareAuth, ":") {
		return nil, errors.New("--share-auth must be in user:password format (e.g. alice:secret)")
	}
	// A bad pair would otherwise fail every connection attempt, retried forever.
	if cfg.E2EECert != "" && cfg.E2EEKey != "" {
		if _, err := tls.LoadX509KeyPair(cfg.E2EECert, cfg.E2EEKey); err != nil {
			return nil, fmt.Errorf("--e2ee-cert/--e2ee-key: %w", err)
		}
	}
	return cfg, nil
}

// HttpCmd implements the "nfltr http [port|url] [flags]" subcommand.
// It is the primary interface for HTTP tunneling, modeled after
// "ngrok http 8080".
func HttpCmd(args []string) int {
	cfg, err := ParseHTTPArgs(args, os.Stderr)
	if err != nil {
		if _, ok := errors.AsType[FlagError](err); !ok {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			if _, ok := errors.AsType[usageHintError](err); ok {
				fmt.Fprintln(os.Stderr, "Run 'nfltr http --help' for usage.")
			}
		}
		return 1
	}

	// One process an agent on this machine, as nfltr up and serve
	// (agenthold; relay-core spec/Takeover.tla).
	release, code := agenthold.Start(os.Stderr, cfg.Server, cfg.AgentID, cfg.Replace)
	if code >= 0 {
		return code
	}
	defer release()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := Run(ctx, cfg); err != nil {
		if ctx.Err() != nil {
			log.Println("Interrupted")
			return 0
		}
		if code := agenthold.HeldExit(os.Stderr, err); code >= 0 {
			return code
		}
		log.Printf("Error: %v", err)
		return 1
	}
	return 0
}

// expandTarget converts a positional arg to a full URL.
//
//	"8080"  → "http://localhost:8080"
//	"http://myapp:3000" → "http://myapp:3000" (unchanged)
//	"myapp:3000" → "http://myapp:3000"
func expandTarget(arg string) string {
	if dir, ok := dirTarget(arg); ok {
		return dir // "./public" → "file:///abs/public" (static_dir.go)
	}
	if _, err := strconv.Atoi(arg); err == nil {
		return "http://localhost:" + arg
	}
	if strings.Contains(arg, "://") {
		return arg
	}
	return "http://" + arg
}

// expandRoute normalises a --route value into a name=url pair.
//
//	"/api=3000"          → "api=http://localhost:3000"
//	"/api=myhost:3000"   → "api=http://myhost:3000"
//	"api=http://x:3000"  → "api=http://x:3000" (unchanged)
func expandRoute(r string) string {
	r = strings.TrimPrefix(r, "/")
	parts := strings.SplitN(r, "=", 2)
	if len(parts) != 2 {
		return r
	}
	name := parts[0]
	target := parts[1]
	if _, err := strconv.Atoi(target); err == nil {
		target = "http://localhost:" + target
	} else if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	return name + "=" + target
}

// stringSlice implements flag.Value for repeatable string flags.
type StringSlice []string

func (s *StringSlice) String() string { return strings.Join(*s, ", ") }
func (s *StringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// checkAllowPaths validates --allow-path (each a /prefix). The agent must
// see each request to filter it, so --allow-path turns off the default
// end-to-end TLS, whose raw stream reaches the local service unfiltered,
// and refuses an explicit request for it.
func checkAllowPaths(allow []string, cfg *Config, explicitFlags map[string]bool) error {
	if len(allow) == 0 {
		return nil
	}
	for _, p := range allow {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("--allow-path %q: want a path starting with /", p)
		}
	}
	if explicitFlags["e2ee"] && cfg.E2EE || explicitFlags["mode"] && cfg.E2EE || cfg.E2EECert != "" || cfg.ACMEDomain != "" {
		return fmt.Errorf("--allow-path filters requests the agent sees, so it does not combine with end-to-end TLS (--e2ee, --mode verified, --e2ee-cert, --acme-domain)")
	}
	cfg.E2EE = false
	return nil
}

// checkReadsRequests refuses options that read request paths or bodies under
// end-to-end TLS: that mode hides them from the relay and the agent's router,
// so --route, --record and --intercept would silently never apply.
func checkReadsRequests(routes []string, cfg *Config) error {
	if !cfg.E2EE {
		return nil
	}
	var opts []string
	if len(routes) > 0 {
		opts = append(opts, "--route")
	}
	if cfg.Record {
		opts = append(opts, "--record")
	}
	if cfg.Intercept {
		opts = append(opts, "--intercept")
	}
	if len(opts) == 0 {
		return nil
	}
	return fmt.Errorf("%s read requests, which end-to-end TLS hides: add --mode inspectable (the relay then sees the traffic) or drop %s", strings.Join(opts, ", "), strings.Join(opts, ", "))
}

// applyTLSPassthrough sets up --mode passthrough: neither the relay nor the
// agent ends TLS. The agent hands each E2EE session's TLS bytes to target's
// host:port, an HTTPS service that holds the certificate for the public host
// name. target becomes https:// (a bare port means an HTTPS port). Features
// that read requests (--basic-auth, --route, --allow-path) cannot apply, nor
// can the agent's own E2EE certificate, nor a share policy: every share
// policy carries credentials (an IP allowlist alone makes the relay add the
// review preset's Basic Auth), which only an agent that reads requests can
// check.
func applyTLSPassthrough(cfg *Config, target string, readsRequests bool, explicitFlags map[string]bool) (string, error) {
	switch {
	case explicitFlags["e2ee"] && cfg.E2EE, cfg.E2EECert != "", cfg.E2EEKey != "", cfg.ACMEDomain != "":
		return "", fmt.Errorf("--mode passthrough leaves TLS to your service: it does not combine with --e2ee, --e2ee-cert, --e2ee-key or --acme-domain")
	case cfg.BasicAuth != "" || readsRequests:
		return "", fmt.Errorf("--mode passthrough: the agent does not read requests, so --basic-auth, --route and --allow-path cannot apply")
	case cfg.ShareAuth != "" || cfg.ShareBearer != "" || len(cfg.ShareHeaders) > 0 || cfg.ShareIPAllowlist != "" || cfg.ShareLogin || cfg.ShareLoginAllow != "" || presetHasCredentials(cfg.SharePreset):
		return "", fmt.Errorf("--mode passthrough: nobody reads the requests, so a share policy (--share-auth, --share-bearer, --share-header, --share-ip-allowlist, --share-login, which adds generated credentials, or --share-preset review or webhook) cannot be checked")
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("--mode passthrough: invalid service URL %q", target)
	}
	u.Scheme = "https"
	port := u.Port()
	if port == "" {
		port = "443"
	}
	cfg.E2EE = false
	cfg.TLSPassthrough = true
	cfg.TCPForwardAddr = net.JoinHostPort(u.Hostname(), port)
	return u.String(), nil
}

func ApplyHTTPModeSelection(cfg *Config, mode string, explicitFlags map[string]bool) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		return nil
	}

	switch mode {
	case "verified":
		if explicitFlags["e2ee"] && !cfg.E2EE {
			return fmt.Errorf("--mode verified conflicts with --e2ee=false")
		}
		cfg.E2EE = true
		return nil
	case "inspectable":
		if explicitFlags["e2ee"] && cfg.E2EE {
			return fmt.Errorf("--mode inspectable conflicts with --e2ee=true")
		}
		if explicitFlags["e2ee-cert"] || explicitFlags["e2ee-key"] || explicitFlags["acme-domain"] {
			return fmt.Errorf("--mode inspectable cannot be combined with --e2ee-cert, --e2ee-key, or --acme-domain")
		}
		cfg.E2EE = false
		return nil
	default:
		return fmt.Errorf("invalid --mode %q (want verified or inspectable)", mode)
	}
}

func HttpCommandHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr http <port> [flags]",
		Examples: []string{
			"nfltr http 8080                             Expose localhost:8080 (share URL by default)",
			"nfltr http 3000 --agent myapp              Custom agent name",
			"nfltr http 8080 --no-share                 Expose without a share URL",
		},
	}
}

// presetHasCredentials: the review and webhook share presets make the share
// issuer generate credentials (nfltr-relay's share issuer).
func presetHasCredentials(preset string) bool {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "review", "webhook":
		return true
	}
	return false
}
