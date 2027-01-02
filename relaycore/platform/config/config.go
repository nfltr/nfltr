// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package config registers the relay's settings as flags (SetDefaultFlags)
// read through viper: a set flag, then the environment (a key upper-cased,
// "." and "-" as "_"), then the default. ConfigWatcher reloads the settings
// that change at runtime.
package config

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	flag "github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// ─── Exported constants ─────────────────────────────────────────────────────

// Config keys of the relay's ports, and the values some settings take
// (cache.type, the Redis deployment, env).
const (
	// Ports
	// ProxyServerPort is the relay's one public port: HTTP, gRPC and the
	// agent link (compose.SplitAgents tells them apart).
	ProxyServerPort = "proxy-port"
	// SNIRouterPort is the E2EE passthrough SNI router's own port (a
	// relay without TLS has no SNI mux on its public port).
	SNIRouterPort = "e2ee.tls_passthrough.port"

	// Cache types
	InMemoryCache = "inmemory"
	RedisCache    = "redis"
	NoCache       = "nocache"

	// Redis deployment types
	RedisStandalone  = "standalone"
	RedisReplication = "replication"

	// Environment names
	EnvLocal      = "local"
	EnvStandalone = "standalone"
	EnvCI         = "CI"
	EnvK8s        = "k8s"

	// gRPC max message size default (8 MiB)
	DefaultGRPCMaxMessageSize = 8 << 20
)

// IsLocalEnv reports whether env belongs to the local-style configuration
// group used for developer and single-node runtime validation rules.
func IsLocalEnv(env string) bool {
	normalized := strings.ToLower(strings.TrimSpace(env))
	return normalized == EnvLocal || normalized == EnvStandalone
}

// IsK8sMultiPodEnv reports whether env should enable k8s-style multi-pod behavior.
// CI is included because repo integration/smoke suites run multi-pod flows under CI.
func IsK8sMultiPodEnv(env string) bool {
	normalized := strings.ToLower(strings.TrimSpace(env))
	return normalized == EnvK8s || normalized == strings.ToLower(EnvCI)
}

// GRPCMaxMessageSizeBytes returns the configured max gRPC message size in bytes.
// Falls back to DefaultGRPCMaxMessageSize when unset or invalid.
func GRPCMaxMessageSizeBytes() int {
	v := viper.GetInt("grpc.max_message_size")
	if v <= 0 {
		return DefaultGRPCMaxMessageSize
	}
	return v
}

// ─── Default values (private, grouped by subsystem) ─────────────────────────

const (
	// Logging
	defaultLogLevel = "info"

	// Ports
	defaultProxyServerPort = "8080"

	// Request timeouts
	defaultRequestTimeout = 60 * time.Second

	// Termination
	defaultTerminationGracePeriodSeconds = 30

	// Health / Internal
	defaultInternalEnable    = true
	defaultInternalAddress   = "127.0.0.1" // loopback: both ports are plain HTTP with no credential
	defaultInternalPort      = "8081"
	defaultInternalHealth    = "/healthz"
	defaultInternalReadiness = "/ready"

	// Metrics & Profiling
	defaultMetricsEnable   = true
	defaultMetricsPort     = "8082"
	defaultProfilingEnable = false

	// Behavior flags
	defaultOnDownstreamErrorsDropAgentConn = false
)

// SetDefaultFlags registers all configuration keys with pflag + viper.
func SetDefaultFlags() {
	registerFlags(flag.CommandLine)
	flag.Parse()
	loadFlags(viper.GetViper(), flag.CommandLine)

	viper.AutomaticEnv()
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
}

// registerFlags registers all configuration keys on fs.
// Flags are grouped by subsystem; each group is separated by a blank line.
func registerFlags(fs *flag.FlagSet) {
	// ── Environment & Identity ──────────────────────────────────────────
	_ = fs.String("env", "", "deployment environment (e.g. local, CI)")
	_ = fs.String("loopback", "127.0.0.1", "loopback IP used for local connections")
	_ = fs.String("pod_id.env_var", "MY_POD_NAME", "env var holding the Kubernetes pod name")
	_ = fs.String("pod_ip.env_var", "MY_POD_IP", "env var holding the Kubernetes pod IP")

	// ── Ports & Networking ──────────────────────────────────────────────
	_ = fs.String(ProxyServerPort, defaultProxyServerPort, "the relay's one public port: HTTP, gRPC and the agent link")
	_ = fs.String("listen.address", "", "bind address of the public port, or a comma-separated list of addresses all bound on the same port (empty: all interfaces)")

	// ── Dispatcher ──────────────────────────────────────────────────────
	_ = fs.Bool("http.server.enabled", true, "start the HTTP server for REST proxy")

	// ── Request Timeouts ────────────────────────────────────────────────
	_ = fs.Duration("default.request.timeout", defaultRequestTimeout, "max wait for an agent's response to start or send its next chunk (not a cap on the whole response)")

	// ── Termination ─────────────────────────────────────────────────────
	_ = fs.Int("termination.grace.periodseconds", defaultTerminationGracePeriodSeconds, "seconds from SIGTERM to SIGKILL (a pod's terminationGracePeriodSeconds less its preStop hook's); the drain ends 5 s before")

	// ── Logging ─────────────────────────────────────────────────────────
	_ = fs.String("logging.level", defaultLogLevel, "log verbosity: debug, info, warn, error")

	// ── Runtime Config ──────────────────────────────────────────────────
	_ = fs.String("runtime.config.path", "", "path to a YAML file (typically ConfigMap-mounted) watched for runtime config changes")

	// ── Health / Internal ───────────────────────────────────────────────
	_ = fs.Bool("internal.enabled", defaultInternalEnable, "start the internal HTTP server (health, readiness)")
	_ = fs.String("internal.address", defaultInternalAddress, "bind address for the internal HTTP server and the metrics server (default loopback; for probes or scrapes from another host or a container's network set an address they reach, e.g. 0.0.0.0, and keep the ports off the public network)")
	_ = fs.String("internal.port", defaultInternalPort, "listen port for the internal HTTP server")
	_ = fs.String("internal.health", defaultInternalHealth, "URL path for liveness health checks")
	_ = fs.String("internal.readiness", defaultInternalReadiness, "URL path for readiness probes")

	// ── Metrics & Profiling ─────────────────────────────────────────────
	_ = fs.Bool("metrics.enabled", defaultMetricsEnable, "expose Prometheus metrics endpoint")
	_ = fs.String("metrics.port", defaultMetricsPort, "listen port for the Prometheus metrics server")
	_ = fs.Bool("profiling.enabled", defaultProfilingEnable, "expose /debug/pprof profiling endpoints")

	// ── Heartbeat ───────────────────────────────────────────────────────
	_ = fs.Bool("rpc.agent.heartbeat.enabled", true, "enable periodic heartbeat pings to connected agents")
	// The relay states its heartbeat in each agent stream's accept headers;
	// an agent ends a connection silent for three of them, so 5s (was 15s)
	// notices a relay that died without a FIN reaching the agent within 15s.
	// It also keeps consumer-NAT mappings warm. Last-seen refreshes stay
	// at most every 15s. The recv threshold (agent→relay) is unchanged at
	// 45s.
	_ = fs.Duration("rpc.agent.heartbeat.sendduration", 5*time.Second, "interval between heartbeat pings sent to each agent (server→agent); agents end a connection silent for three of them")
	_ = fs.Duration("rpc.agent.heartbeat.recvthreshold", 45*time.Second, "max time without a heartbeat from agent before disconnect")

	// ── Git operations ────────────────────────────────────────────────────

	// ── Cache & Redis ───────────────────────────────────────────────────
	_ = fs.String("cache.type", RedisCache, "response cache backend: redis, inmemory, or nocache")
	_ = fs.String("cache.redis_replication", RedisReplication, "Redis deployment mode: standalone or replication (sentinel)")
	_ = fs.String("cache.redis_url", "localhost:6379", "Redis address (host:port) for standalone mode")
	_ = fs.String("cache.redis_master_name", "nfltr-relay", "Sentinel master name for replication mode")
	_ = fs.StringSlice("cache.redis_sentinel_addrs", []string{"localhost:26379"}, "Sentinel node addresses for replication mode")
	_ = fs.Int("cache.connection_retry_count", 3, "max connection attempts to Redis before giving up")
	_ = fs.Duration("redis.ops_timeout", 3*time.Second, "max time for a single directory operation: a Redis GET/SET, a statement on the SQL agents table")
	_ = fs.Int("redis.pool_size", 10, "max connections in the Redis connection pool")
	_ = fs.Int("redis.min_idle_conns", 2, "idle connections kept warm in the Redis pool")
	_ = fs.String("redis.endpoint", "", "external Redis hostname (overrides cache.redis_url)")
	_ = fs.String("redis.port", "6379", "external Redis port (used with redis.endpoint)")

	// ── TLS ─────────────────────────────────────────────────────────────
	_ = fs.Bool("tls.enabled", false, "enable TLS on all external listeners (gRPC, HTTP proxy)")
	_ = fs.String("tls.cert_file", "", "path to PEM-encoded TLS certificate")
	_ = fs.String("tls.key_file", "", "path to PEM-encoded TLS private key")
	_ = fs.Bool("tls.auto", false, "auto-generate a self-signed certificate when cert/key are not provided (development only)")
	_ = fs.String("tls.san_dns", "", "comma-separated extra DNS SANs to include in auto-generated self-signed certificate (e.g. relay.example.com,*.example.com)")
	_ = fs.Bool("tls.acme", false, "obtain TLS certificates from Let\u2019s Encrypt via ACME TLS-ALPN-01 (requires port 443 reachable from the internet)")
	_ = fs.String("tls.acme_domains", "", "comma-separated domain whitelist for ACME certificates (e.g. relay.example.com)")
	_ = fs.String("tls.acme_cache_dir", "/var/cache/autocert", "directory to cache ACME certificates")
	_ = fs.String("tls.acme_email", "", "contact email for Let\u2019s Encrypt notifications (optional)")
	_ = fs.String("tls.web_domains", "", "comma-separated hostnames whose TLS connections on the agent port are served by the HTTP handler (direct-origin web, no CDN); added to the ACME whitelist. A \"*.<domain>\" entry serves every single-label subdomain except the ACME names, with a Let\u2019s Encrypt wildcard certificate obtained over DNS-01 (needs tls.acme and tls.acme_dns01_cloudflare_token_file)")
	_ = fs.String("tls.acme_dns01_cloudflare_token_file", "", "file holding a Cloudflare API token with Zone DNS Edit on the zone of each \"*.<domain>\" in tls.web_domains, for the ACME DNS-01 challenge")
	_ = fs.String("http.redirect_port", "", "when set with tls.web_domains, a plain HTTP port (e.g. 80) that answers ACME HTTP-01 challenges and redirects everything else to https")

	// ── Machines file (a relay without a database) ─────────────────────
	_ = fs.String("security.machines.file", "/etc/nfltr-relay/machines", "the machines file: the machines of a relay without a database, one \"<machine id> <name> spki:<hex> [account=<id>]\" per line (keyfile)")

	// ── mTLS identity provider (client certificates; off without a CA file) ──
	_ = fs.String("security.mtls.ca_file", "", "PEM bundle of the CAs whose client certificates authenticate (one or more; reloaded on change); turns the mTLS identity provider on (needs tls.enabled)")
	_ = fs.String("security.mtls.revoked_file", "", "optional revocation list, reloaded on change: a CRL (PEM or DER) signed by a CA of the bundle, or hex serials one per line; a revoked certificate's connections end")
	_ = fs.String("security.mtls.owner", "{cn}", "rule making a certificate's owner (namespaced mtls:<owner>) from its fields {cn} {o} {ou} {dns} {email} {uri} {serial}")
	_ = fs.String("security.mtls.subject", "{cn}", "rule making a certificate's subject (its agent id) from the same fields")

	// ── OIDC/JWT identity provider (an organization's IdP; off without an issuer) ──
	_ = fs.String("security.oidc.issuer", "", "issuer URL whose JWTs authenticate (the iss claim; https, or http to loopback); turns the OIDC identity provider on")
	_ = fs.String("security.oidc.audience", "", "value the tokens' aud claim must hold (required with an issuer)")
	_ = fs.String("security.oidc.jwks_url", "", "the issuer's JWKS URL (empty: from <issuer>/.well-known/openid-configuration)")
	_ = fs.String("security.oidc.owner", "{sub}", "rule making a token's owner (namespaced oidc:<issuer hash>:<owner>) from its claims, e.g. {org}")
	_ = fs.String("security.oidc.subject", "{sub}", "rule making a token's subject (its agent id) from its claims")
	_ = fs.String("security.oidc.scopes_claim", "scope", "claim holding a token's scopes (space-separated or a list; admin is never taken from an IdP)")
	_ = fs.Duration("security.oidc.clock_skew", time.Minute, "clock skew allowed on exp, nbf and iat (at most 5m); a connection ends at exp plus this")

	// ── IP Allowlist ────────────────────────────────────────────────────
	_ = fs.StringSlice("security.ip_allowlist", nil, "CIDR ranges allowed to connect (empty = allow all)")

	// ── Audit Logging ───────────────────────────────────────────────────
	_ = fs.Bool("security.audit.enabled", false, "enable structured audit logging for security events")

	// The hosted product's keys (security.sql.*, security.session.*,
	// security.google.*, security.users.*, mailbox.service, ui.dev_dir) are
	// registered by the relay server, the binary that reads them.
	_ = fs.StringSlice("security.admin_emails", nil, "email addresses allowed to manage global settings (empty = all authenticated users)")
	_ = fs.Bool("usage.page_visits", false, "count views of the public pages (landing, docs, blog, install) per day for the admin usage report: counts only, no cookies or scripts, no IP or User-Agent stored; needs the SQL user store; env USAGE_PAGE_VISITS")
	_ = fs.Duration("usage.meter_interval", 0, "record usage: every interval, the bytes each account's sessions carried on each frontend path go to the accounts service in batches it applies once each (shadow mode: recorded, never charged); 0 (default) = off; env USAGE_METER_INTERVAL")

	_ = fs.String("agent_link.quic.listen", "", "UDP address (e.g. :443) where agents' agent-link connections arrive over QUIC, with the agent port's TLS certificate; agents use it only when they ask for it (nfltr --transport quic|auto); empty (default) = TCP only; a relay that serves anonymous shares takes it on their UDP port from the shares' own senders whatever this says; needs TLS; env AGENT_LINK_QUIC_LISTEN")
	_ = fs.Int("security.min_client_generation", 0, "refuse clients below this generation at connect (gRPC calls and tcp-connect): 2 refuses every nfltr before v2.0.0 with a message to run `nfltr update` (a client below 4 is refused on the agent port whatever it is: the agent wire it calls is not served); 0 (default) takes every client and counts and logs those below generation 2 (nfltr_relay_dispatcher_old_generation_clients_total); env SECURITY_MIN_CLIENT_GENERATION")

	// ── Authorization ───────────────────────────────────────────────────
	_ = fs.Bool("security.trust_loopback", false, "DEV ONLY: trust requests from a loopback address (127.0.0.1/::1) as a fixed local principal with no credential, so local agents use the relay with zero auth setup. Loopback-only; never enable in production. Env: SECURITY_TRUST_LOOPBACK=true.")

	// ── API Type Detection ────────────────────────────────────────────
	_ = fs.StringSlice("http.api_type_prefixes", []string{"wapi", "ibap"}, "URL path prefixes recognized as distinct API types for metrics labeling")

	// ── HTTP Server ─────────────────────────────────────────────────────
	_ = fs.Duration("http.server.read_header_timeout", 10*time.Second, "max time to read request headers before timeout")
	_ = fs.Duration("http.server.idle_timeout", 120*time.Second, "close keep-alive connections idle longer than this")
	_ = fs.Duration("http.server.write_timeout", 60*time.Second, "max time one response write, or one wait for the request body, may stall; each write or read extends it, so a transfer that keeps moving is never cut")
	_ = fs.Int("http.server.producers.cache_size", 0, "max agentID-to-producer mappings cached in HTTP server (0 = no limit: an agent's producer is dropped when it disconnects)")
	_ = fs.Duration("http.server.producers.cache_expiry", 1*time.Hour, "TTL for cached agentID-to-producer mappings")
	_ = fs.Int("http.server.fanout_workers", 1, "goroutines dispatching broker responses to waiting HTTP handlers; chunk reordering ensures correctness at any value")
	_ = fs.Int64("http.server.max_request_body_size", 1<<30, "maximum request body size in bytes (default 1 GiB); larger bodies get a 413. Bodies stream to agents that advertise upload flow control; agents that read bodies whole stay capped at 10 MiB")
	_ = fs.Int("http.server.uploads.per_ip", 4, "request bodies over 1 MiB (or of unknown length) in flight, streaming or waiting, per client IP; more get a 429 with Retry-After (0: no limit)")
	_ = fs.Int64("http.server.uploads.buffer_bytes", 128<<20, "upload bytes the relay may hold in flight across all clients; each body over 1 MiB reserves min(its length, 8 x grpc.max_message_size) while it streams, others wait (0: no bound)")
	_ = fs.Duration("http.server.uploads.wait", 30*time.Second, "how long an upload waits for http.server.uploads.buffer_bytes space before a 503 with Retry-After; keep it under http.server.write_timeout")

	// ── Share URLs ──────────────────────────────────────────────────────
	_ = fs.String("http.share_domain", "", "wildcard domain for subdomain share URLs (e.g. rpc.example.com); requires a *.rpc.example.com DNS record pointing to this server")
	_ = fs.Duration("http.share_ttl", 24*time.Hour, "the longest idle lifetime of a share code: a code stops working once its lifetime passes with no visit; each visit moves its end to the visit plus its lifetime, and its URL stays the same")
	_ = fs.String("http.share_store_file", "", "SQLite file holding issued share codes (a relay that keeps them: nfltr-relay), mailboxes and webhooks when there is no SQL key store, so they survive a restart; empty: in memory")
	_ = fs.Duration("http.share_reservation_ttl", 2*time.Hour, "how long to reserve a used share code for the same agent before it may be reassigned; 0 disables reservation")
	// Gap 7: direct agent subdomain routing — <agentID>.share_domain reaches the
	// live agent for its owner (its machine); anyone else needs a share code.
	_ = fs.Bool("http.direct_agent_subdomains", false, "route <agentID>.<share_domain> to the matching agent for its owner (its machine); visitors use share codes")
	_ = fs.String("accounts.service", "", "the relay: accounts service agents (cmd/nfltr-accounts) the dashboard host (dashboard.<http.share_domain>) goes to, <owner>/<agent>[,...] (each declares the tcp service accounts); needs accounts.read_dsn; empty: this process serves sign-in and the dashboard when it links the service; env ACCOUNTS_SERVICE")
	_ = fs.String("anon.share.identity_key", "", "the relay's identity key file (made once at install by nfltr-relay identity --key FILE): the relay proves it on every share connection, the signed relay list pins it, and the relay signs every request to a service run apart (accounts.service, mailbox.service) with it, which then need it; empty: no proof (a relay on no list, with no such service); a missing or unreadable file fails the start; env ANON_SHARE_IDENTITY_KEY")
	_ = fs.String("accounts.read_dsn", "", "the accounts service's database, opened read-only (key, session and owner lookups; the revocation journal), dialect security.sql.dialect; env ACCOUNTS_READ_DSN")
	_ = fs.StringSlice("http.site_hosts", nil, "hosts under http.share_domain served by one account's agent: <label>=<owner>/<agent>[/<service>], any DNS label (a product name such as docs-site, or another); a mapped label is reserved on this relay like the product names: no agent, share or direct subdomain takes it. e.g. site=ops@example.com/site-key.site/web; env HTTP_SITE_HOSTS")
	_ = fs.String("http.site_hosts_file", "", "a file holding the http.site_hosts entries instead (comma-, space- or newline-separated, # comments), read again whenever it changes: a site host is added or removed without a restart; a file that does not parse is refused whole and the table before it stays; not with http.site_hosts; env HTTP_SITE_HOSTS_FILE")
	_ = fs.String("http.site_apex", "", "the agent serving http.share_domain itself and www: <owner>/<agent>[/<service>]; the relay keeps its own paths and every request with a relay credential; env HTTP_SITE_APEX")
	_ = fs.Duration("endpoint.registry.offline_prune_ttl", 0, "delete persisted endpoint-registry entries whose last_seen_at is older than this duration; 0 disables pruning")

	// ── HTTP Reverse Proxy ──────────────────────────────────────────────
	_ = fs.Duration("proxy.dial_timeout", 5*time.Second, "max time to dial a dispatcher pod via reverse proxy")
	_ = fs.Duration("proxy.response_header_timeout", 60*time.Second, "max wait for first response header from the dispatcher")
	_ = fs.Duration("proxy.idle_conn_timeout", 90*time.Second, "close reverse proxy connections idle longer than this")
	_ = fs.Int("proxy.max_idle_conns_per_host", 1024, "idle connections retained per dispatcher host; keep it above the requests in flight, or every request above it opens and closes a connection and TIME_WAIT can exhaust the host's ports (G-L1)")
	_ = fs.Duration("proxy.tcp_keepalive", 30*time.Second, "TCP keepalive interval for reverse proxy connections")

	// ── Agent port ──────────────────────────────────────────────────────
	_ = fs.Int("rpc.recv_buffer_size", 1000, "buffered channel capacity for inbound agent messages")
	_ = fs.Int("rpc.connected_agents_threshold", 0, "refuse new agents while this many are connected (0 = no limit); a refused agent stops with an error naming the limit")

	// ── Between replicas ────────────────────────────────────────────────
	// The replica link (link v2 over mTLS on its own port), the only path
	// between replicas; 0 = off: a multi-replica relay then serves only its
	// own agents; -1 = a port the kernel chooses, which peers read from this
	// replica's directory record.
	_ = fs.Int("peer_link.port", 0, "replica link port (link v2, mTLS), the only path between replicas; 0: off (agents on other replicas unreachable); -1: a port the kernel chooses, which peers read from this replica's directory record")
	_ = fs.String("peer_link.transport", "mtls", "replica link transport: mtls (the CA below), or plaintext where the pod network already encrypts or is trusted (needs S2S_TOKEN); one per release")
	_ = fs.String("peer_link.ca_cert_file", "", "replica link CA bundle (PEM; the first certificate signs this replica's certificate)")
	_ = fs.String("peer_link.ca_key_file", "", "replica link CA key (PEM)")
	_ = fs.String("peer_link.trust_domain", "nfltr-relay", "replica link trust domain: peers' certificates must name spiffe://<this>/replica/<pod>")
	_ = fs.String("peer_link.liveness", "default", "replica link liveness preset (default, fast, nat, datacenter, mobile) or interval=..,timeout=..")
	_ = fs.Duration("grpc.proxying.downstream.sync_map.clear_timeout", 5*time.Second, "grace period to drain pending requests before closing downstream")

	// ── gRPC Keepalive (server) ─────────────────────────────────────────
	_ = fs.Int("grpc.max_message_size", DefaultGRPCMaxMessageSize, "maximum gRPC message size in bytes for send/recv (applies to server and client call options)")
	// Defaults sized for long-lived idle worker streams behind Cloudflare. The
	// rpcclient default sends pings every 60s; min_time=30s keeps that well
	// under the server's TOO_MANY_PINGS enforcement. Server-initiated pings
	// every 30s detect dead client streams within ~40s and keep middleboxes
	// (Cloudflare, NAT) from idling the underlying TCP connection out.
	_ = fs.Duration("grpc.keepalive.enforcement_policy.min_time", 30*time.Second, "minimum allowed interval between client keepalive pings")
	_ = fs.Bool("grpc.keepalive.enforcement_policy.permit_without_stream", true, "allow client keepalive pings even when no RPC stream is active")
	_ = fs.Duration("grpc.keepalive.server_parameters.time", 30*time.Second, "interval between server-initiated keepalive pings to clients")
	_ = fs.Duration("grpc.keepalive.server_parameters.timeout", 10*time.Second, "time to wait for a keepalive ping ack from client")
	_ = fs.Uint32("grpc.max_concurrent_streams", 250, "max concurrent gRPC streams per connection (0 = unlimited)")
	_ = fs.Duration("grpc.connection_timeout", 10*time.Second, "time a new gRPC connection has to finish its TLS handshake and HTTP/2 preface (grpc-go's default is 120s, which let stalled handshakes hold memory)")
	_ = fs.Duration("grpc.max_connection_idle", 5*time.Minute, "a gRPC connection with no stream for this long gets GOAWAY and is closed (0 = never; a client reconnects at its next call)")

	// ── Behavior Flags ──────────────────────────────────────────────────
	_ = fs.Bool("on_downstream_errors.drop_agent_connection", defaultOnDownstreamErrorsDropAgentConn, "disconnect the agent when a downstream gRPC call fails")

	// ── Rate Limiting ───────────────────────────────────────────────────
	_ = fs.Bool("ratelimit.enabled", true, "enable per-AgentID request rate limiting")
	_ = fs.Float64("ratelimit.rate", 100, "tokens added per second per AgentID")
	_ = fs.Int("ratelimit.burst", 200, "max token capacity (burst size) per AgentID")
	_ = fs.Float64("ratelimit.visitor_rate", 20, "share and site visits a second one visitor IP may make to one agent, checked before the agent's ratelimit.rate so one visitor cannot spend it (0 = no per-visitor limit)")
	_ = fs.Int("ratelimit.visitor_burst", 100, "burst of ratelimit.visitor_rate (a page and its assets)")

	// ── Connection limits per source IP (platform/connlimit) ────────────
	// Checked at accept on the public ports, before any byte is read: a
	// single machine's handshake or slow-connection flood stops there. Loopback
	// peers are exempt. 0 turns a limit off.
	_ = fs.Int("security.conn_limit.per_ip_max", 5000, "open connections one source (IPv4 address, IPv6 /64) may hold on each public port, before TLS or any account is known: the flood floor (0 = no limit)")
	_ = fs.Int("security.conn_limit.total_max", 50000, "open connections of all sources together on each public port, far above what one relay serves: past it a new one is refused before TLS, and those open live on (0 = no limit)")
	_ = fs.Float64("security.conn_limit.per_ip_rate", 1000, "new connections a second one source (IPv4 address, IPv6 /64) may open on each public port: the flood floor (0 = no limit)")
	_ = fs.Int("security.conn_limit.per_ip_burst", 5000, "burst of security.conn_limit.per_ip_rate")
	_ = fs.Int("security.conn_limit.account_max", 0, "open E2EE share connections of one account (its agents' owner), past the flood floor; a hosted relay takes its plan's limits from the accounts service instead (0 = no limit)")
	_ = fs.Float64("security.conn_limit.account_rate", 0, "new E2EE share connections a second of one account (0 = no limit)")
	_ = fs.Int("security.conn_limit.account_burst", 0, "burst of security.conn_limit.account_rate")
	_ = fs.Int("security.conn_limit.account_source_max", 0, "open E2EE share connections of one account from one source address: visitors behind one NAT spend their account's budget only (0 = no limit)")
	_ = fs.Float64("security.conn_limit.account_source_rate", 0, "new E2EE share connections a second of one account from one source address (0 = no limit)")
	_ = fs.Int("security.conn_limit.account_source_burst", 0, "burst of security.conn_limit.account_source_rate")
	_ = fs.Float64("security.conn_limit.per_ip_packet_rate", 20000, "UDP datagrams a second one source (IPv4 address, IPv6 /64) may send to the QUIC agent link (agent_link.quic.listen); the rest are dropped before QUIC parses them (0 = no limit)")
	_ = fs.Int("security.conn_limit.per_ip_packet_burst", 40000, "burst of security.conn_limit.per_ip_packet_rate")
	_ = fs.Float64("security.conn_limit.per_ip_handshake_packet_rate", 50, "of those, QUIC long-header datagrams (handshakes, 3 to 8 per connection, more when a slow or lossy path retransmits; version negotiation) a second one source may send: each Initial with a new connection ID makes the relay hold a half-open handshake (~70 KB) until its timeout (15 s), so this bounds a source's (0 = no limit)")
	_ = fs.Int("security.conn_limit.per_ip_handshake_packet_burst", 1000, "burst of security.conn_limit.per_ip_handshake_packet_rate (125 to 330 handshakes at once: agents behind one NAT reconnecting; retransmissions spend tokens the rate refills)")

	// Behind a load balancer (several relays):
	// connections from these senders carry a PROXY protocol header naming the
	// client, which every per-source limit then counts (compose.trustProxyHeaders).
	_ = fs.String("security.proxy_protocol.trusted", "", "comma-separated IPs or CIDRs (the load balancer) whose connections to the proxy, gRPC, SNI and internal (the balancer's health check) ports must start with a PROXY protocol v1/v2 header naming the client; other senders keep their own address and a header from them is not read (empty = no PROXY protocol)")

	// ── Capability addresses (nf1...) ───────────────────────────────────
	// Clients with no credential open the one service an address names;
	// the serving
	// agent's owner pays. Limits per replica; 0 turns a limit off.
	_ = fs.Bool("nf1.enabled", false, "serve capability addresses (nf1...): data connections with no credential, which open nf1 sessions only; needs nf1.hosts")
	_ = fs.StringSlice("nf1.hosts", nil, "the relay hosts this relay's capability addresses name, as the address text carries them (nfltr.xyz; host:port for a port other than 443): an agent's declaration of an address is taken only with its server key's registration proof for one of them; empty: none taken")
	_ = fs.Int("nf1.source_max", 16, "open data connections with no credential from one source address")
	_ = fs.Float64("nf1.source_rate", 2, "new data connections with no credential a second from one source address")
	_ = fs.Int("nf1.source_burst", 10, "burst of nf1.source_rate")
	_ = fs.Int("nf1.source_extra_max", 32, "open extra data connections with no credential from one source address, besides nf1.source_max: those a transfer opens beside its first (a share where UDP is blocked runs 8)")
	_ = fs.Float64("nf1.source_extra_rate", 4, "new extra data connections with no credential a second from one source address, besides nf1.source_rate")
	_ = fs.Int("nf1.source_extra_burst", 16, "burst of nf1.source_extra_rate")
	_ = fs.Float64("nf1.open_rate", 5, "nf1 opens a second from one source address, before the address is looked up; those on extra data connections count apart, under the same limit")
	_ = fs.Int("nf1.open_burst", 20, "burst of nf1.open_rate")
	_ = fs.Bool("nf1.websocket", false, "serve capability addresses to browsers too: a WebSocket at /nf1/v1 (subprotocol nf1.v1) carries one anonymous nf1 session; needs nf1.enabled")
	_ = fs.Duration("nf1.websocket_idle", 10*time.Minute, "close a browser's nf1 WebSocket after this long with no byte either way (0: never)")
	_ = fs.Int("nf1.address_max", 64, "open sessions of one capability address")
	_ = fs.Float64("nf1.address_rate", 10, "new sessions a second of one capability address")
	_ = fs.Int("nf1.address_burst", 20, "burst of nf1.address_rate")
	// The owner's daily cap on an address's relayed bytes for clients
	// outside the owner's account (core/nf1cap). Per replica.
	_ = fs.Int64("nf1.relay_cap", 4<<30, "relayed bytes a UTC day of one capability address's sessions whose client is not its owner's account, when its agent sets none (label nfltr.nf1.relay_cap.<service>); past it the relay refuses and cuts them (ERROR_REASON_LIMIT_EXCEEDED)")
	_ = fs.Duration("nf1.relay_cap_refresh", 30*time.Second, "how often an open relayed leg re-reads its address's cap from the serving agent's labels")
	// An nf1 address served with no account (:
	// direct only, the relay
	// carries its sessions' signalling. Per replica.
	_ = fs.Bool("nf1.anon.enabled", false, "take nf1 addresses served with no account (an agent with no credential declaring only capability addresses, each with its registration proof): their sessions' relayed legs carry signalling only; needs nf1.enabled")
	_ = fs.Duration("nf1.anon.lifetime", time.Hour, "an anonymous registration's lifetime: the relay ends its connection then and the agent registers again")
	_ = fs.Int64("nf1.anon.leg_bytes", 128<<10, "bytes one relayed leg of an anonymous address's session carries, both ways, before the relay cuts it (account_required)")
	_ = fs.Duration("nf1.anon.leg_time", 2*time.Minute, "how long one relayed leg of an anonymous address's session lives before the relay cuts it (account_required)")
	_ = fs.Int("nf1.anon.bucket_bytes", 1<<20, "relayed bytes of all the anonymous sessions of one source (IPv4 address, IPv6 /64), across its registrations")
	_ = fs.Float64("nf1.anon.bucket_rate", 1024, "refill of nf1.anon.bucket_bytes, bytes a second")
	_ = fs.Int("nf1.anon.max", 1024, "anonymous registrations open on this replica")
	_ = fs.Int("nf1.anon.source_max", 8, "anonymous registrations open from one source (IPv4 address, IPv6 /64)")
	_ = fs.Float64("nf1.anon.source_rate", 1.0/60, "new anonymous registrations a second from one source")
	_ = fs.Int("nf1.anon.source_burst", 8, "burst of nf1.anon.source_rate")
	// The class of addresses with no account that stay (core/nf1anon
	// parked.go, spec/ParkedAddr.tla): a person's own computer or phone,
	// reached by their paired phone. Per replica.
	_ = fs.Bool("nf1.parked.enabled", false, "keep addresses with no account registered for as long as their machine runs (a person's own computer that waits for their phone): the relay carries small messages and a direct path's signalling for them, never a file; a class of its own that takes no share's place; needs nf1.anon.enabled")
	_ = fs.Int("nf1.parked.max", 2000, "such addresses open on this replica, about 150 KiB of memory each")
	_ = fs.Int("nf1.parked.source_max", 8, "such addresses open from one source (IPv4 address, IPv6 /64): the phones and computers of one home")
	_ = fs.Int("nf1.parked.prefix_max", 64, "such addresses open from one IPv6 /48")
	_ = fs.Int("nf1.parked.new_keys", 8, "addresses the relay does not know that one source brings at once, no fewer than nf1.parked.source_max, or a full home waits after the relay restarted; its next waits nf1.parked.new_key_every")
	_ = fs.Duration("nf1.parked.new_key_every", time.Hour, "how long until a source may bring one more new address")
	_ = fs.Int64("nf1.parked.leg_bytes", 32<<10, "bytes one relayed leg of a session to such an address carries, both ways, before the relay cuts it (account_required)")
	_ = fs.Int("nf1.parked.bucket_bytes", 256<<10, "relayed bytes of one such address, over all its sessions and registrations")
	_ = fs.Float64("nf1.parked.bucket_rate", 64, "refill of nf1.parked.bucket_bytes, bytes a second")
	_ = fs.Duration("nf1.parked.idle", 30*24*time.Hour, "such an address that nobody reached for so long is let go at its next registration")
	_ = fs.Duration("nf1.parked.heartbeat", time.Minute, "the relay's heartbeat to the machine of such an address; the connection's own keepalive notices a dead line meanwhile")
	// The share mailbox (/s, /p; core/anonshare): a source is an IPv4
	// address or an IPv6 /64. Per replica.
	_ = fs.Int64("nf1.anon.share_bytes", 5_000_000_000, "bytes one anonymous share (/s) relays at most; a larger one is refused before any byte, naming the cap")
	_ = fs.Int64("nf1.anon.share_day_bytes", 10_000_000_000, "bytes the anonymous shares of one source relay a day (refills over 24 h)")
	_ = fs.Int("nf1.anon.share_per_hour", 30, "anonymous shares opened an hour from one source")
	_ = fs.Int("nf1.anon.share_failed_claims_per_hour", 30, "share codes entered an hour from one source that did not pair (no such code, or wrong words); past it the relay refuses every code from there before it looks it up; a code that pairs is free")
	_ = fs.Int64("nf1.anon.share_rate", 0, "bytes a second the relay carries for anonymous shares, every share together, split equally between the shares moving bytes at the time: a share alone gets all of it, one of 200 a 200th, on all its streams and both ways; a share over its part is slowed, never cut. Set it so that shares leave the relay's CPU and link room for agents; 0: no cap")
	_ = fs.Int("nf1.anon.share_sessions", 400, "anonymous shares (/s, /p) the relay holds at once, every source together; past it a new one is refused as busy (the client tries another relay) and those it holds are untouched. 400 fits a 1 vCPU, 2 GB relay (about 0.4 MiB of RSS a share plus the kernel's tcp_mem); scale with the host's memory")
	// The part of the share mailbox that apps have without an account
	// (core/anonshare apps.go, spec/AppPool.tla).
	_ = fs.Int("nf1.anon.app_sessions", 0, "of nf1.anon.share_sessions, how many the apps built on the SDK (send/peer) hold at once without an account, every source together; past it an app is told that the relay is full for apps, and every other share is untouched. 0: a quarter. On a relay of your own, for your app alone: the same as nf1.anon.share_sessions")
	_ = fs.Duration("nf1.anon.app_life", time.Hour, "how long this relay carries one session of such an app, from the moment the other side joined it; then it ends, and the app is told before. A session on a direct path goes on without the relay. 0: no limit")
	_ = fs.Int64("nf1.anon.app_day_bytes", 0, "bytes those apps relay a UTC day, all together; the box whose bytes do not fit ends, and an app is told that the relay is full for apps until the next day. Counted in memory: a restart begins the day again. 0: no total")
	// Plus passes (core/pluspass, spec/PlusPass.tla): a share opened with
	// one gets its tier's cap and no day budget. Unset plus_keys: the
	// relay takes none.
	_ = fs.String("nf1.anon.plus_issuer", "", "the Plus pass issuer's spend URL (https; http to loopback in a lab): the relay asks it to spend each pass, and refuses the open when it does not answer (nothing spent; the app keeps the pass); required with nf1.anon.plus_keys")
	_ = fs.String("nf1.anon.plus_keys", "", "a JSON file {\"plus_keys\": [...]}: the issuer's published pass keys, each its tier, epoch, expiry and share cap (the relay list's own entries), read at start; or the signed relay list's https URL, read every minute (with nf1.anon.plus_keys_root); empty: the relay takes no Plus passes")
	_ = fs.String("nf1.anon.plus_keys_root", "", "the root key the relay list at nf1.anon.plus_keys is signed under (base64 of the Ed25519 public key; two, comma separated, during a change); unused with a keys file")
	_ = fs.StringSlice("nf1.anon.plus_tiers", nil, "the Plus pass tiers this relay takes (tier names of plus_keys, e.g. plus,oneoff); a pass of another tier is refused as not here before anything is spent, and the app opens on the next listed relay; empty: every tier of plus_keys")
	_ = fs.Bool("nf1.anon.free_relay_paused", false, "carry the signalling only of every anonymous share (/s) opened without a Plus pass: 1 MiB and 256 bytes a second more, so its files go direct, for as long as they take; bytes past that end it with notice 21 (signalling only, relay data refused: the app says free relay transfers are paused and does not try the next listed relay). Plus pass shares and pairs (/p) are untouched. Read at start; true here cannot be undone by nf1.anon.runtime_file (the pause in effect is this flag OR the file's OR nf1.anon.month_free_relay_bytes reached)")
	_ = fs.String("nf1.anon.runtime_file", "", "a JSON file {\"free_relay_paused\": true|false} the fleet controller writes: hot, re-read whenever it changes, no restart (the path itself is read at start). Its free_relay_paused is ORed with nf1.anon.free_relay_paused; a missing file is false, one that does not parse keeps the last good value (logged); empty: no file")
	// The share relay's monthly relayed-byte budget (core/anonshare Month,
	// spec/RelayBudget.tla). 0: none.
	_ = fs.Int64("nf1.anon.month_relay_bytes", 0, "bytes the anonymous shares (/s) relay a UTC calendar month, every share together; at or over it a new share is refused as not here before anything is spent (the app opens on the next listed relay) and shares already flowing finish; 0: no budget. Needs nf1.anon.month_relay_file")
	_ = fs.Int64("nf1.anon.month_free_relay_bytes", 0, "at or over this many bytes of that same count (Plus shares' bytes are in it), every new anonymous share without a Plus pass is as with nf1.anon.free_relay_paused until the UTC month turns: direct only, and the app says that free relay transfers are paused until the 1st. Shares already flowing finish; Plus pass shares and pairs (/p) are untouched. Under nf1.anon.month_relay_bytes when both are set; 0: no limit. Needs nf1.anon.month_relay_file")
	_ = fs.String("nf1.anon.month_relay_file", "", "the file the month's relayed bytes are kept in (fsynced ahead of the bytes, so a restart forgets none); required with nf1.anon.month_relay_bytes and nf1.anon.month_free_relay_bytes")
	_ = fs.Int("nf1.anon.share_stalled", 100, "stalled anonymous connections (a record waited 5 s for its receiver to read) the relay holds at once: each stream attached to a stalled share's held ends counts (a striped share: each stripe), and at least once per 64 KiB record it holds; past it the relay closes the share holding the oldest stalled connection (both parties are told to share again) and flowing ones are untouched. Each holds up to its socket buffers in the kernel; set it so their sum stays within tcp_mem (the share relay's install derives it: half of tcp_mem's max / 3.5 MiB a connection)")

	// ── Admin API ───────────────────────────────────────────────────────
	_ = fs.String("admin.message", "", "admin message displayed to agents on connect and on the landing page (empty = no message)")

	// ── Header & URL Rewriting (Gap 10) ─────────────────────────────────
	_ = fs.StringToString("http.request_headers.add", nil, "headers to inject into every proxied request (name=value pairs)")
	_ = fs.StringSlice("http.request_headers.remove", nil, "request header names to strip before forwarding to the agent")
	_ = fs.StringToString("http.response_headers.add", nil, "headers to inject into every response from the agent (name=value pairs)")
	_ = fs.StringSlice("http.response_headers.remove", nil, "response header names to strip before returning to the client")
	_ = fs.String("http.url_rewrite.pattern", "", "Go regex applied to request URL path before dispatch (empty = disabled)")
	_ = fs.String("http.url_rewrite.replacement", "", "replacement string for url_rewrite.pattern (supports $1 back-references)")

	// ── Fleet (IoT Command & Control) ───────────────────────────────────

	// ── TCP Tunneling (Gap 3 — SSH / RDP / Database) ───────────────────
	// tcp.enabled activates the raw TCP tunneling engine.  When false
	// (default) ConnectTCP returns Unimplemented.
	_ = fs.Bool("tcp.enabled", false, "enable raw TCP tunneling over gRPC (SSH, RDP, database, etc.)")
	// tcp.endpoints maps listen addresses to agentID|targetAddr pairs.
	// Example config file:
	//   [tcp.endpoints]
	//     ":2222" = "mydevice|localhost:22"        # SSH
	//     ":3389" = "mywinpc|localhost:3389"       # RDP
	//     ":5432" = "lan-gw|192.168.1.10:5432"    # LAN Postgres
	_ = fs.StringToString("tcp.endpoints", nil,
		"TCP tunnel endpoints: listenAddr=agentID|targetAddr (e.g. ':2222=mydevice|localhost:22')")

	// ── Native SSH/SCP Proxy ──────────────────────────────────────────
	// ssh.proxy.enabled serves the client sessions at /connect/ (nfltr
	// ssh-proxy).  Requires tcp.enabled=true.  Defaults to false.
	_ = fs.Bool("ssh.proxy.enabled", false,
		"enable native SSH/SCP proxy via HTTP connection hijacking (requires tcp.enabled=true)")
	// ssh.proxy.target_host overrides the host portion of the target address
	// the agent dials.  The port comes from the URL path.  Default: localhost.
	_ = fs.String("ssh.proxy.target_host", "localhost",
		"target host the agent dials for SSH proxy connections (default: localhost)")

	// ── TCP / SSH Proxy Dial Retries ──────────────────────────────────
	// tcp.dial_max_retries controls how many times DialAgentWithRetry
	// attempts to reach an agent before returning an error.  Used by the
	// SSH proxy and browser terminal handlers.
	_ = fs.Int("tcp.dial_max_retries", 3,
		"max attempts to dial an agent for SSH proxy / terminal sessions")
	_ = fs.Duration("tcp.dial_retry_interval", 500*time.Millisecond,
		"base backoff interval between TCP dial retries (doubles each attempt, capped at 30s)")

	// ── End-to-end encryption of TCP sessions ────────────────────────
	// tcp.e2ee_policy is the operator's rule for the owner's TCP sessions
	// to named services (/connect): require refuses plain sessions and
	// agents that declare a plain service, forbid refuses E2EE sessions
	// and agents that declare an E2EE service, allow takes both.
	// tcp.e2ee_default is what a service that states nothing gets under
	// allow. A conflict is refused, never downgraded.
	_ = fs.String("tcp.e2ee_policy", E2EEAllow,
		"end-to-end encryption of TCP sessions to services: require, allow or forbid; env TCP_E2EE_POLICY")
	_ = fs.Bool("tcp.e2ee_default", false,
		"under tcp.e2ee_policy=allow, end-to-end encrypt the TCP services whose agent states no e2ee; env TCP_E2EE_DEFAULT")

	// ── E2EE TLS Passthrough ─────────────────────────────────────────
	// e2ee.tls_passthrough.enabled activates the SNI-based TLS passthrough
	// router.  When enabled, the server listens on a dedicated port, peeks
	// at the TLS ClientHello to extract the SNI hostname, maps it to an
	// agent ID, and forwards the raw encrypted bytes to the agent via the
	// TCP tunneling subsystem.  The server never terminates TLS for this
	// traffic.  Requires tcp.enabled=true.
	_ = fs.Bool("e2ee.tls_passthrough.enabled", false,
		"enable SNI-based TLS passthrough routing for E2EE connections")
	// e2ee.tls_passthrough.port is the TCP port for the SNI router listener.
	_ = fs.String("e2ee.tls_passthrough.port", "4443",
		"TCP port for E2EE TLS passthrough SNI router (default: 4443)")
	// e2ee.tls_passthrough.base_domain is the base domain suffix of E2EE share
	// URLs: with base_domain "e2ee.example.com", an SNI of
	// "<share code>.e2ee.example.com" routes to the share's agent. A literal
	// agent ID does not route (agent_reach.go).
	_ = fs.String("e2ee.tls_passthrough.base_domain", "",
		"base domain of E2EE share URLs, <share code>.<base domain> (e.g. e2ee.example.com)")

	// p2p.turn.*: TURN for `nfltr p2p call`. Off unless both the URLs and the
	// shared secret (env P2P_TURN_SECRET only, never a flag) are set; the
	// relay then issues per-call TURN REST credentials valid for p2p.turn.ttl.
	_ = fs.String("p2p.turn.urls", "",
		"comma-separated TURN URLs offered to p2p calls (turn:host:port?transport=udp); empty = no TURN")
	_ = fs.Duration("p2p.turn.ttl", time.Hour,
		"lifetime of a per-call TURN credential (1m-24h)")
}

// loadFlags gives viper the flags' values without viper.BindPFlags: with a
// bound flag set, every Get of a dotted key that no Set or set flag answers
// copies all ~200 flags into a fresh map to check that no flag shadows it
// (viper's isPathShadowedInFlatMap), about 35 KB of garbage per read, and
// the relay reads config on every proxied request. A set flag becomes an
// override and the rest become defaults, which keeps the precedence a key
// had (set flag > env > default) and the value Get returned, since each is
// read through a viper bound to the flag set alone.
func loadFlags(v *viper.Viper, fs *flag.FlagSet) {
	bound := viper.New()
	if err := bound.BindPFlags(fs); err != nil {
		panic(fmt.Errorf("could not bind flags: %v", err))
	}
	fs.VisitAll(func(f *flag.Flag) {
		if f.Changed {
			v.Set(f.Name, bound.Get(f.Name))
		} else {
			v.SetDefault(f.Name, bound.Get(f.Name))
		}
	})
}

// renamedKeys are the core's keys spelled *.enable before
// v0.18.0: each is now *.enabled.
var renamedKeys = []string{"http.server.enable", "internal.enable", "metrics.enable",
	"profiling.enable", "rpc.agent.heartbeat.enable", "tls.enable", "security.audit.enable", "ratelimit.enable"}

// CheckRenamed refuses a renamed key (the core's eight, and a binary's own in
// more) still set in the environment: viper ignores an env name no key has,
// so TLS_ENABLE=true would start the relay with plain listeners. A flag of
// the old name is refused by the flag parser already. Remove after v1.0.0,
// once no deploy of an earlier relay remains.
func CheckRenamed(more ...string) error { return checkRenamed(os.LookupEnv, more...) }

// checkRenamed is CheckRenamed reading the environment through lookupEnv.
func checkRenamed(lookupEnv func(string) (string, bool), more ...string) error {
	var errs []error
	for _, k := range append(slices.Clone(renamedKeys), more...) {
		env := strings.ToUpper(strings.NewReplacer(".", "_", "-", "_").Replace(k))
		if _, ok := lookupEnv(env); ok {
			errs = append(errs, fmt.Errorf("%s is set: the key %s is now %sd (env %sD); rename it", env, k, k, env))
		}
	}
	return errors.Join(errs...)
}

// tcp.e2ee_policy values.
const (
	E2EERequire = "require"
	E2EEAllow   = "allow"
	E2EEForbid  = "forbid"
)

// NF1Hosts are the relay hosts nf1.hosts names, as an address's text carries
// them: a client leaves HTTPS's port out, so "relay.example.com:443" is
// relay.example.com.
func NF1Hosts() []string {
	hosts := slices.Clone(viper.GetStringSlice("nf1.hosts"))
	for i, h := range hosts {
		hosts[i] = strings.TrimSuffix(h, ":443")
	}
	return hosts
}

// CheckNF1 refuses nf1.enabled without nf1.hosts: such a relay would take
// no address's declaration;
// and nf1.anon.enabled without nf1.enabled, or with a limit that is not
// positive; and a negative
// nf1.relay_cap.
// A relay calls it before it starts.
func CheckNF1() error {
	if viper.GetBool("nf1.enabled") && len(viper.GetStringSlice("nf1.hosts")) == 0 {
		return fmt.Errorf("nf1.enabled needs nf1.hosts: the relay hosts its capability addresses name")
	}
	if viper.GetInt64("nf1.relay_cap") < 0 || viper.GetDuration("nf1.relay_cap_refresh") <= 0 {
		return fmt.Errorf("nf1.relay_cap must not be negative and nf1.relay_cap_refresh must be positive")
	}
	if !viper.GetBool("nf1.anon.enabled") {
		if viper.GetBool("nf1.parked.enabled") {
			return fmt.Errorf("nf1.parked.enabled needs nf1.anon.enabled")
		}
		return nil
	}
	switch {
	case !viper.GetBool("nf1.enabled"):
		return fmt.Errorf("nf1.anon.enabled needs nf1.enabled")
	case viper.GetInt64("nf1.anon.share_rate") < 0:
		return fmt.Errorf("nf1.anon.share_rate must not be negative (0: no cap)")
	case viper.GetInt("nf1.anon.app_sessions") < 0, viper.GetInt64("nf1.anon.app_day_bytes") < 0:
		return fmt.Errorf("nf1.anon.app_sessions (0: a quarter of nf1.anon.share_sessions) and nf1.anon.app_day_bytes (0: no total) must not be negative")
	case viper.GetDuration("nf1.anon.app_life") < 0:
		return fmt.Errorf("nf1.anon.app_life (0: no limit) must not be negative")
	case viper.GetDuration("nf1.anon.lifetime") <= 0, viper.GetInt64("nf1.anon.leg_bytes") <= 0, viper.GetDuration("nf1.anon.leg_time") <= 0,
		viper.GetInt("nf1.anon.bucket_bytes") <= 0, viper.GetFloat64("nf1.anon.bucket_rate") < 0,
		viper.GetInt("nf1.anon.max") <= 0, viper.GetInt("nf1.anon.source_max") <= 0, viper.GetFloat64("nf1.anon.source_rate") <= 0, viper.GetInt("nf1.anon.source_burst") <= 0:
		return fmt.Errorf("nf1.anon.*: every limit must be positive (bucket_rate may be 0): an anonymous address without them is a free relay")
	}
	if !viper.GetBool("nf1.parked.enabled") {
		return nil
	}
	for _, k := range []string{"max", "source_max", "prefix_max", "new_keys", "new_key_every", "leg_bytes", "bucket_bytes", "idle", "heartbeat"} {
		if viper.GetDuration("nf1.parked."+k) <= 0 { // a number reads as nanoseconds
			return fmt.Errorf("nf1.parked.%s must be positive: an address that stays without its limits is a free relay", k)
		}
	}
	if viper.GetFloat64("nf1.parked.bucket_rate") < 0 {
		return fmt.Errorf("nf1.parked.bucket_rate must not be negative")
	}
	return nil
}

// ValidE2EEPolicy reports whether p is a tcp.e2ee_policy value.
func ValidE2EEPolicy(p string) bool {
	return p == E2EERequire || p == E2EEAllow || p == E2EEForbid
}
