// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package upcli implements `nfltr up`: several services from one config file
// in one process, each its own named agent, or (with agent:) all under one
// agent identity. Each service is the arguments of the existing `nfltr
// http` command or a tcp service, parsed and validated by its own
// parser, so there is one option model.
package upcli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/dustin/go-humanize"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/execsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/localendpoint"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/internal/platform/lazyregexp"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

// Service is one validated entry of the config: its parsed command config.
// Exactly one of HTTP and TCP is set.
type Service struct {
	Name string
	HTTP *tunnelcli.Config
	TCP  *transportcli.TCPService
	// E2EE of a tcp service under agent: (e2ee: true|false); unset leaves
	// it to the relay's policy and default.
	E2EE agentservices.E2EE
	// Connect is a connect: mapping run by the same supervisor.
	Connect *connectcli.Mapping
	// LocalNames is the local name stub (local_names:), run by the same
	// supervisor.
	LocalNames bool
	// E2EECert and E2EEKey are an http service's own E2EE certificate
	// (e2ee_cert, e2ee_key), "" for none.
	E2EECert, E2EEKey string
	// Direct of a tcp service in organisation mode or under an address (direct: true|false; organisation mode: on when unset):
	// its sessions may move to a direct path when the client asks.
	Direct agent.DirectMode
	// DirectSet: direct: was given (false included); unset takes the
	// machine's org_direct in organisation mode (agent.go).
	DirectSet bool
	// Queue: the service's target in this process (Common.Queues), never
	// set by a file; under agent: only.
	Queue *agent.SessionQueue
	// Perf: tcp: perf, the agent's own perf sink (nfltr perf) in place of
	// a target; under agent: only.
	Perf bool
	// Exec: exec: [argv], the program each admitted session runs
	// (execsvc), in place of a target; under agent: only, with e2ee: true
	// or address: true. MaxSessions (max_sessions, default 1) and
	// SessionTimeout (session_timeout, default none) are its bounds.
	Exec           []string
	MaxSessions    int
	SessionTimeout time.Duration
	// Publish of a tcp service in organisation mode (publish: <group>):
	// the organisation group it is dialled under, <group>/<service>; ""
	// for none (a machine dial only).
	Publish string
	// Identity of a tcp service in organisation mode (identity: http or
	// proxy-v2): what its target is told of who called; "" for nothing.
	Identity agent.Identity
	// Address serves a tcp service under agent: under a capability address
	// (address: true; nf1.go): end to end, reached with no account.
	Address bool
	// AddressFile (nfltr serve --address-file): the Address service's
	// address is written there, mode 0600, at every start, and not printed.
	AddressFile string
	// UDP: a udp service (udp: <port>; TCP holds its parsed entry): its
	// sessions are datagram associations to a UDP target.
	UDP bool
	// BrowserDirect lets an address's browser visitors open streams on
	// WebRTC data channels to this machine (browser_direct: true;
	// browser_direct: true); BrowserSTUN is the STUN
	// server ("host:port") its answers name (browser_stun:), "" for the
	// agent's relay (its --server address), which answers STUN on that
	// port's UDP beside its QUIC (relay-core core/stunserve).
	BrowserDirect bool
	BrowserSTUN   string
	// RelayCap (relay_cap:, nfltr serve --relay-cap) is the Address
	// service's daily cap on what the relay carries for strangers'
	// sessions, in bytes; nil: the relay's default.
	RelayCap *int64
	// key is the entry's config for a reload (reloadKey): an entry whose
	// key a reloaded file still has keeps running, untouched. file is the
	// File it came from.
	key   string
	file  *File
	inbox bool // the inbox's agent (nfltr inbox on): held elsewhere, left to that process
	// Fresh of a tcp service in organisation mode (fresh: <duration>): its
	// sessions are refused and cut once the organisation's CRL this
	// machine holds was signed that long ago (relay orgmachine.Fresh:
	// 2h to 24h); 0: no bound but the CRL's own NextUpdate.
	Fresh time.Duration
}

// File is a loaded config.
type File struct {
	Services []Service
	// Connect are the outbound mappings (connect:), Status the status
	// endpoint (status:), "" for none.
	Connect []*connectcli.Mapping
	Status  string
	// Approvals is where the approvals page is served (approvals: a
	// loopback address; orgcli.ServeApprovals), "" for nowhere.
	Approvals string
	// IdentityJWKS is where the key set of identity: http's assertions is
	// served (identity_jwks: host:port, jwks.go); "" for nowhere.
	IdentityJWKS string
	// Agent, when set (agent: in the file), runs every service under that
	// one agent identity: Identity is its runtime config (agent.go).
	Agent    string
	Identity *tunnelcli.Config
	// Health is the probe of the published services (health:, defaults
	// without it); the agent advertises their health (health.go).
	Health HealthConfig
	// LocalNames is the local name stub's address (local_names:, "" off;
	// local_names.go).
	LocalNames string
	// Inbox is the inbox's agent (nfltr inbox on; inbox.go), nil when
	// off; inboxDir its directory.
	Inbox    *File
	inboxDir string
	common   Common // the file's relay, for local names' mappings
	// keys are the entries' reload keys (reloadKey) by entry: "connect
	// <name>", a service's name, the agent's name, "local_names".
	keys map[string]string
}

// reloadKey is an entry's config as a reload compares it: its YAML as
// canonical JSON (keys sorted, comments and layout dropped), with the
// top-level keys every entry takes.
func reloadKey(kind, name string, node *yaml.Node, top map[string]string) string {
	var v any
	if node != nil {
		_ = node.Decode(&v)
	}
	b, _ := json.Marshal([]any{kind, name, v, top["keepalive"], top["transport"], top["inspect"]})
	return string(b)
}

// Common holds the `nfltr up` flags every service shares; empty means the
// single commands' own default (environment, saved config).
type Common struct {
	Server, HTTPAddr string
	// Keepalive is the file's top-level keepalive: (--keepalive of every
	// service that sets none, and of the agent: identity).
	Keepalive string
	// Transport is the file's top-level transport: (--transport of every
	// service).
	Transport string
	// NoInspect is the file's top-level inspect: false (every connect:
	// mapping that sets no inspect: of its own).
	NoInspect bool
	// Queues are services' targets in this process, by service name, in
	// place of a port or forward: (nfltr serve's front: no loopback
	// port); no file sets one.
	Queues map[string]*agent.SessionQueue
}

// ConfigError is a config problem, naming the service and key it is in. It
// never carries a secret value.
type ConfigError struct {
	Service, Key, Msg string
}

func (e *ConfigError) Error() string {
	switch {
	case e.Service == "":
		return e.Msg
	case e.Key == "":
		return fmt.Sprintf("service %q: %s", e.Service, e.Msg)
	}
	return fmt.Sprintf("service %q, key %q: %s", e.Service, e.Key, e.Msg)
}

var (
	// serviceNameRe: a service name is its agent's name, part of URLs and
	// host names, so a DNS label.
	serviceNameRe = lazyregexp.New(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	keyRe         = lazyregexp.New(`^[a-z][a-z0-9_]*$`)
	envRefRe      = lazyregexp.New(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
)

// processKeys are flags `nfltr up` sets for the whole process, never per
// service.
var processKeys = map[string]string{
	"agent":     "the service's key is its agent name, or the file's top-level agent: names the one agent of all its services",
	"server":    "set for the whole process: nfltr up --server, or the environment",
	"http_addr": "set for the whole process: nfltr up --http-addr, or the environment",
	"tls":       "set for the whole process: RPC_TLS in the environment",
	"tls_cert":  "set for the whole process: NFLTR_TLS_CERT_FILE in the environment",
	"tls_key":   "set for the whole process: NFLTR_TLS_KEY_FILE in the environment",
	"tls_ca":    "set for the whole process: NFLTR_TLS_CA_FILE in the environment",
}

// secretKeys hold credentials; the value is the separator before the secret
// part ("user:password" keeps the user name in the clear).
var secretKeys = map[string]string{
	"share_auth":   ":",
	"basic_auth":   ":",
	"share_bearer": "",
	"share_header": "=",
}

// Load reads and validates the config at path. Every service is parsed by
// its command's own parser before anything connects: the first problem is a
// *ConfigError and nothing is returned.
func Load(path string, common Common) (*File, error) {
	if os.Getenv("AGENT_ID") != "" || os.Getenv("AgentID") != "" {
		return nil, &ConfigError{Msg: "AGENT_ID is set, which would give every service the same agent name: unset it (nfltr up names each agent after its service)"}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	return parse(data, info.Mode().Perm(), path, common)
}

// load is Load for nfltr up: with no -c (given false) and no file at path,
// on the machine that holds an organisation's issuer (nfltr org init), it
// is a file with nothing in it and issuerOnly: nfltr up serves the issuer
// alone. Without an issuer that is an error naming why.
func load(path string, given bool, common Common) (f *File, issuerOnly bool, err error) {
	f, err = Load(path, common)
	if given || !errors.Is(err, os.ErrNotExist) {
		return f, false, err
	}
	if !orgissuer.Exists(transportcli.OrgIssuerDir()) {
		machine := filepath.Join(transportcli.OrgIssuerDir(), "machine")
		_, serr := os.Stat(filepath.Join(machine, orgmachine.CertFile))
		if errors.Is(serr, os.ErrNotExist) {
			err = fmt.Errorf("%w: %w", errNotJoined, err) // nfltr up pairs it (pairHere)
		} else if serr == nil { // no QR for a joined computer (pair-qr: a computer already joined)
			return nil, false, fmt.Errorf("%w; this computer is joined to an organisation already (%s), so nfltr up shows no pairing QR and, with no config file, has nothing to serve here: give it a config (nfltr up -c FILE); to pair it to another organisation, leave this one first: nfltr logout, then nfltr up", err, machine)
		}
		return nil, false, fmt.Errorf("%w; with no config file nfltr up serves this machine's organisation issuer, and it holds no organisation issuer (nfltr org init)", err)
	}
	return &File{common: common}, true, nil
}

// Parse validates a config given as data (named name in errors), as Load
// does a file readable by its owner only: nfltr serve's one service.
func Parse(data []byte, name string, common Common) (*File, error) {
	return parse(data, 0o600, name, common)
}

func parse(data []byte, perm os.FileMode, path string, common Common) (*File, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, &ConfigError{Msg: fmt.Sprintf("%s: %v", path, err)}
	}
	if len(doc.Content) == 0 { // nothing (comments only): publish nothing, keep the machine (nfltr daemon's daemon.yaml)
		return &File{common: common}, nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, &ConfigError{Msg: path + ": want a mapping with a services: key"}
	}
	var servicesNode, connectNode, healthNode *yaml.Node
	top := map[string]string{}
	for i := 0; i < len(root.Content); i += 2 {
		k, v := root.Content[i].Value, root.Content[i+1]
		switch k {
		case "services", "agent", "mode", "keepalive", "transport", "connect", "status", "inspect", "health", "local_names", "identity_jwks", "approvals":
		default:
			return nil, &ConfigError{Msg: fmt.Sprintf("%s line %d: unknown top-level key %q (want services, connect, status, inspect, agent, mode, keepalive, transport, health, local_names, identity_jwks, approvals)", path, root.Content[i].Line, k)}
		}
		if _, dup := top[k]; dup {
			return nil, &ConfigError{Msg: fmt.Sprintf("%s line %d: %s is defined twice", path, root.Content[i].Line, k)}
		}
		top[k] = v.Value
		switch {
		case k == "services":
			servicesNode = v
		case k == "connect":
			connectNode = v
		case k == "health":
			healthNode = v
		case v.Kind != yaml.ScalarNode || v.Value == "":
			return nil, &ConfigError{Msg: fmt.Sprintf("%s line %d: %s takes one value", path, root.Content[i].Line, k)}
		}
	}
	agentName := top["agent"]
	if k := top["keepalive"]; k != "" {
		if _, err := agentwire.ParseLiveness(k); err != nil {
			return nil, &ConfigError{Key: "keepalive", Msg: err.Error()}
		}
		common.Keepalive = k
	}
	if t := top["transport"]; t != "" {
		if _, err := agent.ParseTransport(t); err != nil {
			return nil, &ConfigError{Key: "transport", Msg: err.Error()}
		}
		common.Transport = t
	}
	if v := top["inspect"]; v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			return nil, &ConfigError{Key: "inspect", Msg: "want true or false"}
		}
		common.NoInspect = !on
	}
	if top["mode"] != "" && agentName == "" {
		return nil, &ConfigError{Msg: path + ": mode: applies to one agent identity (agent:); without it set mode per service"}
	}
	if servicesNode == nil && connectNode == nil && top["local_names"] == "" && top["approvals"] == "" {
		return nil, &ConfigError{Msg: path + ": want services: (published), connect: or local_names: (reached), approvals: (the approvals page), or several"}
	}
	if servicesNode != nil && (servicesNode.Kind != yaml.MappingNode || len(servicesNode.Content) == 0) {
		return nil, &ConfigError{Msg: path + ": services: must map service names to their options"}
	}
	if agentName != "" && servicesNode == nil {
		return nil, &ConfigError{Msg: path + ": agent: names the identity of services:; this file has none"}
	}
	groupOpen := runtime.GOOS != "windows" && perm&0o077 != 0
	seen := map[string]bool{}
	var err error
	f := &File{Agent: agentName, Status: top["status"], Approvals: top["approvals"], common: common, keys: map[string]string{}}
	if top["local_names"] != "" {
		f.keys["local_names"] = reloadKey("local_names", top["local_names"], nil, top)
	}
	if f.LocalNames, err = parseLocalNames(top["local_names"]); err != nil {
		return nil, err
	}
	if f.Status != "" && !localendpoint.Loopback(f.Status) {
		return nil, &ConfigError{Key: "status", Msg: "want a loopback address (127.0.0.1:<port>), unix:<path> or pipe:<name>"}
	}
	if f.Approvals != "" && !localendpoint.Loopback(f.Approvals) {
		return nil, &ConfigError{Key: "approvals", Msg: "want a loopback address (127.0.0.1:<port>) or unix:<path>: put your own TLS and domain in front of it"}
	}
	if connectNode != nil {
		if connectNode.Kind != yaml.MappingNode || len(connectNode.Content) == 0 {
			return nil, &ConfigError{Msg: path + ": connect: must map mapping names to { target:, listen: }"}
		}
		for i := 0; i < len(connectNode.Content); i += 2 {
			name := connectNode.Content[i].Value
			if seen["connect "+name] {
				return nil, &ConfigError{Service: name, Msg: fmt.Sprintf("defined twice (line %d)", connectNode.Content[i].Line)}
			}
			seen["connect "+name] = true
			m, err := loadConnect(name, connectNode.Content[i+1], common, groupOpen)
			if err != nil {
				return nil, err
			}
			f.Connect = append(f.Connect, m)
			f.keys["connect "+name] = reloadKey("connect", name, connectNode.Content[i+1], top)
		}
	}
	for i := 0; servicesNode != nil && i < len(servicesNode.Content); i += 2 {
		name := servicesNode.Content[i].Value
		if seen[name] {
			return nil, &ConfigError{Service: name, Msg: fmt.Sprintf("defined twice (line %d)", servicesNode.Content[i].Line)}
		}
		seen[name] = true
		svc, err := loadService(name, servicesNode.Content[i+1], common, agentName, top["mode"], groupOpen, perm, path)
		if err != nil {
			return nil, err
		}
		svc.Queue = common.Queues[name]
		f.Services = append(f.Services, svc)
		f.keys[name] = reloadKey("service", name, servicesNode.Content[i+1], top)
	}
	if agentName != "" {
		identity, err := agentIdentity(agentName, top["mode"], common, f.Services)
		if err != nil {
			return nil, err
		}
		f.Identity = identity
		// One entry runs every service: any change to the file but its
		// connect:, status:, identity_jwks:, approvals: and local_names:
		// restarts it.
		agentNode := &yaml.Node{Kind: yaml.MappingNode}
		for i := 0; i < len(root.Content); i += 2 {
			switch root.Content[i].Value {
			case "connect", "status", "identity_jwks", "approvals", "local_names":
			default:
				agentNode.Content = append(agentNode.Content, root.Content[i], root.Content[i+1])
			}
		}
		f.keys[agentName] = reloadKey("agent", agentName, agentNode, top)
	}
	if f.Health, err = parseHealth(healthNode); err != nil {
		return nil, err
	}
	if healthNode != nil && (f.Identity == nil || len(healthTargets(f.Identity.Services)) == 0) {
		return nil, &ConfigError{Key: "health", Msg: "health: probes the services published under a group (publish:); this file publishes none"}
	}
	f.IdentityJWKS = top["identity_jwks"]
	if err := checkIdentityJWKS(f); err != nil {
		return nil, err
	}
	return f, nil
}

func loadService(name string, node *yaml.Node, common Common, agentName, agentMode string, groupOpen bool, perm os.FileMode, path string) (Service, error) {
	fail := func(key, format string, a ...any) (Service, error) {
		return Service{}, &ConfigError{Service: name, Key: key, Msg: fmt.Sprintf(format, a...)}
	}
	switch {
	case agentName != "" && !agentservices.ValidName(name):
		return fail("", "invalid service name: use lowercase letters, digits and dashes, starting with a letter")
	case agentName == "" && !serviceNameRe.MatchString(name):
		return fail("", "invalid service name: use lowercase letters, digits and dashes (it is the agent name)")
	}
	if node.Kind != yaml.MappingNode {
		return fail("", "want a mapping of options, e.g. { http: 3000 }")
	}
	var kind, target string
	var execArgv []string
	var opts []string
	keys := map[string]bool{}
	for i := 0; i < len(node.Content); i += 2 {
		key, val := node.Content[i].Value, node.Content[i+1]
		if keys[key] {
			return fail(key, "set twice")
		}
		keys[key] = true
		if key == "http" || key == "tcp" || key == "udp" || key == "exec" {
			if kind != "" {
				return fail(key, "a service is one of http, tcp, udp or exec")
			}
			if key == "exec" { // a tcp service whose target is a program (execsvc)
				for _, item := range val.Content {
					if item.Kind != yaml.ScalarNode || item.Value == "" {
						return fail(key, "want the program's argv as a list of strings")
					}
					execArgv = append(execArgv, item.Value)
				}
				if val.Kind != yaml.SequenceNode || len(execArgv) == 0 {
					return fail(key, "want the program's argv as a list, e.g. exec: [herdr, terminal, session, control, \"w1:p1\"]")
				}
				kind, target = "tcp", "exec"
				continue
			}
			if val.Kind != yaml.ScalarNode || val.Value == "" {
				return fail(key, "want a port or (http) a URL or directory")
			}
			kind, target = key, val.Value
			continue
		}
		opts = append(opts, key)
	}
	if kind == "" {
		return fail("", "want an http:, tcp:, udp: or exec: key")
	}
	// A udp service is a tcp
	// service's entry under agent: whose sessions are datagram
	// associations: its port or forward: is a UDP target.
	datagram := kind == "udp"
	if datagram {
		switch {
		case agentName == "":
			return fail("udp", "a udp service is a service under agent: (nfltr forward --udp <machine>/%s)", name)
		case keys["publish"]:
			return fail("publish", "publish of a udp service is not served yet (its health probe dials TCP)")
		}
		kind = "tcp"
	}
	// A tcp service is a named service of an agent (<machine>/<service>):
	// the agent-less, port-addressed one had no name to dial.
	if execArgv != nil && agentName == "" {
		return fail("exec", "an exec service is a service under agent: (add agent: <name>; another machine reaches it as <machine>/%s)", name)
	}
	if kind == "tcp" && agentName == "" {
		return fail("tcp", "a tcp service is a service under agent: (add agent: <name>; another machine reaches it as <machine>/%s)", name)
	}

	fs := tunnelcli.HTTPFlagSet()
	if kind == "tcp" {
		fs = transportcli.TCPFlagSet()
	}
	args := []string{"--agent=" + name}
	if agentName != "" {
		args[0] = "--agent=" + agentName
	}
	if common.Server != "" {
		args = append(args, "--server="+common.Server)
	}
	if common.Keepalive != "" && !keys["keepalive"] {
		args = append(args, "--keepalive="+common.Keepalive)
	}
	if common.Transport != "" {
		args = append(args, "--transport="+common.Transport)
	}
	if kind == "http" {
		if common.HTTPAddr != "" {
			args = append(args, "--http-addr="+common.HTTPAddr)
		}
		if !keys["health_addr"] { // services must not share the single commands' fixed health port
			args = append(args, "--health-addr=127.0.0.1:0")
		}
	}
	var e2ee agentservices.E2EE
	var direct agent.DirectMode
	var directSet bool
	var publish string
	var identity agent.Identity
	var address, browserDirect bool
	var browserSTUN string
	var relayCap *int64
	var fresh time.Duration
	maxSessions, sessionTimeout := 1, time.Duration(0)
	var certFile, keyFile string
	for i := 0; i < len(node.Content); i += 2 {
		key, val := node.Content[i].Value, node.Content[i+1]
		if key == "http" || key == "tcp" || key == "udp" || key == "exec" {
			continue
		}
		if key == "max_sessions" || key == "session_timeout" {
			if execArgv == nil {
				return fail(key, "%s bounds an exec: service", key)
			}
			if val.Kind != yaml.ScalarNode {
				return fail(key, "want one value")
			}
			if key == "max_sessions" {
				n, err := strconv.Atoi(val.Value)
				if err != nil || n < 1 {
					return fail(key, "want a number of sessions, 1 or more")
				}
				maxSessions = n
				continue
			}
			d, err := cliutil.Length(val.Value)
			if err != nil || d <= 0 {
				return fail(key, "want a duration (60s, 8h, 1d)")
			}
			sessionTimeout = d
			continue
		}
		if key == "e2ee" && kind == "tcp" {
			// Not a tcp service flag: the services table's own (agent:).
			on, err := strconv.ParseBool(val.Value)
			if val.Kind != yaml.ScalarNode || err != nil {
				return fail(key, "want true or false")
			}
			e2ee = agentservices.E2EEOff
			if on {
				e2ee = agentservices.E2EEOn
			}
			continue
		}
		if key == "direct" && kind == "tcp" {
			// The services table's own (agent:), like e2ee.
			m, err := transportcli.ParseDirect(val.Value)
			if val.Kind != yaml.ScalarNode || err != nil {
				msg := "want true or false"
				if err != nil && strings.EqualFold(strings.TrimSpace(val.Value), "public") {
					msg = err.Error()
				}
				return fail(key, "%s", msg)
			}
			direct, directSet = m, true
			continue
		}
		if key == "publish" && kind == "tcp" {
			// The services table's own (agent:), like direct.
			if val.Kind != yaml.ScalarNode || !agentservices.ValidLabel(val.Value) {
				return fail(key, "want one organisation group (lowercase letters, digits and dashes)")
			}
			publish = val.Value
			continue
		}
		if key == "identity" && kind == "tcp" {
			// The services table's own (agent:), like publish.
			switch {
			case datagram:
				return fail(key, "identity is for a tcp service: a udp service's datagrams carry no header")
			case val.Kind != yaml.ScalarNode || (val.Value != string(agent.IdentityHTTP) && val.Value != string(agent.IdentityProxyV2)):
				return fail(key, "want %s (Nfltr-* headers on each HTTP request) or %s (a PROXY protocol v2 header)", agent.IdentityHTTP, agent.IdentityProxyV2)
			}
			identity = agent.Identity(val.Value)
			continue
		}
		if key == "address" && kind == "tcp" {
			// The services table's own (agent:), like publish.
			on, err := strconv.ParseBool(val.Value)
			if val.Kind != yaml.ScalarNode || err != nil {
				return fail(key, "want true or false")
			}
			address = on
			continue
		}
		if key == "fresh" && kind == "tcp" {
			// The services table's own (agent:), like publish; its range is
			// orgmachine.Fresh's (agent.go).
			d, err := cliutil.Length(val.Value)
			if val.Kind != yaml.ScalarNode || err != nil || d <= 0 {
				return fail(key, "want a duration (2h, 6h, 1d)")
			}
			fresh = d
			continue
		}
		if key == "relay_cap" && kind == "tcp" {
			// The services table's own (agent:), like address: a tcp
			// service without agent: is refused above (SA1b).
			n, err := humanize.ParseBytes(val.Value)
			if val.Kind != yaml.ScalarNode || err != nil || n > math.MaxInt64 {
				return fail(key, "want a size in bytes a day (4GiB, 500MB, 0)")
			}
			c := int64(n)
			relayCap = &c
			continue
		}
		if (key == "browser_direct" || key == "browser_stun") && kind == "tcp" {
			// The services table's own (agent:), like address.
			if val.Kind != yaml.ScalarNode {
				return fail(key, "want one value")
			}
			if key == "browser_stun" {
				if _, port, err := net.SplitHostPort(val.Value); err != nil || port == "" {
					return fail(key, "want a STUN server's host:port")
				}
				browserSTUN = val.Value
				continue
			}
			on, err := strconv.ParseBool(val.Value)
			if err != nil {
				return fail(key, "want true or false")
			}
			browserDirect = on
			continue
		}
		if why, ok := processKeys[key]; ok {
			return fail(key, "%s", why)
		}
		if agentName != "" && !agentServiceKeys[kind][key] {
			return fail(key, "not supported for a service under agent: %s (it takes %s); remove agent: to run this service as its own agent", agentName, keyList(agentServiceKeys[kind]))
		}
		var f *flag.Flag
		if keyRe.MatchString(key) {
			f = fs.Lookup(strings.ReplaceAll(key, "_", "-"))
		}
		if f == nil {
			return fail(key, "unknown key for a %s service (keys are `nfltr %s` flags with _ for -; see nfltr %s --help)", kind, kind, kind)
		}
		var raws []string
		switch val.Kind {
		case yaml.ScalarNode:
			raws = []string{val.Value}
		case yaml.SequenceNode:
			if !repeatableFlag(f.Value) {
				return fail(key, "takes one value, not a list")
			}
			for _, item := range val.Content {
				if item.Kind != yaml.ScalarNode {
					return fail(key, "want a list of values")
				}
				raws = append(raws, item.Value)
			}
		default:
			return fail(key, "want a value or a list of values")
		}
		for _, raw := range raws {
			if literalSecret(key, raw) && groupOpen {
				return fail(key, "holds a literal secret and %s is readable by group or others (mode %04o): reference it as ${ENV_VAR}, or chmod 600 %s", path, perm, path)
			}
			v, err := expandEnv(raw)
			if err != nil {
				return fail(key, "%v", err)
			}
			if err := f.Value.Set(v); err != nil { // the flag's own value check, by key
				if _, secret := secretKeys[key]; secret {
					return fail(key, "invalid value")
				}
				return fail(key, "invalid value %q: %v", v, err)
			}
			args = append(args, "--"+f.Name+"="+v)
			switch key {
			case "e2ee_cert":
				certFile = v
			case "e2ee_key":
				keyFile = v
			}
		}
	}
	target, err := expandEnv(target)
	if err != nil {
		return fail(kind, "%v", err)
	}
	perf := kind == "tcp" && target == "perf"
	if execArgv != nil {
		// Admitted by the organisation's rules (and recorded) or by an
		// address the operator chose; never by the relay's account check
		// alone.
		switch {
		case keys["forward"]:
			return fail("forward", "an exec service's target is its program: give no forward")
		case keys["identity"]:
			return fail("identity", "an exec service's program reads no caller header")
		case e2ee != agentservices.E2EEOn && !address:
			return fail("exec", "an exec service needs e2ee: true (the organisation's rules admit, and record, each session) or address: true (whoever holds the address)")
		}
		if _, err := exec.LookPath(execArgv[0]); err != nil {
			return fail("exec", "%v", err)
		}
		if sweep, err := execsvc.SweepArgv(execArgv); err != nil {
			return fail("exec", "%v", err)
		} else if sweep != nil && maxSessions > 1 {
			return fail("max_sessions", "an exec service run as its own user serves one session at a time (each session's end kills every process of that user): max_sessions 1")
		}
		target = "1" // the service's session queue replaces it at start (runAgent)
	}
	switch {
	case perf && keys["forward"]:
		return fail("forward", "a perf sink is served by the agent itself: give no forward")
	case perf && datagram && keys["direct"]:
		return fail("direct", "direct paths of a udp perf sink are not served yet (a queued service): serve a UDP echo, udp: <port>, direct: true")
	case perf:
		target = "1" // the sink's loopback address replaces it at start (runAgent)
	}
	if m := strings.ToLower(agentMode); agentName != "" && kind == "http" && (m == "verified" || m == "inspectable") {
		// The agent's mode is the service's: its share checks (sign-in
		// needs a relay that reads the requests) are judged under it (a
		// mode it does not take is agentIdentity's error).
		args = append(args, "--mode="+m)
	}
	args = append(args, target)

	if relayCap != nil && !address {
		return fail("relay_cap", "relay_cap is the cap of a capability address: add address: true")
	}
	svc := Service{Name: name, E2EE: e2ee, E2EECert: certFile, E2EEKey: keyFile, Direct: direct, DirectSet: directSet, Publish: publish, Identity: identity, Perf: perf, Address: address, UDP: datagram, BrowserDirect: browserDirect, BrowserSTUN: browserSTUN, RelayCap: relayCap, Fresh: fresh}
	if execArgv != nil {
		svc.Exec, svc.MaxSessions, svc.SessionTimeout = execArgv, maxSessions, sessionTimeout
	}
	if kind == "http" {
		svc.HTTP, err = tunnelcli.ParseHTTPArgs(args, io.Discard)
	} else if address { // may be served with no account (nf1-anon; agentIdentity decides)
		svc.TCP, err = transportcli.ParseTCPNoCredentialArgs(args, io.Discard)
	} else {
		svc.TCP, err = transportcli.ParseTCPArgs(args, io.Discard)
	}
	if err != nil {
		return fail("", "%v", err)
	}
	if svc.TCP != nil {
		// forward: unix:/abs/path: the agent's services table dials the
		// socket (relay client agent.Service); a status socket served
		// without a loopback port.
		if path, ok := strings.CutPrefix(svc.TCP.Forward, "unix:"); ok && !filepath.IsAbs(path) {
			return fail("forward", "a unix socket path must be absolute: %q", path)
		}
	}
	return svc, nil
}

// expandEnv replaces each ${VAR} with its environment value; an unset or
// empty variable is an error, never an empty value.
func expandEnv(s string) (string, error) {
	var missing string
	out := envRefRe.ReplaceAllStringFunc(s, func(ref string) string {
		name := envRefRe.FindStringSubmatch(ref)[1]
		v := os.Getenv(name)
		if v == "" && missing == "" {
			missing = name
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("environment variable %s is not set", missing)
	}
	return out, nil
}

// literalSecret reports whether a secret key's raw value holds secret text
// itself rather than only ${VAR} references.
func literalSecret(key, raw string) bool {
	sep, ok := secretKeys[key]
	if !ok {
		return false
	}
	secret := raw
	if sep != "" {
		if _, after, found := strings.Cut(raw, sep); found {
			secret = after
		}
	}
	return envRefRe.ReplaceAllString(secret, "") != ""
}

// repeatableFlag: a flag that takes a list in the file (one --flag per item).
func repeatableFlag(v flag.Value) bool {
	switch v.(type) {
	case *tunnelcli.StringSlice:
		return true
	}
	return false
}
