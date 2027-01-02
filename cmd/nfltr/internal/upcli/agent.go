// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/execsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/perfcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/dgram"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// Services under one agent identity (agent: in the file): one agent, one gRPC
// connection, one ConnectHTTP stream and one ConnectTCP tunnel for all the
// services. The relay addresses <agent>/<service>; the agent dials only the
// targets this file declares.

// agentServiceKeys are the per-service keys under agent:. Everything else
// configures the agent's single runtime (one request loop, the agent's
// E2EE certificate), so it is not per service; an http service's
// e2ee_cert/e2ee_key are its own certificate, which its E2EE share
// sessions alone end with. A tcp service's E2EE is organisation mode
// (e2ee: true), which ends with this machine's certificate and admits whom
// the organisation's access rules name (nfltr access allow).
var agentServiceKeys = map[string]map[string]bool{
	"http": {"share": true, "no_share": true, "share_auth": true, "share_bearer": true, "share_header": true,
		"share_ip_allowlist": true, "share_preset": true, "share_ttl": true, "share_login": true, "share_login_allow": true,
		"e2ee_cert": true, "e2ee_key": true, "dotfiles": true},
	"tcp": {"forward": true, "e2ee": true, "direct": true, "publish": true, "identity": true, "address": true, "relay_cap": true, "fresh": true, "browser_direct": true, "browser_stun": true},
}

// NewBrowserDirect makes a service's browser direct path (browser_direct:
// true) with its STUN server: set only by nfltr-browser (cmd/nfltr/browserapp),
// which links the WebRTC stack nfltr does not (TestBinaryLinkTable). nil in nfltr, which
// refuses browser_direct with ErrBrowserPlugin.
var NewBrowserDirect func(stun string) agent.BrowserDirect

// ErrBrowserPlugin is nfltr's refusal of browser_direct.
var ErrBrowserPlugin = errors.New("a browser direct path (WebRTC) is served by nfltr-browser: run `nfltr browser up ...` or `nfltr browser serve ...` (install: nfltr update --apply --with browser)")

func keyList(keys map[string]bool) string {
	var out []string
	for k := range keys {
		out = append(out, k)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// agentIdentity builds the runtime config of agent name serving services,
// parsed by `nfltr http`'s own parser for the identity-wide options.
func agentIdentity(name, mode string, common Common, services []Service) (*tunnelcli.Config, error) {
	fail := func(key, format string, a ...any) (*tunnelcli.Config, error) {
		return nil, &ConfigError{Key: key, Msg: fmt.Sprintf(format, a...)}
	}
	if !serviceNameRe.MatchString(name) {
		return fail("agent", "invalid agent name %q: use lowercase letters, digits and dashes", name)
	}
	if len(services) > agentservices.MaxServices {
		return fail("services", "at most %d services under one agent", agentservices.MaxServices)
	}
	if strings.EqualFold(mode, "passthrough") {
		return fail("mode", "passthrough is not supported under agent: (the agent must read each service's requests)")
	}
	args := []string{"--agent=" + name, "--health-addr=127.0.0.1:0", "--no-share"}
	if mode != "" {
		args = append(args, "--mode="+mode)
	}
	if common.Server != "" {
		args = append(args, "--server="+common.Server)
	}
	if common.HTTPAddr != "" {
		args = append(args, "--http-addr="+common.HTTPAddr)
	}
	if common.Keepalive != "" {
		args = append(args, "--keepalive="+common.Keepalive)
	}
	if common.Transport != "" {
		args = append(args, "--transport="+common.Transport)
	}
	parse := tunnelcli.ParseHTTPArgs
	if onlyAddresses(services) { // may serve with no account (nf1-anon)
		parse = tunnelcli.ParseNoCredentialArgs
	}
	cfg, err := parse(args, io.Discard)
	if err != nil {
		return nil, &ConfigError{Msg: fmt.Sprintf("agent %s: %v", name, err)}
	}
	anonymous := !tunnelcli.HasCredential(cfg)
	for _, s := range services {
		spec := tunnelcli.ServiceSpec{Name: s.Name}
		switch {
		case s.HTTP != nil:
			h := s.HTTP
			spec.Kind, spec.Target, spec.Share = agentservices.HTTP, h.Routes, h.Share
			spec.ShareAuth, spec.ShareIPAllowlist, spec.ShareBearer = h.ShareAuth, h.ShareIPAllowlist, h.ShareBearer
			spec.ShareHeaders, spec.SharePreset, spec.ShareTTL = h.ShareHeaders, h.SharePreset, h.ShareTTL
			spec.ShareLogin, spec.ShareLoginAllow = h.ShareLogin, h.ShareLoginAllow
			spec.DotFiles = h.DotFiles
		case s.Queue != nil:
			spec.Kind, spec.Queue, spec.E2EE = agentservices.TCP, s.Queue, s.E2EE
		case s.TCP.Forward != "":
			spec.Kind, spec.Target, spec.E2EE = agentservices.TCP, s.TCP.Forward, s.E2EE
		case s.TCP.Port > 0:
			spec.Kind, spec.Target, spec.E2EE = agentservices.TCP, net.JoinHostPort("localhost", strconv.Itoa(s.TCP.Port)), s.E2EE
		default:
			return nil, &ConfigError{Service: s.Name, Key: "tcp", Msg: "a service under agent: needs a port (or forward:)"}
		}
		if s.UDP {
			spec.Kind = agentservices.UDP
			if spec.Queue == nil {
				spec.Datagrams = &dgram.Service{}
			}
		}
		if s.HTTP != nil {
			spec.E2EECert, spec.E2EEKey = s.E2EECert, s.E2EEKey
		}
		if s.TCP != nil {
			// e2ee: true is organisation mode: only the organisation's
			// clients its access rules name reach the service; the relay
			// holds no certificate of the organisation (relay
			// spec/proverif/e2ee_tcp.pv) and signs no rule (svc_access.pv).
			// Unset e2ee may be resolved plain by the relay's policy, so
			// organisation mode says e2ee: true itself.
			if s.Address {
				if spec.E2EE == agentservices.E2EEOff {
					return nil, &ConfigError{Service: s.Name, Key: "address", Msg: "a capability address is always end to end: no e2ee: false"}
				}
				spec.E2EE = agentservices.E2EEOn // the listener is set at start (runAgent)
			} else if spec.E2EE == agentservices.E2EEOn {
				m, err := transportcli.OrgMachine()
				if err != nil {
					return nil, &ConfigError{Service: s.Name, Key: "e2ee", Msg: fmt.Sprintf("an end-to-end encrypted tcp service is in organisation mode, on a machine enrolled in the organisation (nfltr join): %v; e2ee: false serves plain sessions, which the relay can read", err)}
				}
				spec.Org = clockedOrg(m) // timedAudit{m}, or the demo clock (democlock builds)
				if s.Fresh != 0 {
					f, err := m.Fresh(s.Fresh)
					if err != nil {
						return nil, &ConfigError{Service: s.Name, Key: "fresh", Msg: err.Error()}
					}
					spec.Org = clockedFresh(f)
				}
			}
			switch {
			case s.Direct != agent.DirectOff && spec.Org == nil && !s.Address:
				return nil, &ConfigError{Service: s.Name, Key: "direct", Msg: "direct paths need organisation mode (e2ee: true) or address: true"}
			case s.Fresh != 0 && spec.Org == nil:
				return nil, &ConfigError{Service: s.Name, Key: "fresh", Msg: "fresh bounds an organisation-mode service's sessions by the age of the organisation's CRL: it needs e2ee: true"}
			case s.Publish != "" && spec.Org == nil:
				return nil, &ConfigError{Service: s.Name, Key: "publish", Msg: "publish needs organisation mode (e2ee: true)"}
			case s.Identity != agent.IdentityOff && spec.Org == nil:
				return nil, &ConfigError{Service: s.Name, Key: "identity", Msg: "identity needs organisation mode (e2ee: true): who called is the caller's organisation certificate"}
			}
			spec.Identity = s.Identity
			if s.Publish != "" {
				if err := checkPublish(s.Name, s.Publish, spec.Org); err != nil {
					return nil, &ConfigError{Service: s.Name, Key: "publish", Msg: err.Error()}
				}
				spec.Group = s.Publish
			}
			// A udp perf sink has no direct path yet (config.go): off, not the default.
			direct, err := transportcli.ResolveDirect(s.DirectSet || (s.Perf && s.UDP), s.Direct, spec.Org != nil)
			if err != nil {
				return nil, &ConfigError{Service: s.Name, Key: "direct", Msg: err.Error()}
			}
			spec.Direct = direct
			spec.RelayCap = s.RelayCap
			if anonymous && direct == agent.DirectOff { // direct only
				if s.DirectSet {
					return nil, &ConfigError{Service: s.Name, Key: "direct", Msg: "an address served with no account takes direct paths only, its relay carrying no bulk: drop direct: false (--direct off), or serve it with an account (nfltr login)"}
				}
				spec.Direct = agent.DirectOn
			}
			switch {
			case s.BrowserSTUN != "" && !s.BrowserDirect:
				return nil, &ConfigError{Service: s.Name, Key: "browser_stun", Msg: "browser_stun is the STUN server of browser_direct: true"}
			case !s.BrowserDirect:
			case !s.Address:
				return nil, &ConfigError{Service: s.Name, Key: "browser_direct", Msg: "a browser direct path is for a service under a capability address (address: true)"}
			case s.UDP:
				return nil, &ConfigError{Service: s.Name, Key: "browser_direct", Msg: "a browser direct path is for a tcp service (browsers open streams, not datagrams)"}
			case anonymous:
				return nil, &ConfigError{Service: s.Name, Key: "browser_direct", Msg: "a browser sets up its direct path in a relayed session, which an address served with no account does not take: serve it with an account (nfltr login)"}
			case NewBrowserDirect == nil:
				return nil, &ConfigError{Service: s.Name, Key: "browser_direct", Msg: ErrBrowserPlugin.Error()}
			default:
				spec.BrowserDirect = NewBrowserDirect(cmp.Or(s.BrowserSTUN, cfg.Server)) // the relay's own port answers STUN
			}
		}
		cfg.Services = append(cfg.Services, spec)
	}
	cfg.EnableTCPTunnel = true
	return cfg, nil
}

// onlyAddresses reports whether every service is a capability address
// (address: true), which an agent may serve with no account.
func onlyAddresses(services []Service) bool {
	for _, s := range services {
		if !s.Address || s.HTTP != nil {
			return false
		}
	}
	return len(services) > 0
}

// runAgent runs f's services under its one agent identity until ctx
// ends; started gets the summary once the relay accepted the services
// and every share asked for was issued (an error otherwise).
func runAgent(ctx context.Context, f *File, started func([]Status, error)) error {
	cfg := f.Identity
	startPerfSinks(ctx, f.Services, cfg.Services)
	startExecServices(ctx, f.Services, cfg.Services)
	announce, err := serveAddresses(f.Agent, f.Services, cfg, os.Stderr)
	if err != nil {
		return err
	}
	pub := &agentHealth{logf: log.Printf}
	onAgent := cfg.OnAgent // the inbox's
	cfg.OnAgent = func(a agent.Agent) {
		pub.attach(a)
		if onAgent != nil {
			onAgent(a)
		}
	}
	go newHealth(f.Health, healthTargets(cfg.Services), pub).run(ctx)
	var mu sync.Mutex
	shares := map[string]tunnelcli.ShareIssueResult{}
	cfg.OnServiceShare = func(svc string, r tunnelcli.ShareIssueResult) {
		mu.Lock()
		shares[svc] = r
		mu.Unlock()
	}
	cfg.OnConnected = func(id string) {
		mu.Lock()
		defer mu.Unlock()
		rows, err := agentRows(cfg, id, tunnelcli.MachineName(cfg), shares)
		if aerr := announce(); err == nil {
			err = aerr
		}
		started(rows, err)
	}
	return tunnelcli.Run(ctx, cfg)
}

// startPerfSinks serves each tcp: perf (udp: perf: a datagram echo)
// service with a perf sink on a session queue of its own (no loopback
// port), until ctx ends.
func startPerfSinks(ctx context.Context, services []Service, specs []tunnelcli.ServiceSpec) {
	for _, s := range services {
		if !s.Perf {
			continue
		}
		q := agent.NewSessionQueue(0)
		context.AfterFunc(ctx, func() { _ = q.Close() })
		if s.UDP {
			go func() { _ = perfcli.ServeDatagramEcho(q.Accept) }()
		} else {
			go func() { _ = new(perfcli.Sink).Serve(q) }()
		}
		for i := range specs {
			if specs[i].Name == s.Name {
				specs[i].Target, specs[i].Queue = "", q
			}
		}
	}
}

// startExecServices serves each exec: service (execsvc) on a session
// queue of its own (no loopback port, no helper), until ctx ends; at
// its end every program's process group is killed.
func startExecServices(ctx context.Context, services []Service, specs []tunnelcli.ServiceSpec) {
	for _, s := range services {
		if s.Exec == nil {
			continue
		}
		q := agent.NewSessionQueue(0)
		context.AfterFunc(ctx, func() { _ = q.Close() })
		sweep, _ := execsvc.SweepArgv(s.Exec) // checked by the config
		x := execsvc.Service{Argv: s.Exec, Max: s.MaxSessions, Timeout: s.SessionTimeout, Sweep: sweep}
		go func() { _ = x.Serve(q) }()
		for i := range specs {
			if specs[i].Name == s.Name {
				specs[i].Target, specs[i].Queue = "", q
			}
		}
	}
}

// agentRows is the summary of a services agent: one row per service, an
// error when a share it asked for was not issued. machine is this
// machine's relay name ("" none: <machine>), the <where> of its services'
// dial names.
func agentRows(cfg *tunnelcli.Config, agentID, machine string, shares map[string]tunnelcli.ShareIssueResult) ([]Status, error) {
	if machine == "" {
		machine = "<machine>"
	}
	var rows []Status
	for _, s := range cfg.Services {
		st := Status{Service: s.Name, Type: string(s.Kind), AgentID: agentID + "/" + s.Name}
		if s.Kind != agentservices.HTTP {
			st.Port = targetPort(s.Target)
		}
		switch {
		case s.NF1 != nil:
			// Reached by its address, never by the account path; the
			// row names the address redacted (only --show-address and
			// the mint print its text).
			st.E2EE = new(true)
			st.Access = "nfltr forward " + udpFlag(s.Kind) + "--address-file <file holding " + nfnet.Target{Kind: nfnet.AddressTarget, Address: s.NF1.Address()}.String() + ">" + listenHint(s.Kind)
			st.Note = whoReads("address holders, no account (nfltr serve "+s.Name+" --agent "+cfg.AgentID+" --show-address)", true)
		case s.Kind != agentservices.HTTP && s.E2EEOn && s.Group != "":
			// Published: clients dial the name, any instance of it.
			st.E2EE = new(true)
			st.Access = "nfltr forward " + udpFlag(s.Kind) + s.Group + "/" + s.Name + listenHint(s.Kind)
			st.Note = whoReads("", true)
		case s.Kind != agentservices.HTTP && s.E2EEOn:
			st.E2EE = new(true)
			st.Access = "nfltr forward " + udpFlag(s.Kind) + machine + "/" + s.Name + listenHint(s.Kind)
			st.Note = whoReads("", true)
		case s.Kind != agentservices.HTTP:
			st.E2EE = new(false)
			st.Access = "nfltr forward " + udpFlag(s.Kind) + machine + "/" + s.Name + listenHint(s.Kind)
			st.Note = whoReads("", false)
		case !s.Share:
			st.Access = tunnelcli.DefaultHTTPBase(cfg) + "/browse/" + agentID + "/" + s.Name + "/"
			st.Note = whoReads("no share URL", false)
		default:
			r := shares[s.Name]
			if r.URL == "" {
				return nil, fmt.Errorf("service %q: no share URL: %v", s.Name, r.Err)
			}
			st.Access, st.Share = r.URL, r.URL
			st.Note = whoReads(shareNote(r), false)
		}
		rows = append(rows, st)
	}
	return rows, nil
}

// udpFlag and listenHint are the forward command's kind flag and listen
// of a service of kind k.
func udpFlag(k agentservices.Kind) string {
	if k == agentservices.UDP {
		return "--udp "
	}
	return ""
}

func listenHint(k agentservices.Kind) string {
	if k == agentservices.UDP {
		return " --listen udp:127.0.0.1:<local-port>"
	}
	return " --listen 127.0.0.1:<local-port>"
}

// checkPublish refuses a publish group this machine's organisation
// certificate does not hold: no instance of it could serve a group dial
// (the agent refuses the handshake; relay client/agent checkPublish).
func checkPublish(service, group string, org agent.Org) error {
	cert, err := org.Certificate()
	if err != nil {
		return fmt.Errorf("this machine's certificate: %w", err)
	}
	var groups []string
	if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
		groups = leaf.Subject.OrganizationalUnit
	}
	if !slices.Contains(groups, group) {
		return fmt.Errorf("service %s publishes under group %s, but this machine's certificate has groups [%s]", service, group, strings.Join(groups, " "))
	}
	return nil
}
