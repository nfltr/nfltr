// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/dgram"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"google.golang.org/grpc/metadata"
)

// Services under one agent identity (`nfltr up` with agent:): one
// ConnectHTTP stream serves the http services as routes, one ConnectTCP
// tunnel serves the tcp services and the http services' E2EE sessions,
// each from the agent's service table and nothing else.

// ServiceSpec is one service of an agent that serves several.
type ServiceSpec struct {
	Name   string
	Kind   agentservices.Kind
	Target string // http: backend URL; tcp: host:port
	// DotFiles is Config.DotFiles of an http service on a directory.
	DotFiles bool
	// Queue is a tcp service's target in this process instead of Target
	// (agent.Service.Queue: nfltr serve's front, a perf sink).
	Queue *agent.SessionQueue
	// Share requests a share URL for an http service, under the policy
	// fields below (as the --share-* flags of nfltr http).
	Share            bool
	ShareAuth        string
	ShareIPAllowlist string
	ShareBearer      string
	ShareHeaders     []string
	SharePreset      string
	ShareTTL         string
	ShareLogin       bool
	ShareLoginAllow  string
	// E2EE of a tcp service: On, Off or Default (the relay's policy).
	E2EE agentservices.E2EE
	// E2EEOn is the mode the relay accepted (requireServicesAccepted).
	E2EEOn bool
	// E2EECert and E2EEKey are an http service's own E2EE certificate: its
	// E2EE share sessions end with it, not the agent's (whose certificate,
	// or share ACME, the other services keep). "" for the agent's.
	E2EECert, E2EEKey string
	// Org puts an end-to-end encrypted tcp service in organisation mode
	// (agent.Service.Org), its only E2EE mode: the relay holds no
	// certificate of the organisation, so it cannot reach the service, and
	// the organisation's access rules name who may (nfltr access allow).
	Org agent.Org
	// Direct lets its sessions move to a direct path (agent.Service.Direct).
	Direct agent.DirectMode
	// Group publishes it under an organisation group, dialled as
	// <group>/<service> (agent.Service.Group); "" for none.
	Group string
	// Identity tells an organisation-mode service's target who called
	// (agent.Service.Identity, identity: http|proxy-v2); "" for none.
	Identity agent.Identity
	// NF1 serves a tcp service under a capability address (agent.Service.NF1,
	// address: true): end to end, never in organisation mode; its
	// rendezvous id is declared (;nf1=<rid>).
	NF1 *nf1.Listener
	// RelayCap is an address's daily cap on the bytes the relay carries for
	// sessions whose client is not this account (relay_cap:, --relay-cap):
	// declared as the label RelayCapLabelPrefix+<service>; nil: the relay's
	// default.
	RelayCap *int64
	// BrowserDirect serves an address's browser visitors on WebRTC data
	// channels to this machine (agent.Service.BrowserDirect,
	// browser_direct: true); nil: the relay path only.
	BrowserDirect agent.BrowserDirect
	// Datagrams is a udp service's serving side for the process's
	// lifetime (agent.Service.Datagrams): the bound on the flows of all
	// its sessions together, and their counters, which /status shows.
	Datagrams *dgram.Service
	cert      *agent.E2EESetup
}

// errServicesUnsupported: the relay predates services under one agent.
var errServicesUnsupported = errors.New("the relay does not route services under one agent identity (it predates them): " +
	"update the relay, or remove agent: from the config to run each service as its own agent")

// serviceRoutes is the route spec of the http services: one named route
// each, no default route, so a request that names no service reaches none.
func serviceRoutes(services []ServiceSpec) string {
	var parts []string
	for _, s := range services {
		if s.Kind == agentservices.HTTP {
			parts = append(parts, s.Name+"="+s.Target)
		}
	}
	return strings.Join(parts, ",")
}

// servicesDecl is the declaration the relay routes by: the services, then
// the SDK's reserved direct-path service when an organisation-mode one has
// direct paths (its ServiceTable serves it; agent.DirectServiceName). A
// capability address's direct paths ride its own sessions: no reserved
// service, so an address-only agent declares only addresses (the relay
// takes it with no account).
func servicesDecl(services []ServiceSpec) string {
	decls := make([]agentservices.Decl, len(services), len(services)+1)
	for i, s := range services {
		decls[i] = agentservices.Decl{Name: s.Name, Kind: s.Kind, E2EE: s.E2EE, Group: s.Group}
		if s.NF1 != nil {
			decls[i].NF1 = s.NF1.Address().RID
		}
	}
	if anyServiceDirect(services) {
		decls = append(decls, agentservices.Decl{Name: agent.DirectServiceName, Kind: agentservices.TCP, E2EE: agentservices.E2EEOn})
	}
	return agentservices.Format(decls)
}

// servicesRegs are the RegHeader values beside servicesDecl: each
// capability address's registration proof, which the relay checks and
// drops. upcli refuses an address
// that has none (minted before rids were bound to keys).
func servicesRegs(services []ServiceSpec) []string {
	var md []string
	for _, s := range services {
		if s.NF1 != nil && s.NF1.RegistrationProof() != nil {
			md = append(md, agentservices.RegHeader, agentservices.FormatReg(s.NF1.Address().RID, s.NF1.RegistrationProof()))
		}
	}
	return md
}

func anyServiceDirect(services []ServiceSpec) bool {
	for _, s := range services {
		if s.Direct != agent.DirectOff && s.Org != nil {
			return true
		}
	}
	return false
}

// setupServiceCerts loads each service's own certificate, once per run.
func setupServiceCerts(cfg *Config, logger *slog.Logger) error {
	for i := range cfg.Services {
		s := &cfg.Services[i]
		if s.E2EECert == "" || s.E2EEKey == "" {
			continue
		}
		setup, err := agent.NewE2EESetup(cfg.AgentID, s.E2EECert, s.E2EEKey, logger)
		if err != nil {
			return fmt.Errorf("service %s: %w", s.Name, err)
		}
		s.cert = setup
	}
	return nil
}

func anyServiceShare(services []ServiceSpec) bool {
	for _, s := range services {
		if s.Share {
			return true
		}
	}
	return false
}

// requireServicesAccepted fails a services agent whose relay did not
// accept its declaration: an older relay would route its shares to the
// whole agent (a relay whose E2EE policy conflicts with a service refuses
// the stream, runAgent's FailedPrecondition). The accepted declaration
// states each tcp service's E2EE (its own, or the relay's policy or
// default), recorded in E2EEOn. It is not retried.
func requireServicesAccepted(cfg *Config, header metadata.MD) error {
	if len(cfg.Services) == 0 {
		return nil
	}
	vals := header.Get(agentservices.Header)
	if len(vals) != 1 {
		return errServicesUnsupported
	}
	got, err := agentservices.Parse(vals[0])
	want := len(cfg.Services)
	if anyServiceDirect(cfg.Services) {
		want++ // the reserved direct-path service, last
	}
	if err != nil || len(got) != want {
		return errServicesUnsupported
	}
	for i, s := range cfg.Services {
		d := got[i]
		switch {
		case d.Name != s.Name || d.Kind != s.Kind:
			return errServicesUnsupported
		case s.Kind != agentservices.TCP && s.Kind != agentservices.UDP:
			continue
		case d.E2EE == agentservices.E2EEDefault:
			return fmt.Errorf("the relay states no end-to-end encryption for tcp service %s (nfltr-relay before v0.21.0): update the relay", s.Name)
		case s.E2EE != agentservices.E2EEDefault && d.E2EE != s.E2EE:
			return fmt.Errorf("the relay accepted tcp service %s as e2ee=%s, declared %s", s.Name, d.E2EE, s.E2EE)
		}
		cfg.Services[i].E2EEOn = d.E2EE == agentservices.E2EEOn // under tunnelRun.cfgMu
	}
	return nil
}

// requestServiceShares asks (tunnelRun.askShare) for the share of each http
// service that wants one, hands each request and its result to keep
// (tunnelRun.watchShare), prints each issued one and returns the results by
// service.
func requestServiceShares(cfg *Config, ask func(*Config) ShareIssueResult, keep func(*Config, ShareIssueResult)) map[string]ShareIssueResult {
	shares := map[string]ShareIssueResult{}
	for _, s := range cfg.Services {
		if !s.Share {
			continue
		}
		one := *cfg
		one.Services, one.Share = nil, true
		one.ShareAuth, one.ShareIPAllowlist, one.ShareBearer = s.ShareAuth, s.ShareIPAllowlist, s.ShareBearer
		one.ShareHeaders, one.SharePreset, one.ShareTTL = s.ShareHeaders, s.SharePreset, s.ShareTTL
		one.ShareLogin, one.ShareLoginAllow = s.ShareLogin, s.ShareLoginAllow
		one.shareService = s.Name
		if s.E2EECert != "" && s.E2EEKey != "" { // the service's own certificate ends its share's TLS
			one.E2EECert, one.E2EEKey = s.E2EECert, s.E2EEKey
		}
		r := ask(&one)
		shares[s.Name] = r
		keep(&one, r)
		if cfg.OnServiceShare != nil {
			cfg.OnServiceShare(s.Name, r)
		}
		if r.URL != "" {
			fmt.Fprintf(os.Stderr, "Service %s\n", s.Name)
			printShareIssueDetails(os.Stderr, r)
		}
	}
	return shares
}

// tableServices are the agent's services as the relay accepted them: each
// tcp service in the mode the relay resolved (requireServicesAccepted), so
// the agent itself refuses a session in the other mode, also one that
// reached it by a relay path that does not check (a released client's).
func tableServices(services []ServiceSpec) ([]agent.Service, error) {
	out := make([]agent.Service, len(services))
	for i, s := range services {
		out[i] = agent.Service{Name: s.Name, Kind: s.Kind, Target: s.Target, Queue: s.Queue, Cert: s.cert, Datagrams: s.Datagrams}
		if s.Kind == agentservices.TCP || s.Kind == agentservices.UDP {
			out[i].E2EE = agentservices.E2EEOff
			if (s.Org != nil || s.NF1 != nil) && !s.E2EEOn {
				// Organisation mode and an address never run plain (no downgrade).
				return nil, fmt.Errorf("service %s: end to end encrypted, but the relay resolved it plain", s.Name)
			}
			if s.E2EEOn {
				// The relay's policy may make a service of e2ee Default
				// end-to-end encrypted: organisation mode is its only
				// E2EE mode (errE2EENoGroups).
				if s.Org == nil && s.NF1 == nil {
					return nil, fmt.Errorf("service %s: %w", s.Name, errE2EENoGroups)
				}
				out[i].E2EE, out[i].NF1, out[i].BrowserDirect = agentservices.E2EEOn, s.NF1, s.BrowserDirect
				out[i].Org, out[i].Direct, out[i].Group, out[i].Identity = s.Org, s.Direct, s.Group, s.Identity
			}
		}
	}
	return out, nil
}

// errE2EENoGroups: an end-to-end encrypted tcp service is in organisation
// mode, which names the groups it serves.
var errE2EENoGroups = errors.New("the relay runs tcp services end to end encrypted (its policy, not this machine's credential), and this one is not in organisation mode: serve it in organisation mode (enrol the machine with nfltr join; who connects is the organisation's access rules, nfltr access allow), or under a capability address (address: true / nfltr serve --address)")

// serviceTable is a services agent's table for one connection: the
// services as the relay accepted them.
func serviceTable(cfg *Config) (*agent.ServiceTable, error) {
	services, err := tableServices(cfg.Services)
	if err != nil {
		return nil, err
	}
	return agent.NewServiceTable(services)
}

// requireServiceSharePolicies puts each protected share's policy on its own
// service of table, before a stream serves it.
func requireServiceSharePolicies(table *agent.ServiceTable, shares map[string]ShareIssueResult) {
	if table == nil {
		return
	}
	for name, share := range shares {
		p := share.Policy
		if p == nil || (p.BasicAuth == "" && p.BearerToken == "" && len(p.RequiredHeaders) == 0) {
			continue
		}
		if err := table.RequireSharePolicy(name, share.Code, agent.SharePolicy{BasicAuth: p.BasicAuth, BearerToken: p.BearerToken, RequiredHeaders: p.RequiredHeaders}); err != nil {
			log.Printf("WARNING: service %s: the agent cannot enforce its share's policy (%v); the relay refuses its end-to-end encrypted connections", name, err)
		}
	}
}

// Facts a tcp or udp service's agent declares as connect labels for the
// dashboard's "How to use" card: its target's port (never
// the address, which stays on the agent). Advertised metadata the relay lists with the
// agent and decides nothing by: the agent checks each client's
// certificate itself. Each key ends with the service's session target
// (agentservices Decl.Target), so a tcp and a udp service of one name
// keep their own.
const (
	PortLabelPrefix = svcname.PortLabelPrefix
	// RelayCapLabelPrefix is relay-core nf1cap.LabelPrefix: the one label
	// above the relay decides by (an address's daily relay cap).
	RelayCapLabelPrefix = "nfltr.nf1.relay_cap."
)

// machineLabel is labels with this machine's relay name, when it has one
// (svcname.MachineLabel: nfltr services prints <machine>/<service> by it).
func machineLabel(labels map[string]string, name string) map[string]string {
	if name == "" {
		return labels
	}
	if labels == nil {
		labels = map[string]string{}
	}
	labels[svcname.MachineLabel] = name
	return labels
}

// serviceFactLabels is labels with the facts of services added.
func serviceFactLabels(labels map[string]string, services []ServiceSpec) map[string]string {
	for _, s := range services {
		if !s.Kind.Sessions() {
			continue
		}
		target := agentservices.Decl{Name: s.Name, Kind: s.Kind}.Target()
		facts := map[string]string{}
		if _, p, err := net.SplitHostPort(s.Target); err == nil && s.Queue == nil {
			facts[PortLabelPrefix+target] = p
		}
		if s.RelayCap != nil {
			facts[RelayCapLabelPrefix+target] = strconv.FormatInt(*s.RelayCap, 10)
		}
		for k, v := range facts {
			if len(v) > agentwire.MaxLabelBytes {
				continue
			}
			if labels == nil {
				labels = map[string]string{}
			}
			labels[k] = v
		}
	}
	return labels
}
