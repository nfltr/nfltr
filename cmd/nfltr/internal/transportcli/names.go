// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/presenceclient"
	presencev1 "github.com/nfltr/nfltr/relay/proto/nfltr/presence/v1"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// Dest is what a client dials: a service by name (svcname), or an nf1
// address, which the relay takes as it is (Fixed). Org (--org) is the
// organisation whose machine Name names, "" this machine's own.
type Dest struct {
	Name  svcname.Name
	Fixed *nfnet.Target
	Org   string
}

// OrgUsage is --org's (and a connect: mapping's org:) help.
const OrgUsage = "the target is a machine of the organisation with this `id` (o-...), which granted this machine access (nfltr access grants names it); without it a target is always your own organisation's"

// InOrg is d in organisation org (--org; "" is d as it is).
func (d Dest) InOrg(org string) (Dest, error) {
	if org == "" {
		return d, nil
	}
	if d.IsAddress() {
		return d, errors.New("--org: an nf1 address names its own server; drop --org")
	}
	if !strings.HasPrefix(org, "o-") || !svcname.ValidLabel(org) {
		return d, fmt.Errorf("--org %q: want an organisation's id, o-... (nfltr access grants and nfltr services show it)", org)
	}
	d.Org = org
	return d, nil
}

// ErrOrgNeedsOrg refuses --org without an organisation identity.
var ErrOrgNeedsOrg = errors.New("--org reaches another organisation's machine on a grant to this machine: it needs this machine in an organisation of its own (nfltr join) and no --plain")

// ParseDest reads a dial name or an nf1 address; every other form (the
// agent forms, refs, <service>@<group>) is refused (svcname.Parse; guard
// TestParseDestRefusesOldForms).
func ParseDest(s string) (Dest, error) {
	if strings.HasPrefix(s, "nf1") && !strings.ContainsAny(s, "/@") {
		t, err := nfnet.ParseTarget(s)
		if err != nil {
			return Dest{}, err
		}
		return Dest{Fixed: &t}, nil
	}
	if holdsAddress(s) { // nfnet's refusal never shows the address's text
		if _, err := nfnet.ParseTarget(s); err != nil {
			return Dest{}, err
		}
	}
	n, err := svcname.Parse(s)
	if err != nil {
		return Dest{}, &nfnet.Error{Code: nfnet.CodeUsage, Message: err.Error()}
	}
	return Dest{Name: n}, nil
}

// holdsAddress: s has a token that may be an nf1 address's text (nf1 and
// 40 or more letters and digits), whose secret no error may echo.
func holdsAddress(s string) bool {
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	}) {
		if len(tok) >= 40 && strings.EqualFold(tok[:3], "nf1") {
			return true
		}
	}
	return false
}

// String is the dial name (an address's is nfnet's, never its secret).
func (d Dest) String() string {
	if d.Fixed != nil {
		return d.Fixed.String()
	}
	return d.Name.String()
}

// IsAddress is whether d is an nf1 address.
func (d Dest) IsAddress() bool { return d.Fixed != nil && d.Fixed.Kind == nfnet.AddressTarget }

// Names resolves dial names to the relay's targets: <where> is a machine
// when the relay knows a machine of this account by that name (GET
// /api/v1/machines/resolve), a group when an agent publishes under it
// (the presence listing); both is ambiguous and refused (the issuer keeps
// them disjoint in an organisation, D1). A machine's service is the
// online agent of that machine that declares it; none online, the agent
// named like the service (nfltr up's default), which the relay holds the
// open for; one of its agents online and none serving it, not found. A group needs organisation mode. A <where> the relay knows as
// neither is not found; a failed lookup fails the open (unreachable, or
// auth when the relay refused the credential).
//
// The relay's listing only routes: the end-to-end check is the session's
// (the machine's certificate name, or the group in its OU).
type Names struct {
	Get presenceclient.Get
	Org bool // organisation mode: a group can be dialled
	// Machine: Get presents this machine's certificate, so a refused
	// credential is nfnet.ErrMachineRefused (the sessions' own refusal).
	Machine bool

	// own is this machine's organisation, cross the services of other
	// organisations' machines it holds a grant for now (HoldCross); nil:
	// none.
	own   string
	cross func() []orgid.CrossHeld

	mu    sync.Mutex
	cache map[svcname.Name]resolved
}

// fetched is one lookup at the relay of a name: its listing and the id of
// the machine it names ("" none; idErr: name.Where is no machine id).
type fetched struct {
	done    chan struct{}
	list    *presencev1.ListAgentsResponse
	machine string
	idErr   error
	err     error
}

type resolved struct {
	t  nfnet.Target
	at time.Time
}

// NewNames is the Names of sessions to the relay at server with their
// credential (Presence's arguments); org is organisation mode.
func NewNames(server string, useTLS bool, pinCert string, clientCert *tls.Certificate, org bool) *Names {
	return &Names{Get: Presence(server, useTLS, pinCert, clientCert), Org: org,
		Machine: useTLS && clientCert == nil && cliutil.TokenFile() == "" && machinecli.For(server, useTLS, false) != nil}
}

// namesTTL bounds how long one resolution serves the opens after it.
// ponytail: a fixed TTL; the relay resolving names itself (one wire form)
// replaces this lookup.
const namesTTL = 5 * time.Second

// Target is d's target for the relay: an address as it is, a name
// resolved (an *nfnet.Error when it cannot be). A name is this machine's
// own organisation's: only d.Org reaches another's machine, and a name
// that only another organisation's grant names is refused with the
// command that says so, never dialled.
func (n *Names) Target(ctx context.Context, d Dest) (nfnet.Target, error) {
	if d.Fixed != nil {
		return *d.Fixed, nil
	}
	if d.Org != "" && d.Org != n.own {
		return n.across(ctx, d)
	}
	n.mu.Lock()
	r, ok := n.cache[d.Name]
	n.mu.Unlock()
	if ok && time.Since(r.at) < namesTTL {
		return r.t, nil
	}
	t, held, err := n.resolve(ctx, d.Name)
	if nfnet.CodeOf(err) == nfnet.CodeNotFound {
		if orgs := n.granting(d.Name); len(orgs) > 0 {
			return nfnet.Target{}, &nfnet.Error{Code: nfnet.CodeUsage, Message: err.Error() + "; " + grantedElsewhere(d.Name, orgs)}
		}
	}
	if err != nil || held {
		return t, err
	}
	n.mu.Lock()
	if n.cache == nil {
		n.cache = map[svcname.Name]resolved{}
	}
	n.cache[d.Name] = resolved{t: t, at: time.Now()}
	n.mu.Unlock()
	return t, nil
}

// across is the target of d, a machine of the organisation d.Org, opened
// by name for the relay to resolve in that organisation's account. With
// no grant held, a relay that refuses this machine, or cannot be reached,
// is the error: no grant could be read either.
func (n *Names) across(ctx context.Context, d Dest) (nfnet.Target, error) {
	if !slices.Contains(n.granting(d.Name), d.Org) {
		f := n.fetch(ctx, d.Name)
		<-f.done // Get ends with ctx
		if f.err != nil {
			return nfnet.Target{}, n.refused(f.err)
		}
		return nfnet.Target{}, &nfnet.Error{Code: nfnet.CodeNotFound, Message: fmt.Sprintf("this machine holds no grant of organisation %s for %s", d.Org, d.Name)}
	}
	return nfnet.Target{Kind: nfnet.NameTarget, Where: d.Name.Where, Service: d.Name.Service, Org: d.Org}, nil
}

// granting are the other organisations a held grant of which names name.
func (n *Names) granting(name svcname.Name) []string {
	if n.cross == nil {
		return nil
	}
	var orgs []string
	for _, h := range n.cross() {
		if h.Where == name.Where && h.Service == name.Service {
			orgs = append(orgs, h.Org)
		}
	}
	return orgs
}

// grantedElsewhere says that name is a machine of orgs, which granted
// this machine access, and the command that reaches it there.
func grantedElsewhere(name svcname.Name, orgs []string) string {
	cmds := make([]string, len(orgs))
	for i, org := range orgs {
		cmds[i] = GrantedCommand(name, org)
	}
	return fmt.Sprintf("organisation %s granted this machine access to its %s, and a name without --org is only ever your own organisation's; to reach theirs: %s (nfltr ssh, forward, cp and perf take --org too; a connect: mapping of nfltr up takes org:)",
		strings.Join(orgs, " and "), name, strings.Join(cmds, " or "))
}

// GrantedCommand is the command that reaches name in organisation org.
func GrantedCommand(name svcname.Name, org string) string {
	verb := "pipe"
	if name.Service == "ssh" {
		verb = "ssh"
	}
	return "nfltr " + verb + " --org " + org + " " + name.String()
}

// offlinePoll is how often an open re-lists a named machine none of whose
// agents is online (reconnecting): its agent's name is known only once it
// is listed again.
const offlinePoll = time.Second

// resolve is name's target; held is a machine with no agent online, its
// target the agent named like the service (the relay holds the open for
// it), returned only when ctx leaves no time to wait for the listing to
// show the machine's agent (offlinePoll), and never cached.
func (n *Names) resolve(ctx context.Context, name svcname.Name) (t nfnet.Target, held bool, err error) {
	f := n.fetch(ctx, name)
	select {
	case <-f.done:
	case <-ctx.Done():
		return nfnet.Target{}, false, &nfnet.Error{Code: nfnet.CodeUnreachable, Message: "resolving " + name.String() + ": " + ctx.Err().Error(), Err: ctx.Err()}
	}
	if f.err != nil {
		return nfnet.Target{}, false, n.refused(f.err)
	}
	list, machine, idErr := f.list, f.machine, f.idErr
	for {
		t, err = Resolve(list.GetAgents(), name, machine, n.Org)
		held = err == nil && machine != "" && !machineOnline(list.GetAgents(), machine)
		if dl, ok := ctx.Deadline(); !held || !ok || time.Until(dl) < 2*offlinePoll {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(offlinePoll):
		}
		if list, err = presenceclient.List(ctx, n.Get, nil); err != nil {
			return nfnet.Target{}, false, n.refused(&nfnet.Error{Code: lookupCode(err), Message: "resolving " + name.String() + ": " + err.Error(), Err: err})
		}
	}
	if err != nil || idErr != nil {
		return t, held, err
	}
	return nfnet.Target{Kind: nfnet.AgentTarget, Agent: identity.AgentRef{Machine: identity.MachineID(name.Where), Service: t.Agent}.String(), Service: t.Service}, held, nil
}

// fetch starts name's lookup: the relay's listing and, when name.Where is
// no machine id, the id of the machine it names, side by side (not one after the other; guarded by
// TestNamesLookupSideBySide). With no relay to ask (Get nil) it fails.
func (n *Names) fetch(ctx context.Context, name svcname.Name) *fetched {
	f := &fetched{done: make(chan struct{})}
	if n.Get == nil {
		f.err = &nfnet.Error{Code: nfnet.CodeUsage, Message: "no relay to resolve " + name.String()}
		close(f.done)
		return f
	}
	// <where> a machine id: an identity provider's machine (OIDC, mTLS)
	// has no name; the relay reads the agent by its ref.
	_, f.idErr = identity.ParseMachineID(name.Where)
	f.machine = name.Where
	var idErr error
	var wg sync.WaitGroup
	if f.idErr != nil {
		wg.Go(func() { f.machine, idErr = n.machineID(ctx, name.Where) })
	}
	go func() {
		defer close(f.done)
		list, err := presenceclient.List(ctx, n.Get, nil)
		wg.Wait()
		switch {
		case err != nil:
			f.err = &nfnet.Error{Code: lookupCode(err), Message: "resolving " + name.String() + ": " + err.Error(), Err: err}
		case idErr != nil:
			f.err = idErr
		}
		f.list = list
	}()
	return f
}

// machineOnline: an agent of machine is listed serving (Resolve's online).
func machineOnline(agents []*presencev1.Agent, machine string) bool {
	return slices.ContainsFunc(agents, func(a *presencev1.Agent) bool {
		return strings.HasPrefix(a.GetAgentId(), machine+"-") && len(a.GetServices()) > 0
	})
}

// refused is err, the sessions' own refusal (nfnet.ErrMachineRefused,
// whose message names the sign-in command) when the relay refused this
// machine's certificate.
func (n *Names) refused(err error) error {
	if !n.Machine || nfnet.CodeOf(err) != nfnet.CodeAuth {
		return err
	}
	return &nfnet.Error{Code: nfnet.CodeAuth, Message: nfnet.ErrMachineRefused.Error(), Err: fmt.Errorf("%w: %w", nfnet.ErrMachineRefused, err)}
}

// Resolve is the resolution of name from the relay's listing agents and
// machine, the id of the machine named name.Where ("" none); org is
// organisation mode.
func Resolve(agents []*presencev1.Agent, name svcname.Name, machine string, org bool) (nfnet.Target, error) {
	group := slices.ContainsFunc(agents, func(a *presencev1.Agent) bool {
		return slices.ContainsFunc(a.GetServices(), func(s *presencev1.Service) bool { return s.GetGroup() == name.Where })
	})
	switch {
	case machine != "" && group:
		return nfnet.Target{}, &nfnet.Error{Code: nfnet.CodeUsage, Message: fmt.Sprintf("%s names both a machine and a group: rename the machine (machine and group names must differ)", name.Where)}
	case machine != "":
		var serving, online []string
		for _, a := range agents {
			agent, ok := strings.CutPrefix(a.GetAgentId(), machine+"-")
			if !ok || len(a.GetServices()) == 0 { // none listed: draining or leaving, not serving
				continue
			}
			online = append(online, agent)
			if slices.ContainsFunc(a.GetServices(), func(s *presencev1.Service) bool { return s.GetName() == name.Service }) {
				serving = append(serving, agent)
			}
		}
		switch {
		case len(serving) == 0 && len(online) > 0:
			// Online, serving, and none of its agents serves it: not
			// served (one agent per machine serves all its services).
			return nfnet.Target{}, &nfnet.Error{Code: nfnet.CodeNotFound, Message: fmt.Sprintf("machine %s is online and serves no %s (nfltr services lists its services)", name.Where, name.Service)}
		case len(serving) == 0:
			return nfnet.Target{Kind: nfnet.MachineTarget, Machine: name.Where, Agent: name.Service, Service: name.Service}, nil
		case len(serving) == 1:
			return nfnet.Target{Kind: nfnet.MachineTarget, Machine: name.Where, Agent: serving[0], Service: name.Service}, nil
		}
		return nfnet.Target{}, &nfnet.Error{Code: nfnet.CodeUsage, Message: fmt.Sprintf("machine %s serves %s from %d processes (%s): run its services in one nfltr up", name.Where, name.Service, len(serving), strings.Join(serving, ", "))}
	case group && org:
		return nfnet.Target{Kind: nfnet.GroupTarget, Service: name.Service, Group: name.Where}, nil
	case group:
		return nfnet.Target{}, &nfnet.Error{Code: nfnet.CodeUsage, Message: fmt.Sprintf("%s is a group: a group's service (%s) needs this machine in an organisation: nfltr join", name.Where, name)}
	}
	return nfnet.Target{}, &nfnet.Error{Code: nfnet.CodeNotFound, Reason: relayv1.ErrorReason_ERROR_REASON_AGENT_NOT_FOUND.String(), Message: fmt.Sprintf("%s: no machine of your account and no group of your organisation is named %s (nfltr services lists the names)", name, name.Where)}
}

// machineID is the id of this account's machine named name, "" none.
func (n *Names) machineID(ctx context.Context, name string) (string, error) {
	body, status, err := n.Get(ctx, "/api/v1/machines/resolve?name="+url.QueryEscape(name))
	switch {
	case err != nil:
		return "", &nfnet.Error{Code: lookupCode(err), Message: "resolving " + name + ": " + err.Error(), Err: err}
	case status == http.StatusNotFound:
		return "", nil
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "", &nfnet.Error{Code: nfnet.CodeAuth, Message: fmt.Sprintf("resolving %s: the relay refused this machine's credential (%d)", name, status)}
	case status != http.StatusOK:
		return "", &nfnet.Error{Code: nfnet.CodeUnreachable, Message: fmt.Sprintf("resolving %s: the relay answered %d", name, status)}
	}
	var r struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &r); err != nil || r.ID == "" {
		return "", &nfnet.Error{Code: nfnet.CodeUnreachable, Message: "resolving " + name + ": the relay's answer is no machine id"}
	}
	return r.ID, nil
}

// Port is the tcp port the agents serving name advertise
// (svcname.PortLabelPrefix): a group's from any instance, a machine's from
// its agent (by its machine label); 0 when none advertises one (an http
// service, or none online). The local listeners take it.
func (n *Names) Port(ctx context.Context, name svcname.Name) (int, error) {
	list, err := presenceclient.List(ctx, n.Get, nil)
	if err != nil {
		return 0, err
	}
	return Port(list.GetAgents(), name), nil
}

// Port is Names.Port of the listing agents.
func Port(agents []*presencev1.Agent, name svcname.Name) int {
	for _, a := range agents {
		serves := slices.ContainsFunc(a.GetServices(), func(s *presencev1.Service) bool {
			return s.GetName() == name.Service && (s.GetGroup() == name.Where || a.GetLabels()[svcname.MachineLabel] == name.Where)
		})
		if p, err := strconv.Atoi(a.GetLabels()[svcname.PortLabelPrefix+name.Service]); serves && err == nil && p > 0 && p < 65536 {
			return p
		}
	}
	return 0
}

// lookupCode is the exit code of a failed name lookup at the relay: its
// refusal of the credential (an HTTP 401/403, or a TLS alert: a
// certificate it does not know) is auth, as a session's would be; any
// other failure unreachable.
func lookupCode(err error) nfnet.Code {
	var pe *presenceclient.Error
	var alert tls.AlertError
	var verify *tls.CertificateVerificationError
	switch {
	case errors.As(err, &pe) && (pe.HTTPStatus == http.StatusUnauthorized || pe.HTTPStatus == http.StatusForbidden),
		errors.As(err, &alert), errors.As(err, &verify), errors.Is(err, machinecli.ErrRefused):
		return nfnet.CodeAuth
	}
	return nfnet.CodeUnreachable
}
