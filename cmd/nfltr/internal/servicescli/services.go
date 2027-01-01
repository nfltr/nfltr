// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package servicescli is `nfltr services`: the services this machine may
// reach, from the relay's presence listing (nfltr.presence.v1 ListAgents,
// Watch), each by the name a client dials, <where>/<service> (svcname):
// <group>/<service> for a service published under an organisation group,
// <machine>/<service> otherwise (the agent's machine label), and its name
// on this machine, <service>.<where>.<org>.nfltr.internal.
// It reads and
// prints; the relay's listing only describes (a client's own checks decide
// what it accepts).
package servicescli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/presenceclient"
	"github.com/nfltr/nfltr/relay/client/termtext"
	presencev1 "github.com/nfltr/nfltr/relay/proto/nfltr/presence/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

const usage = `nfltr services — the services this machine may reach

Usage:
  nfltr services [--watch] [--json] [<name>]

One row per name a client dials, <where>/<service> (<where> is a machine
or a group of your organisation): <group>/<service> for a service an
agent publishes under an organisation group (nfltr up's publish:; one
name, one instance per machine that publishes it), else
<machine>/<service>. LOCAL is the same service's name on this machine,
<service>.<where>.<org>.nfltr.internal, which nfltr up answers (an
enrolled machine; see nfltr up --help, local_names). INSTANCES counts
the machines serving the name, UP those whose agent finds its target up.
An agent that declares no service, or names no machine, is listed by
its id.

A machine that asked another organisation for access (nfltr access
request --org) also lists each service a grant it holds names, its one
instance that organisation's id (o-...), which is also in ORG: dial it
with --org and that id (nfltr pipe --org o-... db-1/pg). A name without
--org is always your own organisation's, also when both have it. The relay
lists nothing of another account: such a row is this machine's own grant,
counted up until the grant ends; the dial says whether the machine
answers and still admits it.

<name> (db/pg) lists that name's instances. The listing is the relay's:
it describes, it never decides what a client accepts (a dial checks the
server's certificate itself).

--watch prints the listing, then one line per change (added, removed, up,
down) until interrupted; with --json each change is one JSON object per
line.

Exit status: 0 listed; 1 usage; 2 no credential, or the relay refused it
or could not be reached; 3 nothing to list (with <name>: no instance of
it online).

Flags:
`

// Instance is one agent serving a name.
type Instance struct {
	Machine string `json:"machine,omitempty"` // the agent's machine label
	AgentID string `json:"agent_id"`
	Down    bool   `json:"down"` // the agent finds the service's target down
}

// label is the instance as the table prints it: its machine, else its id.
func (i Instance) label() string { return cmp.Or(i.Machine, i.AgentID) }

// Row is one name a client dials and its instances.
type Row struct {
	Name      string     `json:"name"`            // db/pg (svcname), or an agent id with no service
	Local     string     `json:"local,omitempty"` // pg.db.<org>.nfltr.internal: the name on this machine (org mode)
	Service   string     `json:"service"`         // "" for an agent with no service
	Group     string     `json:"group,omitempty"` // the publish group
	Kind      string     `json:"kind,omitempty"`  // tcp, http
	E2EE      string     `json:"e2ee,omitempty"`  // e2ee, plain, "" the relay's policy
	Direct    string     `json:"direct,omitempty"`
	Org       string     `json:"org,omitempty"` // another organisation's id: its machine's service, by a grant this machine holds (the relay lists nothing of it)
	Instances []Instance `json:"instances"`
}

// Up is how many instances are up.
func (r Row) Up() int {
	n := 0
	for _, i := range r.Instances {
		if !i.Down {
			n++
		}
	}
	return n
}

// Rows are agents' names, ordered by name; filter keeps one name ("" all);
// org is the organisation's short name for the local names ("" none).
func Rows(agents []*presencev1.Agent, filter, org string) []Row {
	byName := map[string]*Row{}
	add := func(name, local string, s *presencev1.Service, in Instance) {
		r := byName[name]
		if r == nil {
			r = &Row{Name: name, Local: local, Service: s.GetName(), Group: s.GetGroup(), Kind: s.GetKind(), E2EE: s.GetE2Ee(), Direct: s.GetDirect()}
			byName[name] = r
		}
		r.Instances = append(r.Instances, in)
	}
	for _, a := range agents {
		machine := a.GetLabels()[svcname.MachineLabel]
		if len(a.GetServices()) == 0 || machine == "" && !slices.ContainsFunc(a.GetServices(), func(s *presencev1.Service) bool { return s.GetGroup() != "" }) {
			add(a.GetAgentId(), "", nil, Instance{Machine: machine, AgentID: a.GetAgentId()})
			continue
		}
		for _, s := range a.GetServices() {
			n := svcname.Name{Where: cmp.Or(s.GetGroup(), machine), Service: s.GetName()}
			if n.Where == "" {
				continue // no machine label: listed by its id above
			}
			local := ""
			if org != "" {
				local = n.DNS(org)
			}
			add(n.String(), local, s, Instance{Machine: machine, AgentID: a.GetAgentId(), Down: s.GetDown()})
		}
	}
	var out []Row
	for _, r := range byName {
		if filter == "" || r.Name == filter {
			slices.SortFunc(r.Instances, func(a, b Instance) int { return strings.Compare(a.AgentID, b.AgentID) })
			out = append(out, *r)
		}
	}
	slices.SortFunc(out, func(a, b Row) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Cmd is `nfltr services`.
func Cmd(args []string) int {
	o, code := parse(args, os.Stderr)
	if code >= 0 {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return run(ctx, o, os.Stdout, os.Stderr)
}

type options struct {
	get        presenceclient.Get
	watch, js  bool
	filter     string
	relay      string                 // where get asks, for RelayUnreachable
	retryAfter time.Duration          // a failed watch is asked again after this
	machine    *machinecli.Credential // renewed while a watch runs
	org        string                 // the organisation's short name: LOCAL ("" not enrolled)
	// granted are the services of other organisations' machines this
	// machine holds a grant for at a time (nil: it asked no customer).
	granted func(time.Time) []orgid.CrossHeld
}

// rows are Rows of agents and, after them, o's granted services.
func (o options) rows(agents []*presencev1.Agent) []Row {
	rows := Rows(agents, o.filter, o.org)
	if o.granted == nil {
		return rows
	}
	return append(rows, Granted(o.granted(time.Now()), o.filter)...)
}

// Granted are the rows of held: one per service of another organisation's
// machine that a grant this machine holds names, its one instance named by
// that organisation's id and counted up (this account's listing knows
// nothing of the machine: the dial says). A name this account has too is
// listed twice: --org dials the other organisation's; filter keeps one
// name ("" all).
func Granted(held []orgid.CrossHeld, filter string) []Row {
	var out []Row
	for _, h := range held {
		name := svcname.Name{Where: h.Where, Service: h.Service}.String()
		if filter != "" && name != filter {
			continue
		}
		out = append(out, Row{Name: name, Service: h.Service, E2EE: "e2ee", Org: h.Org, Instances: []Instance{{AgentID: h.Org}}})
	}
	return out
}

func parse(args []string, stderr io.Writer) (options, int) {
	fs := flag.NewFlagSet("nfltr services", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := cliutil.ServerFlag(fs, "relay `address` (host:port)")
	useTLS := fs.Bool("tls", cliutil.EnvOrBool("RPC_TLS", true), "use TLS for the relay connection")
	watch := fs.Bool("watch", false, "after the listing, print each change until interrupted")
	js := fs.Bool("json", false, "JSON: the listing as an array; with --watch, one change per line")
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	if err := cliutil.ParseFlags(fs, cliutil.ReorderArgs(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return options{}, 0
		}
		return options{}, 1
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "nfltr services: at most one name")
		return options{}, 1
	}
	relay := strings.TrimSpace(*server)
	mc := machinecli.For(relay, *useTLS, false)
	if mc == nil {
		fmt.Fprintln(stderr, "nfltr services: no machine certificate for the relay: enrol this machine: "+machinecli.FirstFix())
		return options{}, 2
	}
	get := transportcli.Presence(relay, *useTLS, "", nil)
	o := options{get: get, watch: *watch, js: *js, filter: fs.Arg(0), relay: relay, retryAfter: 2 * time.Second, machine: mc, org: transportcli.OrgShortName()}
	if transportcli.AsksCustomers() { // a machine that asked another organisation for access: what its grants name
		if id, err := transportcli.ClientOrg(false); err == nil && id != nil {
			o.granted = id.CrossHeld
		}
	}
	return o, -1
}

// relayErr is a failed listing as what happened and the command that
// fixes it: the relay refused this machine's certificate (revoked), or
// nothing answers at relay.
func relayErr(err error, relay string) error {
	var pe *presenceclient.Error
	if errors.As(err, &pe) && pe.HTTPStatus == http.StatusUnauthorized {
		return fleetapi.Refusal(pe.HTTPStatus, pe.Message, false)
	}
	return cliutil.RelayUnreachable(err, relay)
}

func run(ctx context.Context, o options, stdout, stderr io.Writer) int {
	list, err := presenceclient.List(ctx, o.get, nil)
	if err != nil {
		fmt.Fprintln(stderr, "nfltr services:", relayErr(err, o.relay))
		return 2
	}
	rows := o.rows(list.GetAgents())
	switch {
	case o.watch && o.js:
		// One JSON line per change: the listing is its first changes.
		for _, c := range diff(nil, rows) {
			writeChange(stdout, c, true)
		}
	case o.js:
		writeJSON(stdout, rows)
	default:
		writeTable(stdout, rows, o.filter != "")
	}
	if !o.watch {
		if len(rows) == 0 {
			fmt.Fprintln(stderr, notFound(o.filter))
			return 3
		}
		return 0
	}
	return watch(ctx, o, list, stdout, stderr)
}

func notFound(name string) string {
	if name == "" {
		return "nfltr services: no agent online that this machine may reach"
	}
	return "nfltr services: no instance of " + name + " online that this machine may reach"
}

// watch prints each change of the listing after list's cursor until ctx
// ends; a cursor the relay no longer has (reset) is listed again.
func watch(ctx context.Context, o options, list *presencev1.ListAgentsResponse, stdout, stderr io.Writer) int {
	if o.machine != nil { // hours on one certificate: renew it before it expires (nfltr-relay's spec/MachineAuth.tla RenewalBeforeExpiry)
		defer o.machine.Run(ctx, nil)()
	}
	agents := map[string]*presencev1.Agent{}
	for _, a := range list.GetAgents() {
		agents[a.GetAgentId()] = a
	}
	cursor, prev := list.GetCursor(), o.rows(list.GetAgents())
	for ctx.Err() == nil {
		resp, err := presenceclient.Watch(ctx, o.get, cursor, presenceclient.MaxWait)
		if err == nil && resp.GetReset_() {
			var l *presencev1.ListAgentsResponse
			if l, err = presenceclient.List(ctx, o.get, nil); err == nil {
				clear(agents)
				for _, a := range l.GetAgents() {
					agents[a.GetAgentId()] = a
				}
				resp = &presencev1.WatchResponse{Cursor: l.GetCursor()}
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			fmt.Fprintln(stderr, "nfltr services: watch:", relayErr(err, o.relay))
			select {
			case <-ctx.Done():
			case <-time.After(o.retryAfter):
			}
			continue
		}
		cursor = resp.GetCursor()
		for _, ev := range resp.GetEvents() {
			apply(agents, ev)
		}
		next := o.rows(slices.Collect(maps.Values(agents)))
		for _, c := range diff(prev, next) {
			writeChange(stdout, c, o.js)
		}
		prev = next
	}
	return 0
}

// apply is one presence event on the agents it describes.
func apply(agents map[string]*presencev1.Agent, ev *presencev1.PresenceEvent) {
	id := ev.GetAgentId()
	switch c := ev.GetChange().(type) {
	case *presencev1.PresenceEvent_Up:
		agents[id] = &presencev1.Agent{AgentId: id, Labels: c.Up.GetLabels(), Capabilities: c.Up.GetCapabilities(), Services: c.Up.GetServices()}
	case *presencev1.PresenceEvent_Down:
		delete(agents, id)
	case *presencev1.PresenceEvent_Labels:
		a := agents[id]
		if a == nil {
			return
		}
		labels := c.Labels.GetLabels()
		a.Labels = labels
		for _, s := range a.GetServices() {
			s.Down = labels[agentservices.HealthLabel(s.GetName())] == agentservices.HealthDown
		}
	}
}

// Change is one instance of a name added, removed, up or down.
type Change struct {
	Event    string `json:"event"` // added, removed, up, down
	Name     string `json:"name"`
	Instance string `json:"instance"`
	Down     bool   `json:"down"`
	Org      string `json:"org,omitempty"` // Row.Org: dialled with --org
	Time     string `json:"time,omitempty"`
}

// diff is what changed from prev to next, ordered by name and instance.
func diff(prev, next []Row) []Change {
	key := func(rows []Row) map[[3]string]bool {
		m := map[[3]string]bool{}
		for _, r := range rows {
			for _, i := range r.Instances {
				m[[3]string{r.Name, i.AgentID, r.Org}] = i.Down
			}
		}
		return m
	}
	before, after := key(prev), key(next)
	var out []Change
	for k, down := range after {
		was, ok := before[k]
		switch {
		case !ok:
			out = append(out, Change{Event: "added", Name: k[0], Instance: k[1], Org: k[2], Down: down})
		case was != down && down:
			out = append(out, Change{Event: "down", Name: k[0], Instance: k[1], Org: k[2], Down: true})
		case was != down:
			out = append(out, Change{Event: "up", Name: k[0], Instance: k[1], Org: k[2]})
		}
	}
	for k, down := range before {
		if _, ok := after[k]; !ok {
			out = append(out, Change{Event: "removed", Name: k[0], Instance: k[1], Org: k[2], Down: down})
		}
	}
	slices.SortFunc(out, func(a, b Change) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Instance, b.Instance))
	})
	return out
}

func writeChange(w io.Writer, c Change, js bool) {
	c.Time = time.Now().UTC().Format(time.RFC3339)
	if js {
		_ = json.NewEncoder(w).Encode(c)
		return
	}
	fmt.Fprintf(w, "%s  %-7s  %s  %s\n", c.Time, c.Event, termtext.Safe(c.Name), termtext.Safe(c.Instance))
}

func writeJSON(w io.Writer, rows []Row) {
	if rows == nil {
		rows = []Row{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rows)
}

// writeTable prints one row per name, or per instance of the one name
// asked for.
func writeTable(w io.Writer, rows []Row, instances bool) {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	dash := func(s string) string { return cmp.Or(termtext.Safe(s), "-") } // the relay's words
	if instances {
		fmt.Fprintln(tw, "NAME\tINSTANCE\tSTATE")
		for _, r := range rows {
			for _, i := range r.Instances {
				state := "up"
				if i.Down {
					state = "down"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\n", termtext.Safe(r.Name), termtext.Safe(i.label()), state)
			}
		}
	} else {
		org := func(string) string { return "" } // a column only where a grant's row needs it
		if slices.ContainsFunc(rows, func(r Row) bool { return r.Org != "" }) {
			org = func(s string) string { return "\t" + dash(s) }
		}
		fmt.Fprintln(tw, "NAME\tLOCAL\tKIND\tE2EE\tDIRECT\tINSTANCES\tUP"+org("ORG"))
		for _, r := range rows {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d%s\n", termtext.Safe(r.Name), dash(r.Local), dash(r.Kind), dash(r.E2EE), dash(r.Direct), len(r.Instances), r.Up(), org(r.Org))
		}
	}
	_ = tw.Flush()
}

// HelpDoc is the registry help of `nfltr services`.
func HelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr services [--watch] [--json] [<name>]",
		Examples: []string{
			"nfltr services                    Every name this machine may dial, with its instances",
			"nfltr services db/pg              The instances of db/pg and whether each is up",
			"nfltr services --watch --json     The listing, then one JSON line per change",
		},
	}
}
