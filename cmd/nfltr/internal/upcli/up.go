// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"io"
	"log"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

const usage = `nfltr up — run the services in a config file in one process

Usage:
  nfltr up [-c nfltr.yaml] [flags]

The config maps service names to their options: the type key (http:
<port|url|dir>, tcp: <port> or udp: <port>) and its options (nfltr http's
flags for http), with _ for - (share_auth for --share-auth). A flag that
can repeat takes a list. Without agent: each service is an http service
whose name is the agent name.

  services:
    web:  { http: 3000 }
    api:  { http: 8080, share_auth: "alice:${API_PASS}" }
    hook: { http: 9000, share_preset: webhook, allow_path: [/github] }

One agent identity for all services: add agent: <name> (and optionally
mode: verified|inspectable); tcp and udp services need it. One
connection, a share URL per http service (its share_* keys), and
nfltr forward <machine>/<service> for tcp services (<machine> this
machine's relay name). Per service only the
share keys and e2ee_cert/e2ee_key (http), forward, e2ee, direct,
publish, identity and fresh (tcp) apply;
the agent dials only the targets in the file. The relay must support it
(older relays: an error). identity: http|proxy-v2 tells an organisation-mode
service's app who called (Nfltr-* headers on each HTTP request, or a PROXY
v2 header); the top-level identity_jwks: <host:port> serves the key set of
its signed Nfltr-Assertion, for an app on another host. The top-level
approvals: <127.0.0.1:port> serves your organisation's approvals page (this
machine a member of it): put your own TLS and domain in front of it, and an
approver enrolled with nfltr access approvers --enrol approves, denies and
revokes grants there with a passkey.

An http service's e2ee_cert/e2ee_key is its own E2EE certificate for its
E2EE share links; a service without one takes the agent's:
NFLTR_E2EE_CERT/NFLTR_E2EE_KEY when set (a share's included), else a
share's automatic public certificate, else a self-signed one. A tcp
service with e2ee: true is in organisation mode, on a machine enrolled in
the organisation (nfltr join): the organisation's access rules name
who may use it (nfltr access allow on the root's machine). publish: <group> also serves it by
name as <group>/<service> (nfltr pipe db/pg), to a group this machine's
certificate holds. fresh: <duration> (2h to 24h) refuses and cuts its sessions
once the organisation's CRL this machine holds was signed that long ago. nfltr up connects to each published service's target
every health.interval (top-level health: { interval: 5s, timeout: 2s },
the defaults) and logs it down after 2 failed connects in a row, up after
2 good ones.

  agent: home
  services:
    web: { http: 3000 }
    api: { http: 8080, share_auth: "alice:${API_PASS}" }
    db:  { tcp: 5432 }

Reach remote services from local endpoints (connect:): each mapping is a
local endpoint whose every connection is one session to <where>/<service>
(a machine's, or a group's: any machine that publishes it, each
connection its own pick) or an nf1 address. Its keys are nfltr forward's flags; listen: is
127.0.0.1:<port>, unix:<path> (a 0600 socket in a directory only you can
write to) or pipe:<name> (Windows named pipe, current user only). The
endpoint stays up while the remote is offline; a connection whose session
cannot open is closed at once with an error event. status: serves GET
/status (JSON) and GET /metrics (Prometheus) on a local endpoint. For an
application speaking plaintext HTTP/2 (gRPC without TLS) /status also
gives hints: client keepalive, calls without deadlines, a connection per
call, streams it does not read; it reads frame headers, never bodies.
inspect: false (per mapping, or top-level) turns that off. A file may
hold services:, connect: or both.

local_names: on (or a loopback host:port for its DNS stub; on is
127.0.0.1:5053) answers <service>.<where>.<org>.nfltr.internal on an
enrolled machine: each name resolves to a loopback address of its own,
where a listener on the service's port opens a session per connection,
as connect: does (nfltr services prints each name). Apps resolve the
names once nfltr.internal is sent to the stub: on Linux a
systemd-resolved drop-in (/etc/systemd/resolved.conf.d/nfltr.conf), on
macOS /etc/resolver/nfltr.internal plus an lo0 alias per address; until
then nfltr up says so, and a name whose address cannot be bound answers
127.0.0.1 on a port of its own (logged). Windows: not yet.

  connect:
    db:     { target: db/pg, listen: "127.0.0.1:5432" }
    ledger: { target: ledger/grpc, listen: "unix:/run/user/1000/nfltr/ledger.sock" }
  status: "127.0.0.1:7801"

Sessions are end to end in organisation mode (an enrolled machine, without
plain: true) and to an nf1... address; otherwise they are TLS to the relay
("e2ee": false in events and /status): the relay can read them unless the
application runs its own TLS.

Secrets: write ${ENV_VAR}; it is read from the environment and an unset
variable is an error. A literal secret (share_auth, share_bearer,
share_header, basic_auth) is refused unless the file is readable by its
owner only (chmod 600).

Every service is validated by its command's own checks before anything
connects; one invalid service starts none. If a service cannot connect or
get its share URL at startup, all stop. A service that fails later is
reported and the others keep running. Ctrl+C stops them all.

SIGHUP (Unix) reloads the file: an entry (a connect: mapping, a service,
under agent: all services as one, local_names:) whose config is unchanged
keeps running with its endpoint and open sessions; a removed or changed
one stops (its sessions drained, --drain), then the added and changed ones
start. A file that does not load, or that changes status:,
identity_jwks: or approvals:, is refused (logged) and nothing changes.

nfltr inbox on (this machine's setting, not the file) adds its inbox:
one more agent, <machine>/inbox, receiving nfltr cp end to end into the
setting's directory; nfltr up follows nfltr inbox on and off within 5 s.

One process serves an agent on a machine: nfltr up (or nfltr serve)
of an agent another process here serves is refused, exit 14, naming the
running one. Run the services in one file, rename the agent, or pass
--replace: the relay hands the agent to the new process and the running
one's services of it stop (a process whose every service was taken over
exits 13).

With no -c and no ./nfltr.yaml, on the machine that holds an
organisation's issuer (nfltr org init), nfltr up serves that issuer
alone: enrolments, renewals, the CRL and the root, until stopped.

Examples:
  nfltr up                          Run ./nfltr.yaml
  nfltr up -c ~/services.yaml       Run another config file
  nfltr up -c home.yaml             With agent: home, one agent for every service
  nfltr up -c app.yaml --exit-with-parent --log-format json
                                    As a sidecar a program launches

Flags:
`

// Cmd implements `nfltr up`.
func Cmd(args []string) int {
	fs := flag.NewFlagSet("nfltr up", flag.ContinueOnError)
	path := fs.String("c", "nfltr.yaml", "services config `file`")
	fs.StringVar(path, "config", "nfltr.yaml", "services config `file` (same as -c)")
	var common Common
	cliutil.ServerFlagVar(fs, &common.Server, "relay gRPC `address` (host:port) for every service")
	fs.StringVar(&common.HTTPAddr, "http-addr", cliutil.EnvOrDefault("HTTP_SERVER_ADDR", ""), "HTTP `address` of the relay for share URLs and connect: sessions")
	var opts RunOptions
	fs.BoolVar(&opts.ExitWithParent, "exit-with-parent", false, "stop everything and exit 8 when the process that started nfltr up exits")
	fs.BoolVar(&opts.Replace, "replace", false, "take the agents over from the process serving them on this machine (that one exits 13); without it a second process of an agent is refused (exit 14)")
	fs.DurationVar(&opts.Drain, "drain", DefaultDrain, "at shutdown, let open connect: sessions and the open sessions of published services run this `long` before closing them (services leave the relay at once)")
	fs.DurationVar(&opts.OpenTimeout, "open-timeout", 10*time.Second, "a connect: session that has not opened after this `long` fails (code unreachable); an offline agent is waited for until then (code not_found); an nf1 mapping defaults to 60s unless direct: off, the direct-path bound of an address served with no account (direct_required at 55s)")
	tokenFile := fs.String("token-file", "", cliutil.TokenFileUsage)
	logFormat := fs.String("log-format", connectcli.FormatText, "connect: events on stderr: text or json (one JSON object per line, as nfltr pipe)")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	if err := cliutil.ParseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	openGiven := false
	fs.Visit(func(fl *flag.Flag) { openGiven = openGiven || fl.Name == "open-timeout" })
	if !openGiven {
		opts.OpenTimeout = 0 // each mapping's connectcli.DefaultOpenTimeout
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "Error: unexpected argument %q (the services come from -c <file>)\n", fs.Arg(0))
		return 1
	}
	if *logFormat != connectcli.FormatText && *logFormat != connectcli.FormatJSON {
		fmt.Fprintf(os.Stderr, "Error: --log-format %q: want text or json\n", *logFormat)
		return 1
	}
	opts.Events = &connectcli.Events{W: os.Stderr, Format: *logFormat}
	hup := make(chan os.Signal, 1) // from here a SIGHUP reloads, never ends the process
	signal.Notify(hup, syscall.SIGHUP)
	opts.Reload = hup
	if err := cliutil.UseTokenFile(*tokenFile); err != nil { // every service and mapping presents it
		fmt.Fprintf(os.Stderr, "Error: --token-file: %v\n", err)
		return 1
	}
	logs, endLogs := context.WithCancel(context.Background())
	defer endLogs()
	agentsvc.KeepLogSmall(logs) // before the file loads: a service that cannot start logs each try
	given := false
	fs.Visit(func(fl *flag.Flag) { given = given || fl.Name == "c" || fl.Name == "config" })
	f, issuerOnly, err := load(*path, given, common)
	if errors.Is(err, errNotJoined) {
		return pairHere(os.Stdout, os.Stderr)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// The inbox (nfltr inbox on): one more agent, its setting followed
	// by a reload.
	var inbox inboxer
	defer inbox.stop(nil)
	if err := inbox.add(ctx, f); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	go watchInbox(ctx, inbox.dir, hup)
	if InboxLinks != nil {
		lctx, end := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); InboxLinks(lctx) }()
		defer func() { end(); <-done }()
	}
	// The organisation identity (nfltr join) stays renewed and follows
	// the CRL and the root while nfltr up runs.
	defer transportcli.RenewOrgRelay(ctx, common.Server)()
	mb, relayErr := transportcli.OrgRelay(common.Server)
	if common.HTTPAddr != "" {
		mb.ProxyURL = strings.TrimRight(common.HTTPAddr, "/") // --http-addr: the relay's HTTPS address
	}
	if issuerOnly && relayErr != nil {
		fmt.Fprintf(os.Stderr, "Error: no config file, and this machine's organisation issuer needs the relay: %v\n", relayErr)
		return 1
	}
	// A file that serves nothing (connect: mappings only) and no issuer
	// here: the keeper renews alone, no follows (orgenrol.Keeper.RenewOnly;
	// its sessions take the CRL and the rules at their open). A reload
	// that serves something runs the whole keeper from then on.
	renewOnly := servesNothing(f) && !orgissuer.Exists(transportcli.OrgIssuerDir())
	keep, err := transportcli.KeepOrgMachine(ctx, mb, relayErr, renewOnly, slog.Default())
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	defer func() { keep() }() // the keeper writes nothing once this command returned
	// The issuer certificate no process renews (nfltr org issuer renew,
	// with the root): warned of in the log from 7 days before it expires,
	// once a day (nfltr org status's rule).
	defer transportcli.WarnIssuerExpiry(ctx, slog.Default())()
	opts.Load = func() (*File, error) {
		nf, err := Load(*path, common)
		if err == nil {
			err = inbox.add(ctx, nf)
		}
		if err == nil && renewOnly && !servesNothing(nf) {
			keep()
			if keep, err = transportcli.KeepOrgMachine(ctx, mb, relayErr, false, slog.Default()); err != nil {
				keep, _ = transportcli.KeepOrgMachine(ctx, mb, relayErr, true, slog.Default()) // refused: as before
				return nil, err
			}
			renewOnly = false
		}
		return nf, err
	}
	// The issuer's files here (nfltr org init): serve it too, so the
	// issuer's machine needs only nfltr daemon install (one service per
	// issuer directory: two nfltr up processes take turns;
	// spec/identity/Keep.tla IssuerServedWhileRunning).
	if relayErr == nil {
		defer transportcli.ServeOrgIssuer(ctx, mb, slog.Default())()
	}
	if err := Run(ctx, f, os.Stdout, opts); err != nil {
		if errors.Is(err, ErrParentGone) {
			return connectcli.ExitCodes[connectcli.CodeParentGone]
		}
		if code := agenthold.HeldExit(os.Stderr, err); code >= 0 {
			return code
		}
		log.Printf("Error: %v", err)
		return 1
	}
	return 0
}

// DefaultDrain is --drain's default, nfltr serve's drain too.
const DefaultDrain = 5 * time.Second

// RunOptions are nfltr up's process-wide run options.
type RunOptions struct {
	ExitWithParent bool
	// Drain and OpenTimeout bound connect: sessions (transport bounds,
	// operator inputs).
	Drain, OpenTimeout time.Duration
	Events             *connectcli.Events // connect: events; nil: text on stderr
	// Replace takes the agents over from the processes serving them on
	// this machine (--replace); without it Run refuses with *agenthold.ErrAgentHeld.
	Replace bool
	// Reload (SIGHUP for nfltr up; nil: never) reloads the file with Load
	// (runSupervised).
	Reload <-chan os.Signal
	Load   func() (*File, error)
}

var ErrParentGone = errors.New("the parent process exited")

// ServeApprovals serves the organisation's approvals page on a loopback
// address until ctx ends (approvals:). Set by package orgcli, which
// imports this one.
var ServeApprovals func(ctx context.Context, addr string) (net.Addr, error)

// LinkPerson links this relay machine to the person its organisation
// certificate names when it is not yet, until ctx ends (orgcli.LinkOnUp;
// set by package orgcli): a machine linked to no person does no admin task.
var LinkPerson func(ctx context.Context, stdout, stderr io.Writer)

// Run starts f's services (under its agent: identity when it has one) and
// connect: mappings, and serves its status endpoint, until ctx ends; see
// runSupervised for the startup and failure rules. A mapping starts once
// its endpoint is bound; its remote may be offline (the mapping is
// degraded until a session opens).
func Run(ctx context.Context, f *File, out io.Writer, opts RunOptions) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if LinkPerson != nil {
		go LinkPerson(ctx, out, os.Stderr)
	}
	if f.IdentityJWKS != "" {
		if _, err := serveJWKS(ctx, f.IdentityJWKS, jwksOrg(f)); err != nil {
			return err
		}
	}
	if f.Approvals != "" {
		if ServeApprovals == nil {
			return errors.New("approvals: this build serves no approvals page")
		}
		if _, err := ServeApprovals(ctx, f.Approvals); err != nil {
			return err
		}
	}
	var parentGone atomic.Bool
	if opts.ExitWithParent {
		connectcli.WatchParent(ctx, func() {
			parentGone.Store(true)
			opts.eventsOrDefault().Emit(connectcli.Event{Event: "error", Code: connectcli.CodeParentGone, Message: "the parent process exited; stopping"})
			cancel()
		})
	}
	states := newServiceStates()
	entries := entriesOf(f, opts, states)
	var cur atomic.Pointer[File] // what /status reports: the running entries
	cur.Store(f)
	if f.Status != "" {
		if err := connectcli.ServeStatus(ctx, f.Status, func() any { return statusDoc(cur.Load(), states) }); err != nil {
			return err
		}
	}
	if len(entries) == 0 { // an empty file: nfltr daemon's daemon.yaml
		fmt.Fprintln(out, "nothing to publish or reach: keeping this machine's certificates and organisation identity until stopped")
		if opts.Reload == nil {
			<-ctx.Done()
			return nil
		}
	}
	held, err := holdAgents(f, opts.Replace)
	if err != nil {
		return err
	}
	var heldMu sync.Mutex
	run := func(ctx context.Context, svc Service, started func([]Status, error)) error {
		if svc.Connect == nil && !svc.LocalNames {
			// Its agent's lock goes with it (Takeover.tla Notice, Stop); an
			// entry a reload starts takes it then.
			heldMu.Lock()
			release, ok := held[svc.Name]
			delete(held, svc.Name)
			heldMu.Unlock()
			if !ok {
				var r func()
				var err error
				if svc.inbox {
					// Held by another process here: this one serves the rest,
					// and the inbox once its agent is free (waitInbox).
					var waited bool
					r, waited, err = waitInbox(ctx, svc.HTTP.Server, svc.Name, opts.Replace, func() { started(nil, nil) })
					if r == nil && err == nil {
						return nil // stopped while it waited
					}
					if waited { // started was called: the supervisor counts an entry's start once
						started = func(_ []Status, err error) {
							if err != nil {
								slog.Default().Error("inbox: did not start", "err", err)
							}
						}
					}
				} else {
					r, err = agenthold.Hold(svc.HTTP.Server, svc.Name, opts.Replace)
				}
				if err != nil {
					return err
				}
				release = r
			}
			defer release()
		}
		started = states.track(svc.Name, started)
		var err error
		switch {
		case svc.LocalNames:
			err = runLocalNames(ctx, svc.file, opts, started)
		case svc.Connect != nil:
			err = runMapping(ctx, svc.Connect, opts.Drain, started)
		case svc.file.Identity != nil:
			err = runAgent(ctx, svc.file, started)
		default:
			err = runService(ctx, svc, func(st Status, err error) { started([]Status{st}, err) })
		}
		states.ended(svc.Name, ctx.Err() == nil)
		return err
	}
	var next *File
	reload := func() ([]Service, error) {
		nf, err := opts.Load()
		if err != nil {
			return nil, err
		}
		if old := cur.Load(); nf.Status != old.Status || nf.IdentityJWKS != old.IdentityJWKS || nf.Approvals != old.Approvals {
			return nil, errors.New("status:, identity_jwks: and approvals: change only at a restart")
		}
		next = nf
		return entriesOf(nf, opts, states), nil
	}
	applied := func(running []Service) { // /status lists the mappings that run
		m := *next
		m.Connect = nil
		for _, s := range running {
			if s.Connect != nil {
				m.Connect = append(m.Connect, s.Connect)
			}
		}
		cur.Store(&m)
	}
	err = runSupervised(ctx, entries, out, run, opts.Reload, reload, applied)
	if parentGone.Load() {
		return ErrParentGone
	}
	return err
}

// servesNothing is whether f publishes nothing (no services, no agent:):
// only connect: mappings and local names, or nothing at all.
func servesNothing(f *File) bool { return len(f.Services) == 0 && f.Identity == nil && f.Inbox == nil }

// entriesOf is f's entries as the supervisor runs them: its services (one
// entry under agent:), connect: mappings and local names.
func entriesOf(f *File, opts RunOptions, states *serviceStates) []Service {
	entries := slices.Clone(f.Services)
	if f.Identity != nil {
		entries = []Service{{Name: f.Agent, HTTP: f.Identity}}
	}
	for i := range entries {
		svc := &entries[i]
		svc.key, svc.file = f.keys[svc.Name], f
		switch { // published services drain at shutdown too
		case svc.TCP != nil:
			svc.TCP.Agent.Drain = opts.Drain
		case svc.HTTP != nil:
			svc.HTTP.Drain = opts.Drain
			name := svc.Name
			svc.HTTP.OnShareExpired = func(_, url string) { states.shareExpired(name, url) }
		}
	}
	for _, m := range f.Connect {
		m.Events, m.OpenTimeout = opts.eventsOrDefault(), opts.OpenTimeout
		if m.OpenTimeout <= 0 {
			m.OpenTimeout = connectcli.DefaultOpenTimeout(m.Target.IsAddress(), m.Direct)
		}
		entries = append(entries, Service{Name: m.Name, Connect: m, key: f.keys["connect "+m.Name], file: f})
	}
	if in := f.Inbox; in != nil {
		if in.Identity != nil {
			in.Identity.Drain = opts.Drain // its transfers get their last word at its stop
		}
		entries = append(entries, Service{Name: in.Agent, HTTP: in.Identity, key: "inbox " + f.inboxDir + "\x00" + in.keys[in.Agent], file: in, inbox: true})
	}
	if f.LocalNames != "" {
		entries = append(entries, Service{Name: "local_names", LocalNames: true, key: f.keys["local_names"], file: f})
	}
	return entries
}

func (o RunOptions) eventsOrDefault() *connectcli.Events {
	if o.Events != nil {
		return o.Events
	}
	return &connectcli.Events{W: os.Stderr, Format: connectcli.FormatText}
}

// runMapping binds m's endpoint (its start) and serves it until ctx ends.
func runMapping(ctx context.Context, m *connectcli.Mapping, drain time.Duration, started func([]Status, error)) error {
	if err := m.CheckRelay(ctx); err != nil {
		return err
	}
	if err := m.Bind(); err != nil {
		return err
	}
	note := whoReads("", m.Config.Org != nil || m.Target.IsAddress())
	if m.Config.Org != nil {
		note += " (organisation mode)"
	}
	started([]Status{{Service: m.Name, Type: "connect", AgentID: m.Status().Target, Access: m.Listen, Note: note}}, nil)
	return m.Serve(ctx, drain)
}

// Status is one service's row in the summary.
type Status struct {
	Service, Type, AgentID string
	Access                 string // share URL, browse URL or the command that reaches it
	Share                  string // the share URL, when it has one
	Note                   string
	// E2EE (tcp services under agent:): whether its sessions are end to
	// end encrypted (organisation mode), as the relay accepted the
	// declaration.
	E2EE *bool
	// Port is a tcp or udp service's target port (0: none, a queue), from
	// which its "from another computer" line picks what to open (reach.go).
	Port int
}

type serviceEvent struct {
	i       int
	started bool
	rows    []Status
	err     error
}

// runSupervised is Run with run starting each service: it calls started
// once, after its first connection, with the service's summary rows. At
// each signal on reload (nil: none) it calls next for the entries to run:
// an entry whose key is unchanged keeps running untouched; the others stop
// (drained), then the new ones start; applied gets the entries that run.
// An error from next changes nothing. An entry a reload starts that fails
// is logged and the others keep running.
func runSupervised(ctx context.Context, services []Service, out io.Writer, run func(context.Context, Service, func([]Status, error)) error,
	reload <-chan os.Signal, next func() ([]Service, error), applied func([]Service)) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	events := make(chan serviceEvent, 2*len(services)+2)
	type slot struct {
		svc    Service
		cancel context.CancelFunc
		live   bool
	}
	var slots []*slot
	pending := 0
	start := func(svc Service) {
		i := len(slots)
		sctx, scancel := context.WithCancel(runCtx)
		slots = append(slots, &slot{svc: svc, cancel: scancel, live: true})
		pending++
		go func() {
			defer scancel()
			started := func(rows []Status, err error) { events <- serviceEvent{i: i, started: true, rows: rows, err: err} }
			events <- serviceEvent{i: i, err: run(sctx, svc, started)}
		}()
	}
	for _, svc := range services {
		start(svc)
	}
	// stopAll cancels the services and waits for each to end.
	stopAll := func() {
		cancel()
		for pending > 0 {
			if ev := <-events; !ev.started {
				pending--
			}
		}
	}

	rows := make([][]Status, len(services))
	for started := 0; started < len(services); {
		select {
		case ev := <-events:
			if ev.started && ev.err == nil {
				rows[ev.i] = ev.rows
				started++
				continue
			}
			if !ev.started {
				pending--
			}
			stopAll()
			if ctx.Err() != nil {
				return nil
			}
			err := ev.err
			if err == nil {
				err = errors.New("stopped")
			}
			return fmt.Errorf("service %q did not start: %w; stopped all services", services[ev.i].Name, err)
		case <-ctx.Done():
			stopAll()
			return nil
		}
	}
	if len(services) > 0 {
		writeSummary(out, slices.Concat(rows...))
		writeReach(out, slices.Concat(rows...))
	}

	var last error
	// handle is a running entry's event; true when every entry has ended by itself.
	handle := func(ev serviceEvent) bool {
		s := slots[ev.i]
		if ev.started {
			if ev.err != nil { // an entry a reload started
				log.Printf("service %q did not start: %v", s.svc.Name, ev.err)
				s.cancel()
			} else if len(ev.rows) > 0 {
				writeSummary(out, ev.rows)
				writeReach(out, ev.rows)
			}
			return false
		}
		pending--
		s.live = false
		last = ev.err
		if ctx.Err() == nil {
			why := "ended"
			if ev.err != nil {
				why = "stopped: " + ev.err.Error()
			}
			log.Printf("service %q %s (%d still running)", s.svc.Name, why, pending)
		}
		return pending == 0
	}
	for {
		select {
		case ev := <-events:
			if handle(ev) {
				if last != nil {
					return fmt.Errorf("every service has stopped: %w", last) // its class (cliutil.FatalClassOf) reaches the caller
				}
				return errors.New("every service has stopped")
			}
		case <-reload:
			want, err := next()
			if err != nil {
				log.Printf("reload refused: %v; the running services are unchanged", err)
				continue
			}
			keys := map[string]bool{}
			for _, s := range want {
				keys[s.key] = true
			}
			running := map[string]*slot{}
			stopping := map[int]bool{}
			for i, s := range slots {
				switch {
				case !s.live:
				case keys[s.svc.key]:
					running[s.svc.key] = s
				default:
					s.cancel()
					stopping[i] = true
				}
			}
			stopped := len(stopping)
			for len(stopping) > 0 { // stopped (drained) before what replaces them binds
				ev := <-events
				if !ev.started && stopping[ev.i] {
					delete(stopping, ev.i)
					pending--
					slots[ev.i].live = false
					continue
				}
				_ = handle(ev)
			}
			var now []Service
			for _, s := range want {
				if r := running[s.key]; r != nil {
					now = append(now, r.svc)
					continue
				}
				start(s)
				now = append(now, s)
			}
			applied(now)
			log.Printf("reloaded: %d unchanged, %d stopped, %d started", len(running), stopped, len(now)-len(running))
		case <-ctx.Done():
			stopAll()
			return nil
		}
	}
}

// runService runs one agent-less (http) service with its single command's
// runtime (a tcp service is under agent:, Load); started is
// called once, after its first connection, with an error when the service
// did not get what it asked for.
func runService(ctx context.Context, svc Service, started func(Status, error)) error {
	cfg := svc.HTTP
	var share tunnelcli.ShareIssueResult
	cfg.OnShareIssued = func(r tunnelcli.ShareIssueResult) { share = r }
	cfg.OnConnected = func(id string) {
		st := Status{Service: svc.Name, Type: "http", AgentID: id, Access: share.URL, Share: share.URL}
		switch {
		case !cfg.Share:
			st.Access = tunnelcli.DefaultHTTPBase(cfg) + "/browse/" + id + "/"
			st.Note = whoReads("no share URL", false)
		case share.URL == "":
			started(st, fmt.Errorf("no share URL: %v", share.Err))
			return
		default:
			st.Note = whoReads(shareNote(share), false)
		}
		started(st, nil)
	}
	return tunnelcli.Run(ctx, cfg)
}

// CommandHelpDoc returns the registry help doc for "nfltr up".
func CommandHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr up [-c nfltr.yaml] [flags]",
		Examples: []string{
			"nfltr up                                    Run the services in ./nfltr.yaml",
			"nfltr up -c ~/services.yaml                 Run another config file",
			"nfltr up -c home.yaml                       With agent: home, one agent for every service",
		},
	}
}

// writeSummary writes the table at once: a log line on the same terminal
// comes before or after it, never in a row.
func writeSummary(out io.Writer, rows []Status) {
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVICE\tTYPE\tAGENT\tACCESS\tNOTE")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Service, r.Type, r.AgentID, r.Access, r.Note)
	}
	_ = tw.Flush()
	_, _ = out.Write(b.Bytes())
}

// whoReads adds who can read a service's traffic to its row's note. An http service is always
// read by the relay: /browse/ ends TLS there, and a share link's browser
// takes any certificate for the name, which the relay holds.
func whoReads(note string, endToEnd bool) string {
	if note == "" {
		return cliutil.E2EEStatus(endToEnd)
	}
	return note + "; " + cliutil.E2EEStatus(endToEnd)
}

// shareNote is a share row's note before who reads it: its protection.
func shareNote(r tunnelcli.ShareIssueResult) string {
	if r.Protected {
		return "protected: " + r.AccessLabel
	}
	return ""
}
