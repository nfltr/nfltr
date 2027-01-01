// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/relay/client/termtext"

	"gopkg.in/yaml.v3"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/execsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/internal/adapters/inbound/sshd"
	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/internal/platform/lazyregexp"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/orgid"
)

const serveUsage = `nfltr serve — serve a service of this machine

Usage:
  nfltr serve <service> [--forward host:port | --ssh | --recv DIR | --perf] [flags]
  nfltr serve <service> --exec --e2ee [flags] -- argv...
  nfltr serve <service> --address [--forward host:port | --exec | --recv DIR] [flags]
  nfltr serve <service> --udp (--forward host:port | --perf) [--address | --e2ee] [flags]

The service is <machine>/<service> (this machine's name; --agent names
the agent that serves it, default this machine's name): clients reach it
with nfltr pipe, forward or ssh. Exactly one mode:

  (none)                  stdio: one session to this process's stdin and
                          stdout, then exit (netcat -l); exit 6 when the
                          session was cut: stdout then holds only a part
  --forward host:port     every session to that TCP target (nfltr up's tcp
                          service: the same code)
  --ssh                   the embedded SSH server (no sshd), the host key
                          this machine's organisation certificate (nfltr
                          join); the agent is the machine's name in the
                          organisation. It serves in organisation mode
                          (--e2ee implied): the organisation's access
                          rules admit who connects before SSH, and the
                          relay carries TLS around SSH. Who gets the
                          shell, as the user running this command: a
                          machine a rule names for this machine and this
                          service (on the root's machine: nfltr access
                          allow <client> <machine>/<service>; a rule for
                          every service or machine, as all all/*, gives
                          no shell; the rule removed, its open shells
                          end), or a public key of --authorized-keys.
                          Key options honoured:
                          command=, restrict, pty, no-pty, expiry-time=,
                          no-port-forwarding, no-agent-forwarding,
                          no-X11-forwarding (no forwarding is offered to any
                          key); any other option (from= too) refuses to start
  --exec -- argv...       run argv for each session (no shell; the client
                          adds no argument): the session is its stdin and
                          stdout, its stderr goes to this process's stderr,
                          and its exit status reaches nfltr pipe (exit
                          11 when it is not 0). Needs --e2ee (never
                          plain) or --address; --max-sessions defaults to 1 and
                          --session-timeout to 60s. The command gets this
                          process's environment without relay keys or
                          credentials
  --recv DIR              receive nfltr cp transfers into DIR
                          (nfltr-send's engine): files and directories
                          only, no name outside DIR; each chunk verified
                          as it arrives, nothing in place until every
                          file is whole; a cut transfer's verified part
                          kept in DIR's .nfltr-send-* stage for the next
                          cp; a name that exists in DIR refuses the whole
                          transfer (the sender exits 4). stderr gets
                          a JSON line per transfer each second
                          (receiving: bytes_in of total) and at its end
                          (received, or receive_failed: why). Needs
                          --e2ee or --address (never plain)
  --perf                  a perf sink for nfltr perf (the tcp: perf
                          service of nfltr up)
  --udp --forward host:port
                          a datagram service (nfltr up's udp: service):
                          each client's association carries its flows,
                          each flow a connected UDP socket to host:port;
                          clients reach it with nfltr forward --udp;
                          --udp --perf a datagram echo for nfltr perf --udp.
                          With --address or --e2ee; --direct with
                          --forward only; no --once, --max-sessions or
                          --session-timeout yet. At most 1024 flows (each a
                          socket) across its sessions, 256 a session; an
                          open past them is refused (the client's
                          flow_close refused). --status <endpoint> shows
                          its flows and drops by reason (GET /status)

--e2ee serves the service in organisation mode: end-to-end TLS with this
machine's organisation certificate (nfltr join), admitting the
organisation's clients its access rules let use the service (nfltr access
allow on the root's machine; nfltr access list); --publish G also serves
it by name as G/<service> (organisation mode). On a machine enrolled in
an organisation --e2ee is the default (--e2ee=false serves it plain).
Plain sessions: the relay can read them unless the application runs its
own TLS.

--address serves it under a capability address (nf1...): whoever holds
the address opens sessions with nfltr pipe, forward or cp
--address-file <file holding it>, with no account, end to end encrypted (the address pins this service's
key and carries a secret the service checks; the relay sees neither the
secret nor the bytes). With stdio, --forward, --exec, --recv or --perf;
not with --e2ee, --publish or --ssh. With --direct its sessions
whose client asks (--direct) move to a direct path: client and machine
learn each other's addresses (off unless given). With --browser-direct
browser visitors (the nfltr extension) may open their streams on WebRTC
data channels to this machine instead of the relay, learning its
addresses; --browser-stun host:port names the STUN server its answers use
(default: the relay, which answers STUN on its own port); nfltr-browser serves them (nfltr browser serve ...;
install: nfltr update --apply --with browser). The address is
printed once, when it is made, to stderr (stdout may be the session), and
kept in an owner-only file beside the config, so a restart keeps it.
--address-file <file> writes it to <file> instead, mode 0600, at every
start: the way to hand it to scripts and ssh configs (a shell's > file
is readable by others under the usual umask). --show-address prints it
again, and
--new-address replaces it (the old one stops working: that is how an
address is revoked); --show-address --new-address replaces it without
serving, the way to rotate an nfltr up service's address (address: true):
restart nfltr up after it, as it serves the old address until then. Sessions are charged to this machine's account.
With no account (no client certificate or machine enrolment)
--address serves anonymously where the relay allows it: its sessions
run on direct paths only (--direct on implied, --direct off refused), the
relay carrying signalling only, and a client finding no direct path
exits 12 (direct_required); serve with an account (nfltr login)
for sessions that may relay.

--once ends after the first session, --max-sessions refuses a session
beyond that many open ones, --session-timeout closes a session after
that long. nfltr serve keeps reconnecting to the relay on a bounded
backoff; it exits 0 on Ctrl+C, 1 on usage, 8 on --exit-with-parent.

One process serves an agent on a machine: a second nfltr serve of
the same agent is refused, exit 14, naming the running one.
Run both services in one process (nfltr up -c FILE), give one another
--agent, or pass --replace: the relay hands the agent to the new process
and the running one exits 13 (as it does when the same machine
certificate connects the agent from elsewhere).

Examples:
  nfltr serve db --forward localhost:5432 --e2ee
  nfltr serve pg --forward localhost:5432 --publish db
  nfltr serve ssh --ssh
  nfltr serve clip < notes.txt
  nfltr serve inbox --recv ~/Downloads --once --e2ee
  nfltr serve clip --exec --e2ee -- pbcopy
  nfltr serve perf --perf --e2ee --direct on
  nfltr serve files --recv ~/in --address
  nfltr serve ssh --forward 127.0.0.1:22 --address --address-file ~/ssh.addr
  nfltr browser serve chat --forward localhost:7000 --address --browser-direct

Flags:
`

// agentNameRe: an agent name under agent: is a DNS label (nfltr up).
var agentNameRe = lazyregexp.New(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type serveFlags struct {
	agent, forward, authorizedKeys, publish, direct string
	browserSTUN                                     string
	server, tlsCert, tlsKey, tokenFile              string
	recv, addressFile, status, relayCap             string
	ssh, once, useTLS, exitWithParent, exec, perf   bool
	udp, replace, e2ee                              bool
	address, newAddress, showAddress, browserDirect bool
	execArgv                                        []string                 // after --
	inboxLog                                        *inboxLog                // nfltr up's inbox: each receive's end (inbox.go)
	stopped                                         func(cause error) string // the inbox's: what --recv's transfers under way are told when ctx ends with cause ("": cut)
	loadErr                                         string                   // load's refusal, as printed
	maxSessions                                     int
	sessionTimeout                                  time.Duration
	sessionCut                                      atomic.Pointer[error] // the stdio session's failure (stdio)
}

func serveFlagSet(v *serveFlags) *flag.FlagSet {
	fs := flag.NewFlagSet("nfltr serve", flag.ContinueOnError)
	fs.StringVar(&v.agent, "agent", "", "agent `name` the service is under (default this machine's name in its account, else one derived from the hostname)")
	fs.StringVar(&v.forward, "forward", "", "serve every session to this TCP `host:port`")
	fs.BoolVar(&v.ssh, "ssh", false, "serve the embedded SSH server in organisation mode: a shell for a machine a rule names for this service (nfltr access allow <client> <machine>/<service>) or a key of --authorized-keys (needs this machine enrolled: nfltr join)")
	fs.BoolVar(&v.exec, "exec", false, "run the command after -- for each session (needs --e2ee or --address)")
	fs.StringVar(&v.recv, "recv", "", "receive nfltr cp transfers into this `directory` (needs --e2ee or --address)")
	fs.BoolVar(&v.perf, "perf", false, "serve a perf sink for nfltr perf")
	fs.BoolVar(&v.udp, "udp", false, "a datagram service: --forward is a UDP host:port (clients: nfltr forward --udp)")
	fs.StringVar(&v.authorizedKeys, "authorized-keys", "", "authorized_keys `file` of --ssh (default ~/.ssh/authorized_keys)")
	fs.BoolVar(&v.e2ee, "e2ee", false, "organisation mode, end to end: admit the organisation's clients its access rules let use the service (nfltr access allow; needs this machine enrolled: nfltr join); default on where this machine is enrolled, --e2ee=false serves it plain")
	fs.StringVar(&v.publish, "publish", "", "also serve it by name as <group>/<service> under this organisation `group` (organisation mode; this machine's certificate must hold the group)")
	fs.BoolVar(&v.address, "address", false, "serve it under a capability address (nf1...): reached with no account, end to end; printed once, kept for restarts")
	fs.BoolVar(&v.newAddress, "new-address", false, "with --address: replace the service's address (the old one stops working); with --show-address: replace the stored one without serving (an nfltr up service's: restart nfltr up after)")
	fs.BoolVar(&v.showAddress, "show-address", false, "print the service's address (--address) to stdout and exit (a shell's > file is readable by others under the usual umask: --address-file writes it owner-only)")
	fs.StringVar(&v.addressFile, "address-file", "", "with --address or --show-address: write the address to this `file` (created or replaced mode 0600 at every start) instead of printing it; the client reads it with --address-file")
	fs.StringVar(&v.relayCap, "relay-cap", "", "with --address: what the relay may carry a UTC day for this address's sessions (but those opened with your own account), a `size` (4GiB, 500MB; 0 refuses every one: a session starts relayed); past it they are refused (exit 4) until 00:00 UTC (default: the relay's, 4GiB unless its operator sets nf1.relay_cap)")
	fs.BoolVar(&v.browserDirect, "browser-direct", false, "with --address: let browser visitors (the nfltr extension) open streams on WebRTC data channels to this machine, which shows them its addresses (off: the relay path only)")
	fs.StringVar(&v.browserSTUN, "browser-stun", "", "with --browser-direct: the STUN server `host:port` its answers name, so visitors behind NAT can reach this machine (default: the relay, which answers STUN on its own port)")
	fs.StringVar(&v.direct, "direct", "", "direct paths for its organisation or --address sessions: `mode` on or off (unset: organisation mode takes the machine's org_direct, on unless its config file sets org_direct off; --address with an account: off; off hides this machine's addresses from its peers; --address with no account: off refused, its sessions are direct only)")
	fs.BoolVar(&v.once, "once", false, "exit after the first session (--recv: the first transfer, on however many sessions)")
	fs.IntVar(&v.maxSessions, "max-sessions", 0, "refuse a session beyond this many open `sessions` (0: no limit; --exec: default 1)")
	fs.DurationVar(&v.sessionTimeout, "session-timeout", 0, "close a session after this `duration` (0: none; --exec: default 60s, then the command is killed)")
	cliutil.ServerFlagVar(fs, &v.server, "relay gRPC `address` (host:port)")
	fs.BoolVar(&v.useTLS, "tls", cliutil.EnvOrBool("RPC_TLS", true), "use TLS for the relay connection")
	fs.StringVar(&v.tlsCert, "tls-cert", "", "client certificate `file` the relay's mTLS identity provider authenticates (with --tls-key, instead of the machine certificate; the relay's CA from $NFLTR_TLS_CA_FILE)")
	fs.StringVar(&v.tlsKey, "tls-key", "", "client key `file` for --tls-cert")
	fs.StringVar(&v.tokenFile, "token-file", "", cliutil.TokenFileUsage)
	fs.BoolVar(&v.exitWithParent, "exit-with-parent", false, "stop and exit 8 when the process that started serve exits")
	fs.StringVar(&v.status, "status", "", "serve GET /status (JSON: nfltr up's status document, with a udp service's flows and drops by reason) and GET /metrics on a local `endpoint`: 127.0.0.1:<port>, unix:<path> or pipe:<name>")
	fs.BoolVar(&v.replace, "replace", false, "take the agent over from the process serving it (that one exits 13); without it a second process of the agent is refused (exit 14)")
	return fs
}

// ServeCmd implements `nfltr serve`.
func ServeCmd(args []string) int {
	var v serveFlags
	fs := serveFlagSet(&v)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, serveUsage)
		fs.PrintDefaults()
	}
	if i := slices.Index(args, "--"); i >= 0 { // --exec's argv
		args, v.execArgv = args[:i], args[i+1:]
		if v.execArgv == nil {
			v.execArgv = []string{}
		}
	}
	rest, err := cliutil.ParseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	stopped, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(stopped)
	defer cancel()
	f, code := v.load(ctx, cancel, rest, explicit)
	if code >= 0 {
		return code
	}
	defer transportcli.RenewOrgRelay(ctx, v.server)()
	mb, err := transportcli.OrgRelay(v.server)
	keep, err := transportcli.KeepOrgMachine(ctx, mb, err, false, slog.Default())
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	defer keep() // the keeper writes nothing once this command returned
	// The issuer certificate no process renews: its warning, as nfltr up's.
	defer transportcli.WarnIssuerExpiry(ctx, slog.Default())()
	// stdout may be the session (stdio): the summary goes to stderr.
	err = upcli.Run(ctx, f, os.Stderr, serveRunOptions(&v))
	if held, ok := errors.AsType[*agenthold.ErrAgentHeld](err); ok {
		held.Fix = v.besideFix(rest[0])
	}
	if code := agenthold.HeldExit(os.Stderr, err); code >= 0 {
		return code // one process an agent (agenthold.ErrAgentHeld, ExitReplaced)
	}
	switch {
	case errors.Is(err, upcli.ErrParentGone):
		return connectcli.ExitCodes[connectcli.CodeParentGone]
	case err != nil:
		fmt.Fprintf(os.Stderr, "Error: %v\n", termtext.Long(err.Error()))
		return 1
	}
	return v.stdioExit(os.Stderr, stopped.Err() != nil)
}

// stdioExit is the command's exit status after its run ended with no
// error: 0, or, when the stdio mode's session was cut, reset's (6, as
// nfltr pipe's) after saying on w that stdout is not the whole stream.
// A run a signal stopped exits 0 (as nfltr pipe's): the session it ended
// was cut by the user.
func (v *serveFlags) stdioExit(w io.Writer, stopped bool) int {
	err := v.sessionCut.Load()
	if err == nil || stopped {
		return 0
	}
	fmt.Fprintf(w, "Error: %v; what this command wrote to its standard output is only a part of what the client sent: discard it and have the client send again\n", termtext.Long((*err).Error()))
	return connectcli.ExitCodes[nfnet.CodeReset.String()]
}

// besideFix is how nfltr serve of svc can run beside the process that
// serves its agent: under an agent of its own, named as the service. That
// works for every mode, --recv too, which no nfltr up file
// takes. Not for --ssh (its agent is the machine's name in its
// organisation), nor when the service's name is the agent already held.
func (v *serveFlags) besideFix(svc string) string {
	switch {
	case v.ssh || v.agent == svc:
		return "stop that one first"
	case v.e2ee:
		return fmt.Sprintf("add --agent %s to run this one beside it (the service is still <machine>/%s)", svc, svc)
	}
	return fmt.Sprintf("add --agent %s to run this one beside it", svc)
}

// defaultE2EE: a service an enrolled machine serves is end to end
// (organisation mode) unless the command line says --e2ee=false or
// --address; a machine in no organisation serves it plain.
func (v *serveFlags) defaultE2EE(explicit map[string]bool) {
	if !explicit["e2ee"] && !v.address && transportcli.Enrolled() {
		v.e2ee = true
	}
}

// load validates the command line and starts what the mode serves
// locally; it returns nfltr up's file of the one service, or an exit code
// >= 0 after reporting why there is none.
func (v *serveFlags) load(ctx context.Context, done func(), rest []string, explicit map[string]bool) (*upcli.File, int) {
	usage := func(format string, a ...any) (*upcli.File, int) {
		v.loadErr = fmt.Sprintf(format, a...)
		fmt.Fprintf(os.Stderr, "Error: %s\n", v.loadErr)
		return nil, 1
	}
	if len(rest) != 1 {
		return usage("want one service name: nfltr serve <service> [mode]")
	}
	svc := rest[0]
	v.defaultE2EE(explicit)
	modes := 0
	for _, on := range []bool{v.forward != "", v.ssh, v.exec, v.recv != "", v.perf} {
		if on {
			modes++
		}
	}
	switch {
	case !agentNameRe.MatchString(svc):
		return usage("service %q: lowercase letters, digits and dashes", svc)
	case modes > 1:
		return usage("give one mode: --forward, --ssh, --exec, --recv or --perf")
	case v.udp && v.forward == "" && !v.perf:
		return usage("--udp serves a UDP target or a perf sink: --udp --forward host:port, or --udp --perf")
	case v.udp && (v.once || v.maxSessions > 0 || v.sessionTimeout > 0):
		return usage("--udp: no --once, --max-sessions or --session-timeout (a udp service's associations carry many flows)")
	case v.udp && v.perf && v.direct != "":
		return usage("--udp --perf: no --direct yet (a udp perf sink is a queued service); serve a UDP echo with --udp --forward host:port --direct on")
	case v.ssh && v.publish != "":
		return usage("--ssh serves this machine by its name (the name its host certificate carries): no --publish")
	case v.maxSessions < 0 || v.sessionTimeout < 0:
		return usage("--max-sessions and --session-timeout take values >= 0")
	case v.execArgv != nil && !v.exec:
		return usage("arguments after -- are --exec's command")
	case v.exec && len(v.execArgv) == 0:
		return usage("--exec runs the command after --: nfltr serve <service> --exec --e2ee -- argv...")
	case v.newAddress && !v.address && !v.showAddress:
		return usage("--new-address replaces the address of --address (or, with --show-address, the stored one: nfltr up's)")
	case v.addressFile != "" && !v.address && !v.showAddress:
		return usage("--address-file writes the address of --address (or --show-address)")
	case v.relayCap != "" && !v.address:
		return usage("--relay-cap is the daily relay cap of --address")
	case v.browserDirect && (!v.address || v.udp):
		return usage("--browser-direct is for a tcp service under --address")
	case v.browserSTUN != "" && !v.browserDirect:
		return usage("--browser-stun is the STUN server of --browser-direct")
	case v.address && (v.e2ee || v.publish != "" || v.ssh):
		return usage("--address admits whoever holds the address: not with --e2ee, --publish or --ssh")
	case (v.exec || v.recv != "") && !v.e2ee && v.publish == "" && !v.address:
		return usage("--exec and --recv need --e2ee or --address: what a session runs or writes to disk must not be alterable by the relay, and the relay's account check alone never admits it")
	case v.perf && (v.once || v.maxSessions > 0 || v.sessionTimeout > 0):
		return usage("--perf has its own bounds (16 sessions, 70 s each): no --once, --max-sessions or --session-timeout")
	}
	if v.recv != "" && (v.inboxLog == nil || !s3.Is(v.recv)) { // a bucket is the inbox's alone
		if fi, err := os.Stat(v.recv); err != nil || !fi.IsDir() {
			return usage("--recv %s: not a directory", v.recv)
		}
	}
	if v.exec {
		if !explicit["max-sessions"] {
			v.maxSessions = 1
		}
		if !explicit["session-timeout"] {
			v.sessionTimeout = 60 * time.Second
		}
		if sweep, err := execsvc.SweepArgv(v.execArgv); err != nil {
			return usage("--exec: %v", err)
		} else if sweep != nil && v.maxSessions != 1 {
			return usage("--exec as its own user (sudo ... exec-guard) serves one session at a time (each session's end kills every process of that user): --max-sessions 1")
		}
	}
	if v.agent == "" {
		v.agent = defaultAgent(v.server, v.useTLS, v.tlsCert != "")
	}
	if v.showAddress {
		a, err := upcli.StoredAddress(v.agent, svc)
		if v.newAddress && err == nil {
			a, err = upcli.NewAddress(v.agent, svc)
			fmt.Fprintf(os.Stderr, "New address of %s/%s stored; the old one stops working once nothing serves it: restart the nfltr up (or nfltr serve) serving it now\n", v.agent, svc)
		}
		if err != nil {
			return usage("%v", err)
		}
		if v.addressFile != "" {
			if err := upcli.WriteAddressFile(v.addressFile, a); err != nil {
				return usage("--address-file: %v", err)
			}
			return nil, 0
		}
		fmt.Println(a)
		return nil, 0
	}
	if v.newAddress {
		if err := os.Remove(upcli.AddressPath(v.agent, svc)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return usage("%v", err)
		}
	}
	if (v.tlsCert == "") != (v.tlsKey == "") {
		return usage("--tls-cert and --tls-key go together")
	}
	if err := cliutil.UseTokenFile(v.tokenFile); err != nil { // nfltr up's services present it
		return usage("--token-file: %v", err)
	}
	if v.tlsCert != "" { // nfltr up's agent reads its client certificate from there
		_ = os.Setenv("NFLTR_TLS_CERT_FILE", v.tlsCert)
		_ = os.Setenv("NFLTR_TLS_KEY_FILE", v.tlsKey)
	}
	_ = os.Setenv("RPC_TLS", strconv.FormatBool(v.useTLS))
	fr := &front{max: v.maxSessions, timeout: v.sessionTimeout, once: v.once, done: done}
	target := v.forward
	switch {
	case v.ssh:
		name, err := orgName(v.agent, explicit["agent"])
		if err != nil {
			return usage("%v", err)
		}
		v.agent = name
		srv, keys, err := startSSHD(v.authorizedKeys, svc)
		if err != nil {
			return usage("%v", err)
		}
		fr.serveConn = srv.ServeConn
		fmt.Fprintln(os.Stderr, sshLoginNext(name, svc, keys))
	case v.exec: // execsvc serves the queue (below)
	case v.recv != "":
		// --once is one transfer, however many sessions it runs on.
		var first func()
		if fr.once {
			first, fr.once = done, false
		}
		rs := newRecvService(v.recv, first, &connectcli.Events{W: os.Stderr, Format: connectcli.FormatJSON}, v.inboxLog)
		if v.stopped != nil {
			context.AfterFunc(ctx, func() {
				if why := v.stopped(context.Cause(ctx)); why != "" {
					rs.Stop(why)
				}
			})
		}
		fr.serveConn = rs.Session
	case v.perf:
		target = "perf"
	case target == "": // stdio: one session
		fr.once, fr.max, fr.serveConn = true, 1, v.stdio
	}
	if !agentNameRe.MatchString(v.agent) {
		return usage("agent name %q: lowercase letters, digits and dashes (--agent)", v.agent)
	}
	var queue *agent.SessionQueue
	entry := map[string]any{"tcp": 0, "forward": target}
	if v.exec {
		queue = agent.NewSessionQueue(0)
		context.AfterFunc(ctx, func() { _ = queue.Close() })
		sweep, _ := execsvc.SweepArgv(v.execArgv) // checked above
		x := execsvc.Service{Argv: v.execArgv, Max: v.maxSessions, Timeout: v.sessionTimeout, Sweep: sweep}
		if v.once {
			x.Once = done
		}
		go func() { _ = x.Serve(queue) }()
		delete(entry, "forward") // the queue is the target (below)
	} else if fr.serveConn != nil || fr.limited() {
		queue = fr.start(ctx, target)
		delete(entry, "forward") // the queue is the target (below)
	}
	if v.perf {
		entry = map[string]any{"tcp": "perf"}
	}
	if v.udp {
		entry = map[string]any{"udp": 0, "forward": target}
		if v.perf {
			entry = map[string]any{"udp": "perf"}
		}
	}
	if v.e2ee || v.publish != "" || v.ssh {
		entry["e2ee"] = true
	}
	if v.ssh {
		// The agent tells the SSH server who called, from the certificate
		// its TLS admitted, ahead of every session's bytes (sshd.OrgLogin
		// reads it: without it the server serves nothing).
		entry["identity"] = string(agent.IdentityProxyV2)
	}
	if v.publish != "" {
		entry["publish"] = v.publish
	}
	if v.address {
		entry["address"] = true
	}
	if v.relayCap != "" {
		entry["relay_cap"] = v.relayCap
	}
	if v.browserDirect {
		entry["browser_direct"] = true
	}
	if v.browserSTUN != "" {
		entry["browser_stun"] = v.browserSTUN
	}
	if v.direct != "" {
		m, err := transportcli.ParseDirect(v.direct)
		if err != nil {
			return usage("--direct: %v", err)
		}
		entry["direct"] = m != agent.DirectOff
	}
	doc := map[string]any{"agent": v.agent, "services": map[string]any{svc: entry}}
	if v.status != "" {
		doc["status"] = v.status
	}
	data, err := yaml.Marshal(doc)
	if err != nil {
		return usage("%v", err)
	}
	common := upcli.Common{Server: v.server}
	if queue != nil {
		common.Queues = map[string]*agent.SessionQueue{svc: queue}
	}
	f, err := upcli.Parse(data, "nfltr serve", common)
	if err != nil {
		return usage("%v", err)
	}
	for i := range f.Services {
		f.Services[i].AddressFile = v.addressFile
	}
	return f, -1
}

// defaultAgent is the agent with no --agent: the name nfltr config set
// gave, else this machine's name in its account (its certificate for the
// relay), so clients reach <machine>.<machine>/<service>, else one derived
// from the hostname (pubcheck 2026-11-18: a container's hostname was the
// default, which no client knows).
func defaultAgent(server string, useTLS, ownCert bool) string {
	if strings.TrimSpace(cliconfig.LoadConfig().Name) == "" {
		if mc := machinecli.For(server, useTLS, ownCert); mc != nil && agentNameRe.MatchString(mc.Name()) {
			return mc.Name()
		}
	}
	return strings.ToLower(cliutil.DefaultAgentID())
}

// orgName is the agent of --ssh: this machine's name in its organisation,
// the name its host certificate carries (an explicit other --agent is
// refused; a machine not enrolled is refused: nothing falls back to a
// generated host key).
func orgName(agent string, explicit bool) (string, error) {
	m, err := transportcli.OrgMachine()
	if err != nil {
		return "", fmt.Errorf("--ssh: %w", err)
	}
	leaf, _ := m.Current()
	if explicit && agent != leaf.Subject.CommonName {
		return "", fmt.Errorf("this machine is %q in its organisation; its --ssh agent is that name, not %q", leaf.Subject.CommonName, agent)
	}
	return leaf.Subject.CommonName, nil
}

// startSSHD makes the embedded SSH server of service; it serves the
// connections given to its ServeConn (no port), each starting with the
// agent's hand-off of its caller (identity: proxy-v2). A caller gets the
// shell by an access rule naming it, this machine and service themselves
// (orgmachine CheckShell: never a rule for every service or machine), or
// by a key of authorizedKeys; keys reports whether that file holds one
// now.
func startSSHD(authorizedKeys, service string) (srv *sshd.Server, keys bool, err error) {
	if authorizedKeys == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, false, err
		}
		authorizedKeys = filepath.Join(home, ".ssh", "authorized_keys")
	}
	m, err := transportcli.OrgMachine()
	if err != nil {
		return nil, false, err
	}
	login := orgLogin(m, service)
	if leaf, _ := m.Current(); leaf != nil {
		machine := leaf.Subject.CommonName
		login.Denied = func(c sshd.Caller) string { return sshDenied(c, machine, service) }
	}
	srv, err = sshd.New(sshd.Config{AuthorizedKeysFile: authorizedKeys, OrgLogin: login, HostSigner: m.HostSigner, Shell: cliutil.EnvOrDefault("NFLTR_SHELL", ""), Logger: slog.Default()})
	if err != nil {
		return nil, false, fmt.Errorf("embedded SSH server: %w", err)
	}
	fi, err := os.Stat(authorizedKeys)
	return srv, err == nil && fi.Size() > 0, nil
}

// shellRules is the organisation machine's check of a login with no SSH
// key (orgmachine.Machine).
type shellRules interface {
	CheckShell(client orgid.Checked, service string, now time.Time) (time.Time, error)
	Changed() <-chan struct{}
}

// orgLogin is the SSH server's login by m's rules for service.
func orgLogin(m shellRules, service string) *sshd.OrgLogin {
	return &sshd.OrgLogin{Service: service, Changed: m.Changed, Check: func(c sshd.Caller, now time.Time) (time.Time, error) {
		return m.CheckShell(orgid.Checked{Name: c.Machine, Person: c.Person, Groups: c.Groups}, service, now)
	}}
}

// sshDenied is what the SSH server of machine's service tells c, which got
// no shell: nfltr ssh's own words, for a plain ssh (nfltr ssh add).
func sshDenied(c sshd.Caller, machine, service string) string {
	if c.Foreign {
		return sshDeniedCross(machine, service)
	}
	return sshNoShell(c.Machine, machine, service)
}

// sshLoginNext is --ssh's line at its start: who gets a shell on machine's
// service, and the command that lets a machine in.
func sshLoginNext(machine, service string, keys bool) string {
	s := fmt.Sprintf("ssh: a shell on %s/%s, as the user running this command, for a machine a rule names for it: on the organisation root's machine, nfltr access allow <client> %s/%s (a rule for every service, as all all/*, gives no shell)", machine, service, machine, service)
	if keys {
		return s + "; and for the keys in authorized_keys"
	}
	return s + "; no key in authorized_keys, so nobody else"
}

// stdio is the stdio mode's session: the connection's bytes to stdout,
// stdin's to the connection (stdin's end is a half close). A session that
// did not end cleanly is kept for the command's exit status (sessionCut):
// stdout then holds a part of what the client sent.
func (v *serveFlags) stdio(c net.Conn) { v.stdioSession(c, os.Stdin, os.Stdout) }

// stdioSession is stdio on in and out.
func (v *serveFlags) stdioSession(c net.Conn, in io.Reader, out io.Writer) {
	if err := pump(c, in, out); err != nil {
		v.sessionCut.CompareAndSwap(nil, &err)
	}
}

// serveRunOptions is nfltr up's run of serve's one service, with up's
// drain: at the stop (a one-shot's session ended, Ctrl+C) the sessions'
// tails reach the relay before the agent's streams close, as nfltr-pipe
// listen's do (TestServeDrainsAsUpDoes).
func serveRunOptions(v *serveFlags) upcli.RunOptions {
	return upcli.RunOptions{ExitWithParent: v.exitWithParent, Replace: v.replace, Drain: upcli.DefaultDrain}
}

// pump copies in to c and c to out until both directions end; in's end
// half closes c, c's end half closes out (stdout is closed). It returns
// nil when both ended so.
//
// A direction that fails is never passed on as that clean end, which
// would have whoever is behind it take a part for the whole (a restore, a
// body read until the stream's end): when c's read fails (the session was
// cut: a reset, a relay that ended the stream short, --session-timeout)
// or out takes no more, a TCP out is reset, stdout is left open (the
// command's exit status tells its reader) and c is reset; when in's read
// fails (a target's reset) c is reset, so the client reads a failure too.
// pump then returns the failure, without waiting for an in it cannot end
// (stdin).
func pump(c net.Conn, in io.Reader, out io.Writer) error {
	done := make(chan error, 1)
	go func() {
		rerr, werr := copyEnds(c, in)
		switch {
		case rerr != nil:
			resetConn(c)
		case werr == nil:
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
		done <- rerr
	}()
	rerr, werr := copyEnds(out, c)
	if err := cmp.Or(rerr, werr); err != nil {
		t, isConn := out.(net.Conn)
		if isConn {
			resetConn(t) // also ends in's copy when in is out's conn
		}
		resetConn(c)
		if isConn {
			<-done
		}
		return fmt.Errorf("the session was cut before its end: %w", err)
	}
	if wc, ok := out.(interface{ CloseWrite() error }); ok {
		_ = wc.CloseWrite()
	} else if f, ok := out.(*os.File); ok {
		_ = f.Close()
	}
	if err := <-done; err != nil {
		return fmt.Errorf("reading what the session sends: %w", err)
	}
	return nil
}

// copyEnds copies src to dst until src ends and says which side failed:
// rerr is src's read error (nil at its clean end, io.EOF), werr dst's
// write error. io.Copy gives one error for both.
func copyEnds(dst io.Writer, src io.Reader) (rerr, werr error) {
	r := &readEnd{Reader: src}
	if _, err := io.Copy(dst, r); err != nil && r.err == nil {
		werr = err
	}
	return r.err, werr
}

// readEnd keeps its reader's failure (never io.EOF).
type readEnd struct {
	io.Reader
	err error
}

func (r *readEnd) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

// resetConn ends c as failed: its Reset (the agent's session: the client
// reads a reset), an RST on a TCP conn, else a close.
func resetConn(c net.Conn) {
	switch v := c.(type) {
	case interface{ Reset() error }:
		_ = v.Reset()
		return
	case *net.TCPConn:
		_ = v.SetLinger(0)
	}
	_ = c.Close()
}
