// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/catproto"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/democlock"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	relayagent "github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
)

const pipeUsage = `nfltr pipe — one session to a remote service on stdin/stdout

Usage:
  nfltr pipe <target> [flags]

` + svcname.Help + `
A group's service: the relay picks one instance per session; the client
checks the certificate holds the group and the session's TLS names the
service; a refused instance is excluded and another tried until
--open-timeout.

Or:
  --address-file <file>        a capability address nf1... (nfltr serve
                               --address prints it), read from a file only
                               you can read: an address is a secret, so it
                               is refused on the command line, which every
                               user of the machine sees. No account or API
                               key needed; the session opens at the relay
                               the address names (a --server or saved
                               relay naming another is exit 1), always end
                               to end encrypted: the service's key is
                               pinned by the address and the service checks
                               the address's secret. Keep it secret: it
                               admits whoever holds it.
A served port has a service name (nfltr serve ssh --forward
localhost:22): there is no port addressing.

stdin and stdout are the session's bytes, binary and unbuffered. stdin's
end is a half close: the remote reads EOF and its answer still arrives.
The remote's half close closes stdout; pipe exits once both directions
are done. stderr is JSON lines, one event per line (on a terminal, as
through ssh's ProxyCommand, only errors, as text: nfltr: <code>: <message>,
and an upload nothing confirmed, below):

  {"event":"open","target":"home/db","session":"s-7f3a91c2","e2ee":false,"path":"relayed","time":"..."}
  {"event":"close","session":"s-7f3a91c2","reason":"closed","message":"sent, not confirmed by the far end","bytes_in":5120,"bytes_out":812,"time":"..."}
  {"event":"error","code":"not_found","message":"...","time":"..."}

close's reason: closed (both directions ended, or the local side went
away), signal (SIGINT, SIGTERM, or SIGHUP, which ssh sends its
ProxyCommand as it exits), parent_gone, or the error code that cut it.
A signal or parent_gone resets the session at once: it never waits for
the remote's end.
A closed session that sent its whole input says in close's message what is
known of it. "sent, not confirmed by the far end": the session ended cleanly as
far as the relay says, and nothing inside the end-to-end encryption
confirmed that the far end has them; a relay that dropped them could say
the same. A terminal shows this line too (nfltr: sent, not confirmed by
the far end). The exit status is still 0: have the service answer what it
received when a part must never pass for the whole. "delivered, confirmed
by the far end": the far end itself said so inside the end-to-end
encryption, as a serve --exec command's exit status 0 does, an
organisation's session, or an nf1... session that takes direct paths.
On those two kinds of session exit 0 means the far program read the
input's end. When that confirmation does not come (the relay dropped it,
or dropped the input's last bytes: nothing tells the two apart) the
session ends with the error reset, "not confirmed: the far side may have
everything", and a non-zero exit.
While an nf1... address served with no account waits for its direct path
(up to 55 s), a waiting event says so (on a terminal too).

On a machine enrolled in an organisation (nfltr join) every session
is end to end encrypted in organisation mode: TLS with the organisation's
machine the target names, checked through the organisation's root, name
and CRL, so the relay carries only ciphertext ("e2ee": true). --plain
opens one plain session on purpose, to a service that is not in
organisation mode. A machine that is not enrolled opens plain sessions:
"e2ee": false means the relay can read the session's bytes (TLS runs only
to the relay) unless the application uses its own TLS. An enrolment that
exists but cannot be read refuses the session (exit 2), never plain.

Exit status (also the error event's code):
  0              session ended, both directions closed (close's message
                 says whether the far end confirmed what was sent)
  1 usage        bad flags, target or config
  2 auth         no key, key refused, or key revoked during the session
  3 not_found    agent offline (or unknown) for the whole --open-timeout,
                 an nf1 address no service holds (at once), service not
                 declared, or no instance of a group's service online
  4 refused      the agent or the relay refused the session (the target
                 refused the connection, an E2EE policy or service mode)
  5 unreachable  relay not reachable within --open-timeout, or the agent
                 could not reach its target (timeout, no route); a path
                 lost before the agent answered is asked again until then
  6 reset        session reset after it opened (the relay lost); reason
                 "drain_deadline": a leaving relay's drain deadline cut it;
                 "session_forgotten": the serving machine no longer holds
                 it (its nfltr restarted): run the command again;
                 "holder_gone": the relay says that the process serving
                 it stopped or restarted: run the command again
  7 e2ee_pin_mismatch  the agent's certificate is not the organisation's
                 machine the target names (a machine enrols under its
                 name in the account: <machine>/<service>), end-to-end TLS
                 failed, or the service is not in organisation mode
                 (--plain reaches it); for nf1..., the server's key is
                 not the one the address pins
  8 parent_gone  --exit-with-parent saw the parent exit
  9 balance_exhausted  the account's prepaid balance is exhausted (not a
                 bad key): top up on the dashboard, then open again
 10 e2ee_client_refused  the service refused this machine's certificate:
                 its access rules do not let it use the service, revoked
                 or expired (nfltr access list; ask with nfltr access
                 request MACHINE/SERVICE --for 1h --reason WHY); for
                 nf1..., the service refused the address's secret
 11 remote_failed  the command of a serve --exec service exited non-zero,
                 was killed, hit its --session-timeout or was refused
                 past its --max-sessions (reason max_sessions; "exit_status" in
                 the error event); its stdout arrived before
 12 direct_required  nf1... served with no account: no direct path
                 formed (or the one it had was lost), and its relay
                 carries no bulk for such an address; open it with
                 --direct, or the serving machine serves it with an
                 account (nfltr login)

This machine's certificate (nfltr login) is the credential;
--tls-cert/--tls-key authenticate with a client certificate the relay's
mTLS identity provider accepts instead.

Examples:
  nfltr pipe home/db < query.bin > answer.bin
  nfltr pipe home/vault < req.bin > resp.bin     (enrolled: end to end)
  nfltr pipe home/web --plain < req.bin > resp.bin
  nfltr pipe --address-file ~/inbox.addr < req.bin > resp.bin   (nf1..., no account needed)
  ssh -o ProxyCommand="nfltr pipe --plain box1/ssh" user@box1
  ssh -o ProxyCommand="nfltr pipe --address-file ~/box.addr" user@box   (nf1...: no --plain)

stdout carries only the session's bytes in every mode (events go to
stderr), so ssh's ProxyCommand needs no flag for it; --plain is about who
can read the session, and an nf1... address is always end to end.

Flags:
`

// SessionOptions is one session to run on a local side.
type SessionOptions struct {
	// Config is the relay, credential and organisation identity the
	// session's Dialer runs with (Events is the caller's: newDialer).
	Config nfnet.Config
	Target transportcli.Dest
	Dial   nfnet.DialOptions
	// E2EE: organisation mode (Config.Org or LoadOrg, not Dial.Plain) or a capability
	// address (always).
	E2EE        bool
	OpenTimeout time.Duration
	// directOff: the user gave --direct=off (an error's hint names it only
	// then).
	directOff      bool
	ExitWithParent bool
	Events         *Events
	relay          string // the relay's address (http), for perf's shared-relay check
	// names resolves Target's name (nil: an nf1 address).
	names           *transportcli.Names
	link            bool      // cp --link: the answer carries a link
	code            bool      // cp --code: it carries a share code
	once, plainLink bool      // cp --link's --once and --address
	stdout          io.Writer // where cp prints it
	// check, when set, decides on the session once it is open and before
	// any byte passes: its error ends it (e2ee_pin_mismatch). explain
	// adds to an error's message what its caller knows of the target.
	check   func(nfnet.Info) error
	explain func(code, message string) string
}

// org is the session's organisation identity once it is open (nil:
// plain): Config.Org, or Config.LoadOrg's, read by then.
func (o SessionOptions) org() *orgid.Identity {
	if o.Config.LoadOrg == nil {
		return o.Config.Org
	}
	org, _ := o.Config.LoadOrg()
	return org
}

// target is the session's target as the user wrote it (an nf1 address
// redacted). allow:wrapper
func (o SessionOptions) target() string { return o.Target.String() }

// newDialer is o's Dialer, whose path events go to onPath.
func (o SessionOptions) newDialer(onPath func(nfnet.Event)) (*nfnet.Dialer, error) {
	cfg := o.Config
	cfg.Events = func(e nfnet.Event) {
		if e.Kind == "path" {
			onPath(e)
		}
	}
	return nfnet.NewDialer(cfg)
}

// PipeCmd implements `nfltr pipe`.
func PipeCmd(args []string) int {
	ev := &Events{W: os.Stderr, Format: StderrFormat(os.Stderr)}
	o, code := parsePipe(args, ev)
	if code >= 0 {
		return code
	}
	return runPipe(o)
}

// runPipe runs o's session on stdin and stdout.
func runPipe(o SessionOptions) int {
	// SIGHUP is how ssh ends its ProxyCommand, and a write to a stdout ssh
	// closed is an error, not SIGPIPE's death: the session still logs its
	// close.
	signal.Ignore(syscall.SIGPIPE)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	return RunSession(ctx, o, os.Stdin, os.Stdout, func() { _ = os.Stdout.Close() })
}

// Saved is how a saved ssh entry (nfltr ssh add) runs its sessions: pipe's
// options from Args, and the entry's own say on each session.
type Saved struct {
	Args []string
	// Check decides on the open session before any byte passes.
	Check func(nfnet.Info) error
	// Explain is an error's message with what the entry knows (nil: as it is).
	Explain func(code, message string) string
}

// options are pipe's options for s. Its errors are text, whatever stderr
// is: ssh, scp, rsync or an editor passes them on to a person.
func (s Saved) options() (SessionOptions, int) {
	o, code := parsePipe(s.Args, &Events{W: os.Stderr, Format: FormatSSH})
	o.check, o.explain = s.Check, s.Explain
	return o, code
}

// Proxy is ssh's ProxyCommand for s: PipeCmd on stdin and stdout.
func (s Saved) Proxy() int {
	o, code := s.options()
	if code >= 0 {
		return code
	}
	return runPipe(o)
}

// Probe opens one session of s, asks Check, and ends it with no byte
// sent: the exit status Proxy would end with before SSH starts, its error
// reported the same way.
func (s Saved) Probe() int {
	o, code := s.options()
	if code >= 0 {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	d, err := o.newDialer(func(nfnet.Event) {})
	if err != nil {
		return o.fail(errorEvent("", err, nfnet.CodeUsage))
	}
	defer d.Close() //nolint:errcheck
	c, err := openSession(ctx, d, o)
	if err != nil {
		return o.fail(o.errorEvent(err, nfnet.CodeUnreachable))
	}
	defer c.Reset() //nolint:errcheck
	if err := o.checked(c); err != nil {
		return o.fail(o.errorEvent(err, nfnet.CodeE2EEPinMismatch))
	}
	return 0
}

// checked is check's word on the open session c (nil: none asked).
func (o SessionOptions) checked(c *nfnet.Conn) error {
	if o.check == nil {
		return nil
	}
	if err := o.check(c.Info()); err != nil {
		return &nfnet.Error{Code: nfnet.CodeE2EEPinMismatch, Message: err.Error(), Err: err}
	}
	return nil
}

// fail reports ev as o's end and returns its exit status.
func (o SessionOptions) fail(ev Event) int {
	ev.Target = o.target()
	if o.explain != nil {
		ev.Message = o.explain(ev.Code, ev.Message)
	}
	o.Events.Emit(ev)
	return ExitCodes[ev.Code]
}

// PipeFlagSet is a flag set holding pipe's flags (ssh takes them
// and hands them to the pipe ssh runs).
func PipeFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	sf := addSessionFlags(fs)
	sf.addClientCert(fs)
	fs.Bool("exit-with-parent", false, "end the session and exit 8 when the process that started pipe exits")
	return fs
}

// PipeRefusal is the exit status nfltr pipe with args would end with
// before it opens a session, its error reported on stderr as pipe's: bad
// flags, no credential, or a target that does not resolve (another
// organisation's, with no grant held). -1: it would open the session.
func PipeRefusal(args []string) int {
	ev := &Events{W: os.Stderr, Format: StderrFormat(os.Stderr)}
	o, code := parsePipe(args, ev)
	if code >= 0 {
		return code
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.OpenTimeout)
	defer cancel()
	if _, err := o.resolve(ctx); err != nil {
		e := o.errorEvent(err, nfnet.CodeUnreachable)
		ev.Emit(e)
		return ExitCodes[e.Code]
	}
	return -1
}

// parsePipe returns the options, or an exit code >= 0 after reporting why
// there are none.
func parsePipe(args []string, ev *Events) (SessionOptions, int) {
	fs := flag.NewFlagSet("nfltr pipe", flag.ContinueOnError)
	sf := addSessionFlags(fs)
	sf.addClientCert(fs)
	exitWithParent := fs.Bool("exit-with-parent", false, "end the session and exit 8 when the process that started pipe exits")
	udp := fs.Bool("udp", false, "refused: stdio has no datagram boundaries (nfltr forward --udp)")
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, pipeUsage)
		fs.PrintDefaults()
	}
	target, err := cliutil.ParseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return SessionOptions{}, 0
		}
		return usageError(ev, err)
	}
	if *udp {
		return usageError(ev, errors.New("--udp: stdio has no datagram boundaries; a udp service is reached with nfltr forward --udp <target> --listen udp:127.0.0.1:<port>"))
	}
	o, code := sf.options(target, ev)
	o.ExitWithParent = *exitWithParent
	return o, code
}

// sessionFlags are the flags of a command that opens sessions to one
// target (pipe, forward, perf): the relay, the credential, organisation
// mode, direct.
type sessionFlags struct {
	server, pinCert *string
	tlsCert, tlsKey *string // nil: no client certificate flags
	tokenFile       *string // --token-file (with the client certificate flags)
	useTLS, plain   *bool
	openTimeout     *time.Duration
	direct          relayagent.DirectMode
	directSet       bool
	addressFile     *string
	org             *string       // --org: the target's organisation, another than this machine's
	fs              *flag.FlagSet // to tell a given --open-timeout from its default
	// stdin is what --address-file - reads; nil: the command's stdin is
	// its session (pipe), so - is refused.
	stdin io.Reader
}

func addSessionFlags(fs *flag.FlagSet) *sessionFlags {
	f := &sessionFlags{
		server:      cliutil.ServerFlag(fs, "relay `address` (host:port)"),
		useTLS:      fs.Bool("tls", cliutil.EnvOrBool("RPC_TLS", true), "use TLS for the relay connection"),
		pinCert:     fs.String("cert-sha256", "", "accept only the relay certificate with this SHA-256 `fingerprint`; without it a pin saved by nfltr login --relay --cert-sha256 applies"),
		plain:       fs.Bool("plain", false, "open this session plain on purpose (the relay can read it), to a service that is not in organisation mode; without it an enrolled machine's session is end to end encrypted in organisation mode"),
		openTimeout: fs.Duration("open-timeout", 10*time.Second, "give up opening the session after this `duration`; an offline agent is waited for until then (exit 3, else 5); an nf1 address defaults to 60s unless --direct=off, the direct-path bound of an address served with no account (exit 12 at 55s)"),
	}
	f.fs = fs
	f.org = fs.String("org", "", transportcli.OrgUsage)
	fs.Var(transportcli.DirectFlag{M: &f.direct, Was: &f.directSet}, "direct", transportcli.DirectUsage)
	f.addressFile = fs.String("address-file", "", "read the target, an nf1... address, from this `file` (mode 0600 on Unix), or from stdin with - (not pipe's: its stdin is the session); an address is a secret, refused on the command line")
	return f
}

// addClientCert adds --tls-cert/--tls-key: a client certificate the
// relay's mTLS identity provider authenticates (instead of a machine certificate).
func (f *sessionFlags) addClientCert(fs *flag.FlagSet) {
	f.tlsCert = fs.String("tls-cert", cliutil.EnvOrDefault("NFLTR_TLS_CERT_FILE", ""), "client certificate `file` the relay's mTLS identity provider authenticates (with --tls-key), instead of this machine's certificate")
	f.tlsKey = fs.String("tls-key", cliutil.EnvOrDefault("NFLTR_TLS_KEY_FILE", ""), "client key `file` for --tls-cert")
	f.tokenFile = fs.String("token-file", "", cliutil.TokenFileUsage)
}

func usageError(ev *Events, err error) (SessionOptions, int) {
	ev.Emit(errorEvent("", err, nfnet.CodeUsage))
	return SessionOptions{}, int(nfnet.CodeUsage)
}

// errWantTarget: a cat verb takes one target.
var errWantTarget = errors.New("want one target: " + svcname.Form + " (" + svcname.Where + "), or --address-file <file> holding an nf1... address")

// errAddressOnArgv: an nf1 address is a secret (holding it is being
// allowed in), and a command line is readable by every user of the
// machine.
var errAddressOnArgv = errors.New("an nf1 address is a secret, and a command line is visible to every user of this machine (ps, /proc/<pid>/cmdline): put it in a file only you can read (chmod 600) and give --address-file <file>, or pipe it in with --address-file - (forward, cp, perf)")

// target is the one target: --address-file's address, else the one
// positional argument, which is never an address.
func (f *sessionFlags) target(args []string) (transportcli.Dest, error) {
	if *f.addressFile == "" {
		if len(args) != 1 {
			return transportcli.Dest{}, errWantTarget
		}
		d, err := transportcli.ParseDest(args[0])
		if err == nil && d.IsAddress() {
			return transportcli.Dest{}, errAddressOnArgv
		}
		return d, err
	}
	if len(args) != 0 {
		return transportcli.Dest{}, errors.New("--address-file names the target: give no other")
	}
	if *f.addressFile == "-" && f.stdin == nil {
		return transportcli.Dest{}, errors.New("--address-file -: stdin is this command's session; give a file only you can read")
	}
	s, err := cliutil.ReadSecretArg(*f.addressFile, "nf1 address", f.stdin)
	if err != nil {
		return transportcli.Dest{}, fmt.Errorf("--address-file: %w", err)
	}
	d, err := transportcli.ParseDest(s)
	if err == nil && !d.IsAddress() {
		err = errors.New("want an nf1... address")
	}
	if err != nil {
		return transportcli.Dest{}, fmt.Errorf("--address-file: %w", err)
	}
	return d, nil
}

// options are the session options of the parsed flags and target (a dial
// name, or an address only from --address-file), or an exit code >= 0 after reporting why
// there are none.
func (f *sessionFlags) options(target []string, ev *Events) (SessionOptions, int) {
	t, err := f.target(target)
	if err == nil {
		t, err = t.InOrg(*f.org)
	}
	if err != nil {
		return usageError(ev, err)
	}
	pinCert := *f.pinCert
	if pinCert != "" {
		if pinCert, err = relaytrust.ParsePin(pinCert); err != nil {
			return usageError(ev, fmt.Errorf("--cert-sha256: %w", err))
		}
	}
	if t.IsAddress() {
		return f.nf1Options(*t.Fixed, pinCert, ev)
	}
	// The identity is read beside the open (nfnet Config.LoadOrg): its
	// mode is the enrolment's, decided here.
	loadOrg, err := transportcli.ClientOrgLoader(*f.plain)
	if err != nil {
		ev.Emit(errorEvent("", err, nfnet.CodeAuth))
		return SessionOptions{}, int(nfnet.CodeAuth)
	}
	org := loadOrg != nil
	if t.Org != "" && !org {
		return usageError(ev, transportcli.ErrOrgNeedsOrg)
	}
	direct, err := transportcli.ResolveDirect(f.directSet, f.direct, org)
	if err != nil {
		return usageError(ev, err)
	}
	if direct != relayagent.DirectOff && !org {
		return usageError(ev, transportcli.ErrDirectNeedsOrg)
	}
	if f.tokenFile != nil {
		if err := cliutil.UseTokenFile(*f.tokenFile); err != nil {
			return usageError(ev, fmt.Errorf("--token-file: %w", err))
		}
	}
	var clientCert *tls.Certificate
	if f.tlsCert != nil && *f.tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(*f.tlsCert, *f.tlsKey)
		if err != nil {
			return usageError(ev, fmt.Errorf("--tls-cert: %w", err))
		}
		clientCert = &cert
	}
	relay := strings.TrimSpace(*f.server)
	machine := machinecli.For(relay, *f.useTLS, false)
	if clientCert == nil && machine == nil && cliutil.TokenFile() == "" {
		ev.Emit(Event{Event: "error", Code: nfnet.CodeAuth.String(), Message: "no credential for the relay: enrol this machine (" + machinecli.FirstFix() + "), give a client certificate (--tls-cert), or an identity provider's token (--token-file)"})
		return SessionOptions{}, int(nfnet.CodeAuth)
	}
	cfg := transportcli.DialConfig(relay, *f.useTLS, pinCert, clientCert, nil)
	cfg.LoadOrg = loadOrg
	names := transportcli.NewNames(relay, *f.useTLS, pinCert, clientCert, org)
	if org && (t.Org != "" || transportcli.AsksCustomers()) {
		// The identity holds the grants of other organisations: --org's
		// open needs one, and a name only such a grant names is refused
		// with it, so it is read before the open.
		id, err := loadOrg()
		if err != nil {
			ev.Emit(errorEvent("", err, nfnet.CodeAuth))
			return SessionOptions{}, int(nfnet.CodeAuth)
		}
		cfg.Org, cfg.LoadOrg = id, nil
		names.HoldCross(id)
	}
	return SessionOptions{
		Config:      cfg,
		Target:      t,
		Dial:        nfnet.DialOptions{Direct: direct},
		E2EE:        org,
		OpenTimeout: *f.openTimeout,
		Events:      ev,
		relay:       relay,
		names:       names,
	}, -1
}

// nf1Options are the session options of a capability address: no account
// (no key, certificate or organisation), the address's relay only (a
// --server or saved relay that names another is a usage error, never a
// silent choice; the hosted default is no choice), always end to end.
func (f *sessionFlags) nf1Options(t nfnet.Target, pinCert string, ev *Events) (SessionOptions, int) {
	a := t.Address
	if *f.plain {
		return usageError(ev, errors.New("--plain: an nf1 address is always end to end encrypted; drop --plain: stdout carries only the session's bytes without it (events go to stderr), as ssh's ProxyCommand wants: ProxyCommand nfltr pipe --address-file <file>"))
	}
	if relay := strings.TrimSpace(*f.server); *f.server != cliconfig.DefaultRelay() && !transportcli.SameRelay(a, relay) {
		return usageError(ev, fmt.Errorf("the address is served at relay %s, but --server (or the saved relay) names %s: drop --server, or use the address at its relay", a.Relay, relay))
	}
	if err := cliutil.RefusePlaintext(a.Relay, *f.useTLS); err != nil {
		return usageError(ev, err)
	}
	// Direct paths unless --direct=off: the agent
	// learns this machine's addresses;
	// org_direct is the organisation's.
	o := nfnet.DialOptions{Direct: transportcli.AddressDirect(f.directSet, f.direct)}
	cfg := transportcli.AddressDialConfig(a.Relay, *f.useTLS, pinCert) // no account: the address carries its own trust
	return SessionOptions{Config: cfg, Target: transportcli.Dest{Fixed: &t}, Dial: o, E2EE: true, OpenTimeout: f.nf1OpenTimeout(t, o), Events: ev, relay: a.Relay,
		directOff: f.directSet && f.direct == relayagent.DirectOff}, -1
}

// DefaultOpenTimeout is a session's open bound when none is given: 10 s,
// and 60 s for an nf1 address with direct paths (the default): an address served
// with no account opens only on its direct path, which the SDK waits for
// up to its own bound (55 s, then direct_required, exit 12); 10 s would end
// it first as unreachable (exit 5).
func DefaultOpenTimeout(address bool, d relayagent.DirectMode) time.Duration {
	if address && d != relayagent.DirectOff {
		return 60 * time.Second
	}
	return 10 * time.Second
}

// nf1OpenTimeout is --open-timeout when given, else DefaultOpenTimeout.
func (f *sessionFlags) nf1OpenTimeout(t nfnet.Target, o nfnet.DialOptions) time.Duration {
	given := false
	f.fs.Visit(func(fl *flag.Flag) { given = given || fl.Name == "open-timeout" })
	if given {
		return *f.openTimeout
	}
	return DefaultOpenTimeout(t.Kind == nfnet.AddressTarget, o.Direct)
}

// RunSession opens o's session and runs it on in/out (closeOut is out's
// half close) until both directions end, ctx ends, or (ExitWithParent)
// the parent exits. It returns the exit status (ExitCodes) after its
// events.
func RunSession(ctx context.Context, o SessionOptions, in io.Reader, out io.Writer, closeOut func()) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var parentGone atomic.Bool
	if o.ExitWithParent {
		WatchParent(ctx, func() {
			parentGone.Store(true)
			cancel()
		})
	}
	fail := o.fail
	parentGoneEv := Event{Event: "error", Code: CodeParentGone, Message: "the parent process exited"}
	var opened atomic.Bool
	wait := o.directWait(time.Now())
	d, err := o.newDialer(func(e nfnet.Event) {
		o.Events.Emit(pathEvent(o.target(), e))
		if !opened.Load() {
			wait(e)
		}
	})
	if err != nil {
		return fail(errorEvent("", err, nfnet.CodeUsage))
	}
	defer d.Close() //nolint:errcheck
	s, err := openSession(ctx, d, o)
	if parentGone.Load() {
		if s != nil {
			_ = s.Close()
		}
		return fail(parentGoneEv)
	}
	if err != nil && ctx.Err() != nil {
		return 0 // stopped by a signal while opening
	}
	if err != nil {
		return fail(o.errorEvent(err, nfnet.CodeUnreachable))
	}
	if err := o.checked(s); err != nil { // no byte passed either way
		_ = s.Reset()
		return fail(o.errorEvent(err, nfnet.CodeE2EEPinMismatch))
	}
	opened.Store(true)
	defer transportcli.FollowOrg(ctx, o.org())()
	id := s.Info().Session
	o.Events.Emit(Event{Event: "open", Target: o.target(), Session: id, Path: s.Info().Path, E2EE: new(o.E2EE)})
	// A stop (signal, parent gone) resets the session: Close would wait
	// for the peer (an organisation session's direct path up to 30 s for
	// the far end, TestOrgPipeSignalExitsPromptly).
	stopClose := context.AfterFunc(ctx, func() { _ = s.Reset() })
	// An exec service's session (serve --exec) is framed: dec writes
	// its stdout to out and keeps its exit status; any other session
	// passes through unchanged (catproto).
	dec := &catproto.Decoder{Out: out}
	// A session whose two directions both ended clean fails when its
	// Close says the bytes may not have arrived (as nfltr-pipe's; before,
	// a serving end killed after the last byte was written here, before
	// it read it, exited 0). A nil Close is the far end's own word only
	// where the session confirms end to end (sentSays).
	inEnd := &eofSeen{r: in}
	var outEnd atomic.Bool
	e2ee := s.Info().E2EE
	sent, received, err := execPump(s, inEnd, dec, func() { _ = dec.Flush(); closeOut(); outEnd.Store(true) })
	stopClose()
	cerr := s.Close()
	if cerr != nil && err == nil && outEnd.Load() && ctx.Err() == nil {
		switch {
		case inEnd.seen.Load():
			err = unconfirmed(cerr, s.EndConfirmedByPeer())
		case accessOver(cerr): // the service had ended its side, this one was still open
			err = cerr
		}
	}
	closeEv := Event{Event: "close", Session: id, Reason: closeReason(parentGone.Load(), ctx.Err() != nil, err), BytesIn: &received, BytesOut: &sent}
	if closeEv.Reason == "closed" {
		closeEv.Message = sentSays(sent, e2ee, dec.Exec(), dec.Exit(), inEnd.seen.Load(), cerr == nil && s.EndConfirmedByPeer())
	}
	o.Events.Emit(closeEv)
	switch {
	case parentGone.Load():
		return fail(parentGoneEv)
	case ctx.Err() != nil:
		return 0 // stopped by a signal
	case dec.Exec() && dec.Exit() != nil:
		return execExit(o, *dec.Exit())
	case err != nil:
		return fail(o.errorEvent(err, nfnet.CodeReset))
	case dec.Exec():
		return fail(Event{Event: "error", Code: nfnet.CodeReset.String(), Message: "the exec service ended the session without the command's exit status"})
	}
	return 0
}

// What a close event's message says of the bytes a session sent
// (sentSays).
const (
	SentConfirmed   = "delivered, confirmed by the far end"
	SentUnconfirmed = "sent, not confirmed by the far end"
)

// NotConfirmed is the error of a session whose two directions ended clean
// at this end and whose Close then failed, where a nil Close is the far
// end's own word (peerEnd: an organisation's session, an nf1 one with
// direct paths): the far end's acknowledgement of the end did not come.
// The far side may hold every byte (only the acknowledgement was cut) or
// not (the tail was): no protocol tells the two apart (relay
// spec/ConfirmedEnd.tla BothErr, witness W_Unconfirmed), so the exit is
// non-zero either way.
const NotConfirmed = "not confirmed: the far side may have everything"

// accessOver: err says that the session was ended because its access was
// revoked or reached its end.
func accessOver(err error) bool {
	e, ok := errors.AsType[*nfnet.Error](err)
	return ok && (e.Reason == relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED.String() || e.Reason == relayv1.ErrorReason_ERROR_REASON_ACCESS_ENDED.String())
}

// unconfirmed types the error cerr of such a Close: the Conn's own typed
// error (why the session was cut, when it said) unchanged, else
// NotConfirmed on a session whose end the far side confirms, else a
// reset.
func unconfirmed(cerr error, peerEnd bool) *nfnet.Error {
	if _, ok := errors.AsType[*nfnet.Error](cerr); ok || !peerEnd {
		return resetError(cerr)
	}
	return &nfnet.Error{Code: nfnet.CodeReset, Message: NotConfirmed + " (" + cerr.Error() + ")", Err: cerr}
}

// sentSays is a cleanly ended session's word on the bytes it sent.
// Delivered needs the far end's own confirmation inside the end-to-end
// encryption (e2ee): an exec service's exit status 0 (exec, exit), or,
// with the input sent to its end (inputEnded), a Close that returned nil
// on an organisation's session or an nf1 one framed for direct paths
// (peerEnd: nfnet's Conn.EndConfirmedByPeer). Any other session whose input was sent to its
// end rests on the relay's acknowledgement, which a relay can write for
// bytes it dropped: sent, not confirmed. Nothing is said of a session that
// sent nothing, of an exec session without a zero status (the error event
// that follows says what happened), or of one the remote ended before the
// input did (no whole upload to speak of).
func sentSays(sent int64, e2ee, exec bool, exit *catproto.Exit, inputEnded, peerEnd bool) string {
	switch {
	case sent == 0:
		return ""
	case exec && !execOK(exit):
		return ""
	case exec && e2ee:
		return SentConfirmed
	case exec:
		return SentUnconfirmed
	case !inputEnded:
		return ""
	case e2ee && peerEnd:
		return SentConfirmed
	}
	return SentUnconfirmed
}

// execOK is whether an exec service's exit status x says its command
// ended 0 of its own accord.
func execOK(x *catproto.Exit) bool { return x != nil && x.Status == 0 && x.Reason == "exit" }

// closeReason is a close event's reason: parent_gone, signal (the
// context ended: SIGINT, SIGTERM, SIGHUP), the cut's code (err), else
// closed.
func closeReason(parentGone, stopped bool, err error) string {
	switch {
	case parentGone:
		return CodeParentGone
	case stopped:
		return "signal"
	case err != nil:
		return resetError(err).Code.String()
	}
	return "closed"
}

// nf1AnonDirectWait is how long an nf1 address served with no account
// waits for its direct path before exit 12: the relay SDK's
// nf1AnonDirectBound (client/agent direct_nf1.go), 55 s.
const nf1AnonDirectWait = 55 * time.Second

// directWait is the path hook of a session still opening, started at
// start: the first path event of an nf1 address before its open (only an
// address served with no account waits for its direct path before it
// opens) emits one waiting event saying how long it may still take; a
// relayed path whose reason only a server with an account gives (off,
// no_socket) emits none.
func (o SessionOptions) directWait(start time.Time) func(nfnet.Event) {
	if !o.Target.IsAddress() {
		return func(nfnet.Event) {}
	}
	var once sync.Once
	return func(e nfnet.Event) {
		if e.Reason == "off" || e.Reason == "no_socket" { // only an address served with an account: it opens relayed (relay client nfnet/nf1.go)
			return
		}
		once.Do(func() {
			left := time.Until(start.Add(min(nf1AnonDirectWait, o.OpenTimeout))).Round(time.Second)
			why := ""
			if e.Reason != "" {
				why = " (" + e.Reason + ")"
			}
			o.Events.Emit(Event{Event: "waiting", Target: o.target(), Reason: e.Reason, Message: fmt.Sprintf(
				"no direct path yet%s; this address is served with no account, so it opens only on a direct path: trying for up to %s more, then exit 12 (direct_required)", why, max(left, 0))})
		})
	}
}

// errorEvent is err's error event for o's target; a direct_required one
// names --direct=off only when the user gave it, and one for want of a
// grant of the organisation --org names says how to ask for it, or what
// became of the request this machine made.
func (o SessionOptions) errorEvent(err error, fallback nfnet.Code) Event {
	ev := errorEventIn(customerOf(o.Target, o.org()), o.target(), err, fallback)
	if e, ok := errors.AsType[*nfnet.Error](err); ok && e.OnPass {
		return ev
	}
	if ev.Code == nfnet.CodeE2EEClientRefused.String() && !o.Target.IsAddress() {
		org := customerOf(o.Target, o.org())
		ev.Message = refusedByRules(o.target())
		if org != "" { // its rules are that organisation's: this machine's way in is a grant
			ev.Message = o.target() + ": organisation " + org + " refused this machine: it has no grant in force there"
		}
		ev.Message += customerHint(nfnet.CodeE2EEClientRefused, "", org, o.target())
		if rootBehind(o.org()) { // whatever its grants: no machine admits the old root
			ev.Message, ev.Approve = rootBehindSaid(o.target()), nil
		}
	}
	if ev.Code == nfnet.CodeNotFound.String() && o.Target.Org != "" && o.org() != nil { // the relay lets nobody through on a pass that ended
		id, n := o.org(), o.Target.Name
		_, pass := id.CrossPassCertificate(o.Target.Org, n.Service, n.Where)
		if word := id.CrossPassWord(o.Target.Org, pass, n.Service, n.Where, democlock.Now()); word != "" {
			ev.Message, ev.Approve = word+" ("+err.Error()+")", nil
			return ev
		}
	}
	// Not when the message names an nfltr access command already: what became
	// of the request made (it waits on its approver: nothing to ask again).
	if ev.Code == nfnet.CodeNotFound.String() && o.Target.Org != "" && !strings.Contains(ev.Message, "nfltr access ") {
		ev.Message += "; ask for it: nfltr access request " + o.target() + " --org " + o.Target.Org + " --reason WHY"
	}
	if ev.Code == nfnet.CodeDirectRequired.String() && o.directOff {
		ev.Message += "; --direct=off tried no direct path: drop it"
	}
	return ev
}

// rootBehind reports whether this machine's certificate is under a root
// its organisation rotated away from (orgid.Identity.RootBehind); tests
// stub it.
var rootBehind = func(id *orgid.Identity) bool { return id != nil && id.RootBehind() }

// rootBehindSaid is exit 10's message on a machine that has not renewed
// into its organisation's new root: the serving machine refuses the old
// root whatever rule or grant names this machine.
func rootBehindSaid(target string) string {
	return target + ": refused, and this machine's certificate is still under the root its organisation rotated away from, which no machine admits now. This machine's service renews it into the new root: nfltr daemon install (nfltr daemon status when it is installed), then open it again"
}

// refusedByRules is exit 10's message for a service in organisation mode:
// what refused this machine and the two ways in. The
// serving machine does not say which check refused it, so the revoked and
// expired cases are named too, and a serving nfltr that cannot read the
// code this machine joined with.
func refusedByRules(target string) string {
	on, _, ok := strings.Cut(target, "/")
	if !ok {
		on = "its machine"
	}
	return fmt.Sprintf("%s: no rule lets this machine use it (or this machine is revoked or expired, or the nfltr on %s is older than the code this machine joined with: run nfltr update there). The owner can allow it (nfltr access allow <who> %s); or ask for a time: nfltr access request %s --for 4h (a request already approved: run nfltr access grants here first, it fetches the grant)", target, on, target, target)
}

// execExit is the exit status of an exec service's session: 0 when the
// command exited 0, else 11 remote_failed with its status in the event.
func execExit(o SessionOptions, x catproto.Exit) int {
	if execOK(&x) {
		return 0
	}
	msg := fmt.Sprintf("the remote command ended with status %d (%s)", x.Status, x.Reason)
	switch x.Reason {
	case "max_sessions":
		msg = "refused: the service already runs its max_sessions sessions; the command did not start (try again when one ends)"
	case "cut":
		msg = "the session was cut before the command had its whole input: the service stopped the command, which never read that input as ended; run it again"
	case "sweep_failed":
		msg = "refused: the service could not end every process of its last session (its sweep failed; its log says why); the command did not start until the service's nfltr restarts"
	}
	o.Events.Emit(Event{Event: "error", Target: o.target(), Code: CodeRemoteFailed, Reason: x.Reason, ExitStatus: &x.Status, Message: msg})
	return ExitCodes[CodeRemoteFailed]
}

// openSession opens o's session on d within o.OpenTimeout (the SDK holds
// it while the agent is offline): the session, or why there is none, an
// *nfnet.Error (a name the relay cannot resolve says why).
func openSession(ctx context.Context, d *nfnet.Dialer, o SessionOptions) (*nfnet.Conn, error) {
	openCtx, openCancel := context.WithTimeout(ctx, o.OpenTimeout)
	defer openCancel()
	t, err := o.resolve(openCtx)
	if err != nil {
		return nil, err
	}
	s, err := d.DialTarget(openCtx, t, o.Dial)
	if err == nil {
		return s, nil
	}
	if _, ok := errors.AsType[*nfnet.Error](err); !ok {
		return nil, &nfnet.Error{Code: nfnet.CodeUnreachable, Message: err.Error(), Err: err}
	}
	return nil, err
}

// resolve is o's target for the relay (transportcli.Names).
func (o SessionOptions) resolve(ctx context.Context) (nfnet.Target, error) {
	if o.names == nil {
		return *o.Target.Fixed, nil
	}
	return o.names.Target(ctx, o.Target)
}

// eofSeen records that r was read to its end (io.EOF).
type eofSeen struct {
	r    io.Reader
	seen atomic.Bool
}

func (e *eofSeen) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err == io.EOF {
		e.seen.Store(true)
	}
	return n, err
}
