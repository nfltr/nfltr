// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package orgcli is `nfltr org`: the owner's organisation root of trust
// and its issuer, over
// github.com/nfltr/nfltr/relay/org (orgpki). The issuer's state is its audit log in this
// machine's config directory; the root primary is a Secure Enclave key on
// a Mac, or a passphrase-encrypted file (fileroot.go).
package orgcli

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/steps"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/secureenclave"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// rootKeys makes and opens the root primary of one kind (the Secure
// Enclave, the file root; a software key in tests). summary is what each
// Touch ID or passphrase prompt says it signs.
type rootKeys interface {
	Create(label, summary string) (crypto.Signer, error)
	Open(label string, pub crypto.PublicKey, summary string) (crypto.Signer, error)
	// OpenBatch opens the root for up to n signatures under one approval
	// (one Touch ID or passphrase: a renewal's certificate, checkpoint and
	// CRL of issuers; relay OrgDash.tla I6 OneTouchRenew). Close ends it.
	OpenBatch(label string, pub crypto.PublicKey, summary string, n int) (batchSigner, error)
}

type batchSigner interface {
	crypto.Signer
	// Approve asks the approval at once (else the first signature does).
	Approve() error
	Close() error
}

type env struct {
	dir            string
	home           string // the user's home, for init's default recovery key ("": os.UserHomeDir)
	now            func() time.Time
	mailbox        func() (orgenrol.Mailbox, error) // the relay's mailboxes, for join
	roots          map[string]rootKeys              // by orgpki.Root* kind
	stdin          io.Reader
	stdout, stderr io.Writer
	// confirm asks a yes/no question on the terminal (ttyConfirm); nil:
	// none is attached.
	confirm func(prompt string) (bool, error)
	// ask asks for words on the terminal (ttyTyped); nil: none is attached.
	ask func(prompt string) (string, error)
	// talk is the program that nfltr org init --json asks (nil: a terminal);
	// putAway is set once the recovery keys are put away.
	talk    *steps.Talk
	putAway *bool
	// serveWait: how long move send waits for this machine's issuer
	// service to stop at the fence (zero: serveStopWait).
	serveWait time.Duration
	// issuerWait: how long a command waits for the organisation's issuer
	// over the relay (zero: orgenrol.AnswerWait).
	issuerWait time.Duration
	// self is this machine's account machine name (its relay
	// certificate's), os.ErrNotExist when it holds none: init joins it.
	self func() (string, error)
	// prompt reads a secret at the terminal, not echoed (nfltr join's invite).
	prompt func(prompt string) ([]byte, error)
	// open shows the person the IdP's sign-in page (nfltr join).
	open func(url string) error
	// joinCode joins with a machine code (nfltr join; JoinCmd's caller).
	joinCode func(text []byte, replaceOrg bool, machine string, stdout, stderr io.Writer) error
	// enrolCode enrols this machine at a relay by an invite's relay code
	// alone; the invite then joins it to its organisation.
	enrolCode func(text []byte, machine string, stderr io.Writer) error
	// relayKey is this machine's relay key (its machine.key), which a
	// sign-in's nonce names beside the organisation key.
	relayKey func() (crypto.PublicKey, error)
	// relay is this machine's relay account (relaylink.go); an error when
	// this machine is in none. nil: none (a test's).
	relay func() (relayAPI, error)
	// relayNow is relay as the enrolment on disk now, which a link names
	// (nil: relay).
	relayNow func() (relayAPI, error)
	// relayWait: how long people remove waits for the relay to end the
	// person's machines (zero: relayEndWait).
	relayWait time.Duration
	// daemon installs this machine's service (nfltr daemon install), its
	// report to w: nfltr org init's last step. nil: none (a test's).
	daemon func(w io.Writer) error
	// linkEvery: how often nfltr up tries a link it could not make again
	// (zero: relayLinkEvery).
	linkEvery time.Duration
	// machineID is this machine's relay machine id (nil: relayMachineID's).
	machineID func() string
	// installed reports whether nfltr is installed as this machine's
	// service (nil: agentsvc.Installed).
	installed func() bool
	// tty reports whether a person is at this terminal (standard input
	// and error): a join there installs the service (joinedNext). nil: no
	// (a test's).
	tty   func() bool
	typed func(io.Reader) bool // stdin is a terminal: a - is pasted at a prompt
	// relayCode mints a relay code for the invitee's machine (people
	// invite; inviterelay.go), errNoRelayCode when the relay makes none.
	// nil: none (a test's relay).
	relayCode func(name string) (string, error)
	// forget removes this machine's enrolment and membership from it
	// (people leave; fleetcli.Forget).
	forget func(stdout, stderr io.Writer) int
	// services are the services a machine serves now, by the relay (access
	// invite's check of a name; transportcli.ServicesOf). nil: not asked (a
	// test's).
	services func(ctx context.Context, machine string) ([]string, error)
}

// Cmd is `nfltr org`.
func Cmd(args []string) int { return run(args, defaultEnv()) }

// AccessCmd is `nfltr access` (access.go).
func AccessCmd(args []string) int { return runAccess(args, defaultEnv()) }

func defaultEnv() env {
	dir := filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "org")
	return env{
		dir: dir, now: time.Now,
		roots: map[string]rootKeys{
			orgpki.RootSecureEnclave: enclave{dir: dir, se: secureenclave.Enclave{}},
			orgpki.RootFile:          fileRoot{dir: dir, passphrase: ttyPassphrase(os.Stderr)},
		},
		stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, confirm: ttyConfirm, ask: ttyAsk,
		mailbox: func() (orgenrol.Mailbox, error) { return transportcli.OrgRelay("") },
		self: func() (string, error) {
			s, err := machinecert.Load(filepath.Dir(dir))
			if err != nil {
				return "", err
			}
			return s.Name, nil
		},
		prompt:    ttyRead(os.Stderr, "the code or invite"),
		daemon:    func(w io.Writer) error { return agentsvc.Install(upFileLoads, w) },
		tty:       atTerminal,
		typed:     typedAt,
		relay:     func() (relayAPI, error) { return fleetapi.New(os.Getenv) },
		relayNow:  func() (relayAPI, error) { return fleetapi.NewOnDisk(os.Getenv) },
		relayCode: mintRelayCode,
		services:  transportcli.ServicesOf,
		open:      openSignIn(os.Stderr),
		relayKey: func() (crypto.PublicKey, error) {
			k, err := machinecert.LoadKey(machinecert.KeyPath(filepath.Dir(dir)))
			if err != nil {
				return nil, fmt.Errorf("this machine's relay key: %w", err)
			}
			return k.Public(), nil
		},
	}
}

const usage = `Usage: nfltr org <command> [flags]

The organisation's root of trust and its issuer:

  init [--groups G,G] [--recovery-out FILE] [--root secure-enclave|file] [--key-label L]
                         a root primary (on a Mac with a Secure Enclave a key in it, approved
                         with Touch ID; elsewhere, or --root file, a passphrase-encrypted
                         file), the recovery key (default
                         ~/nfltr-recovery/nfltr-recovery.key: move it offline) and the issuer, for the groups
                         (default all). --root file asks the passphrase twice, a new one and again
                         to confirm it; init's two signatures (the root's own certificate and the
                         issuer's) use the key it just made, which is forgotten when init ends
                         (two Touch IDs with the Secure Enclave). A machine with a relay account
                         joins the organisation as its account machine name. The organisation's
                         id and fingerprints: nfltr org status. Run again, it finishes an init
                         that stopped; on a finished one it asks whether both recovery keys
                         are in a safe place, until you say yes, and changes nothing else.
                         --json does the same for a program, which asks its person itself
  issuer renew [--groups G,G]
                         the issuer certificate for 30 more days and a root checkpoint of the log;
                         one passphrase for both signatures
  issuer renew --request-out FILE|- [--groups G,G]   then   issuer renew --answer FILE|-
                         the same with the root on another machine (it stays with its owner): on the
                         issuer's machine a renewal request, then the root's answer installed
  issuer sign --request FILE|- [--answer-out FILE|-] [--groups G,G]
                         on the root's machine: answer an issuer's renewal request (one
                         passphrase). Asking for the groups of the last certificate the root
                         signed for it needs no flag; --groups names them all to sign others
  rotate --recovery-key-file FILE|- [--recovery-key-file FILE2] [--root secure-enclave|file] [--key-label L]
                         a new root primary, certified by both recovery keys, and a new issuer
                         (FILE.2 beside FILE is found by itself; a file of a key's 24 words does
                         too). An organisation made before
                         v2.1.146 takes FILE alone, until two keys first sign a change of a key.
                         --root as init's; default the same kind (a passphrase-protected file on a
                         machine with no Secure Enclave: a lost Mac's root moves off it)
  recovery-key --keep FILE|- [--recovery-out FILE] [--yes]
                         on the root's machine, when a recovery key is lost or someone else may have
                         it: a new one in place of it. FILE is the recovery key you still trust: it
                         and the root sign the change, and every machine refuses the old key from
                         then on. The new key is written where nfltr org init writes it (0600)
  partner FILE|- [--yes]
                         on a machine that works with another organisation (its vendor's or its
                         customer's): take the record of that organisation's root rotation from the
                         file its owner sent (rotation.json, which nfltr org rotate writes there),
                         with no relay. Sessions under its earlier root end. A record older than
                         the one held is refused; a second member log under an id this machine
                         follows asks a yes at the terminal (--yes in a script)
  delegate [--suspend NAME | --resume NAME]
                         for an organisation with no machine on all the time: on the root's machine,
                         let the relay renew members' certificates while it is off, for 7 days at
                         most and only for the members and rules the root signed (nfltr up here
                         keeps it current); --suspend NAME stops the relay renewing one member (its
                         certificate ends within a day), --resume NAME lifts it
  audit-sink [set FILE|URL | off]
                         where the issuer exports the sessions it takes (nfltr access log), as JSON
                         lines: appended to FILE, or POSTed to an https URL; a sink that is down
                         gets them once it is back
  status                 the issuer: its certificate's end, the organisation's machines (person,
                         groups, powers, live or revoked), its CRL and the CRL members read from the
                         relay, whether a process serves it; exit 1 when none does, or the published
                         CRL has lapsed, is overdue, lags the issuer's, or its publish is failing (the
                         fleet fails closed once the published CRL lapses)
  status --json          the organisation's id ({"id": ...}): what a vendor's engineer passes
                         to nfltr access request --org
  move receive --root FP [--from FILE] [--wait 1h]
                         on the new machine: a single-use receive key to give the old machine, then
                         the organisation sealed to it (from the relay, or --from a file); it serves here
  move send --to KEY [--out FILE]
                         on the old machine: a fresh CRL, the fence (its issuer acts no more) and the
                         organisation sealed to KEY, sent through the relay (and to FILE); run again to
                         send again
  move finish            on the old machine, once the new one serves: delete the moved issuer key here
                         (the root never moves: it stays here, for issuer sign)
  export                 the organisation as one YAML file, on stdout: people with roles and
                         groups, machines' groups, access rules, approvers, the machine limit.
                         On any machine of the organisation; the file holds no key and no code
  diff [--check] FILE    how FILE differs from the organisation, in words. Exit 0: the same,
                         1: different, 2: FILE or the organisation is not read. --check reads
                         FILE alone, for CI: no machine of the organisation, no relay
  apply [--prune] [--sign-in RULE] FILE
                         make the organisation what FILE says: shows the changes, asks once at the
                         terminal and signs them under one approval (one passphrase). What FILE
                         leaves out stays, --prune removes it once you type what goes; machines
                         stay either way. --sign-in: as nfltr people invite's, for who is new. On the root's machine; an admin's removes members only
  sso add --id ID --issuer URL --client-id ID[,ID] --groups G[,G] [--app nfltr]
                         on the issuer's machine: a sign-in rule. People you invite (nfltr
                         people invite) sign in at that IdP; their machines join those groups
  sso list | sso remove ID
                         the sign-in rules; remove one (it enrols no machine from then)
  sso pin ID             on the issuer's machine: re-pin a rule to the keys its IdP publishes now
                         (after the IdP changed its signing key; a sign-in it refuses names this)
`

func run(args []string, e env) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(e.stdout, usage)
		return 0
	}
	cmds := map[string]func([]string, env) error{
		"init": cmdInit, "issuer": cmdIssuer, "rotate": cmdRotate, "recovery-key": cmdRecoveryKey, "audit-sink": cmdAuditSink,
		"status": cmdStatus, "move": cmdMove, "sso": cmdSSO,
		// Hidden, each for the live callers
		// (deploy/, the demo appliance, the org smokes).
		"token": cmdToken, "join": cmdJoin,
		"delegate": cmdDelegate,
		// The hand import of another organisation's rotation record
		// (partner.go).
		"partner": cmdPartner,
		"export":  cmdOrgExport, "diff": cmdOrgDiff, "apply": cmdOrgApply,
	}
	f := cmds[args[0]]
	if f == nil {
		cliutil.UnknownSubcommand(e.stderr, "org", args[0], []string{"apply", "audit-sink", "delegate", "diff", "export", "init", "issuer", "move", "partner", "rotate", "sso", "status"})
		return 2
	}
	if err := f(args[1:], e); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		if errors.Is(err, errDifferent) { // diff's answer, which it printed
			return 1
		}
		fmt.Fprintf(e.stderr, "nfltr org %s: %v\n", args[0], onMember(err, e))
		if _, ok := errors.AsType[usageError](err); ok || args[0] == "diff" {
			return 2
		}
		return 1
	}
	return 0
}

type usageError struct{ error }

func parseFlags(fs *flag.FlagSet, args []string, e env) error {
	fs.SetOutput(e.stderr)
	if h, ok := flagHelp[fs.Name()]; ok {
		fs.Usage = func() {
			fmt.Fprintf(fs.Output(), "Usage: %s\n%s\nExample: %s\n\n", h[0], h[1], h[2])
			fs.PrintDefaults()
		}
	}
	if err := cliutil.ParseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err}
	}
	return nil
}

// flagHelp is --help's usage line, purpose and example of the commands
// a new user runs first (a misuse audit found a bare flag dump).
var flagHelp = map[string][3]string{
	"nfltr join": {"nfltr join [--code-file FILE|-] | nfltr join <relay link>",
		"Join this machine to an organisation with the code nfltr machines add printed (or an invite), pasted at the prompt.",
		"nfltr join --code-file - < box.code"},
	"nfltr org init": {"nfltr org init [--groups G,G] [--recovery-out FILE] [--root file|secure-enclave]",
		"Make a new organisation on this machine (its root, recovery key and issuer) and join this machine to it.",
		"nfltr org init --groups web,db --recovery-out /Volumes/USB/recovery.key"},
	"nfltr org recovery-key": {"nfltr org recovery-key --keep FILE|- [--recovery-out FILE] [--yes]",
		"A recovery key is lost, or someone else may have it: put a new one in its place. Run it on the machine with the organisation's root; FILE is the recovery key you still trust.",
		"nfltr org recovery-key --keep /Volumes/USB/recovery.key"},
	"nfltr org export": {"nfltr org export > FILE",
		"Write the organisation as one YAML file, to keep in git: people, groups, access rules, approvers and the machine limit, as signed now.",
		"nfltr org export > organisation.yaml"},
	"nfltr org diff": {"nfltr org diff [--check] FILE",
		"Say how FILE differs from the organisation. Exit 0: the same, 1: different, 2: FILE or the organisation is not read.",
		"nfltr org diff organisation.yaml"},
	"nfltr org apply": {"nfltr org apply [--prune] [--sign-in RULE] FILE",
		"Make the organisation what FILE says: shows the changes, asks once at the terminal, signs them under one approval.",
		"nfltr org apply organisation.yaml"},
	"nfltr org partner": {"nfltr org partner FILE|- [--yes]",
		"On a machine that works with another organisation, take the record of that organisation's root rotation from the file its owner sent (nfltr org rotate writes it), with no relay.",
		"nfltr org partner rotation.json"},
	"nfltr org join": {"nfltr org join --root sha256:... --recovery sha256:... --token-file FILE|-",
		"Join this machine to an organisation with a single-use token from nfltr org token on its issuer's machine.",
		"nfltr org join --root sha256:... --recovery sha256:... --token-file - < web-1.token"},
}

func splitList(s string) []string {
	var out []string
	for x := range strings.SplitSeq(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// Init's defaults: one group for every machine, and the recovery key in a
// private directory under the home (never the working directory, which may
// be a git checkout), for the owner to move offline.
const (
	defaultGroup    = "all"
	recoveryFile    = "nfltr-recovery.key"
	defaultRecovery = "~/nfltr-recovery/" + recoveryFile
)

// defaultRecoveryPath is defaultRecovery under home ("": the user's). A home in a
// git work tree is refused before anything is made: a commit there would
// publish the key. A path named with --recovery-out is the owner's choice.
func defaultRecoveryPath(home, command string) (string, error) {
	if home == "" {
		var err error
		if home, err = os.UserHomeDir(); err != nil {
			return "", fmt.Errorf("the recovery key's default place: %w; name one: %s --recovery-out FILE; nothing was made", err, command)
		}
	}
	p := filepath.Join(home, "nfltr-recovery", recoveryFile)
	for d := filepath.Dir(p); ; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return "", fmt.Errorf("%s is inside the git work tree %s, where a commit would publish the recovery key: name a place outside it, best offline: %s --recovery-out /Volumes/USB/%s; nothing was made", p, d, command, recoveryFile)
		}
		if filepath.Dir(d) == d {
			return p, nil
		}
	}
}

func cmdInit(args []string, e env) error {
	if !slices.ContainsFunc(args, func(a string) bool { return a == "--json" || a == "-json" || a == "--json=true" || a == "-json=true" }) {
		return doInit(args, e)
	}
	t := steps.New(e.stdin, e.stdout)
	safe := false
	e = talkEnv(e, t)
	e.putAway = &safe
	err := initEnd(doInit(args, e))
	t.End(steps.Line{Later: !safe}, err)
	return err
}

func doInit(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org init", flag.ContinueOnError)
	groups := fs.String("groups", defaultGroup, "the `groups` the organisation's machines may be in, comma separated")
	recOut := fs.String("recovery-out", defaultRecovery, "write the recovery key to `FILE` (0600; move it offline: with FILE.2 it replaces the root)")
	kindFlag := fs.String("root", "", rootFlagHelp)
	label := fs.String("key-label", "org", "the root's `label`: the file root-<label>.enclave (the Secure Enclave key's reference) or root-<label>.key")
	fs.Bool("json", false, "for a program: each step and question as a JSON object a line on stdout, the answers so on stdin")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	gs := splitList(*groups)
	if len(gs) == 0 || *recOut == "" || fs.NArg() != 0 {
		return usageError{errors.New("usage: nfltr org init [--groups G,G] [--recovery-out FILE]")}
	}
	kind, err := rootKind(*kindFlag, e)
	if err != nil {
		return err
	}
	privateDir := func() error { return nil }
	if !flagSet(fs, "recovery-out") {
		if *recOut, err = defaultRecoveryPath(e.home, "nfltr org init"); err != nil {
			return err
		}
		privateDir = func() error {
			if err := os.MkdirAll(filepath.Dir(*recOut), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
				return err
			}
			return os.Chmod(filepath.Dir(*recOut), 0o700) // #nosec G302 -- a directory: owner only, rwx // nosemgrep: incorrect-default-permission -- same reason
		}
	}
	if e.talk != nil {
		_ = e.talk.Say(steps.Line{Step: "organisation"})
	}
	if orgissuer.Exists(e.dir) { // an init stopped after it made the organisation finishes; a finished one says so
		if err := privateDir(); err != nil {
			return err
		}
		if err := finishInit(*recOut, e); err != nil {
			return err
		}
		if orgissuer.RootHere(e.dir) {
			return recoverySafe(*recOut, true, e)
		}
		return nil
	}
	if err := initRefusal(e); err != nil {
		return err
	}
	if err := privateDir(); err != nil {
		return err
	}
	code, root, err := makeOrg(kind, *label, *recOut, gs, e)
	if err != nil {
		return err
	}
	teststep.Here("org-init/join-self")
	ready, err := joinSelf(gs, code, e)
	if err != nil {
		return err
	}
	teststep.Here("org-init/admin-self")
	if err := adminSelf(root, e); err != nil { // its daemon renews the member log's checkpoint
		return err
	}
	if err := initDone(ready, *recOut, e); err != nil {
		return err
	}
	return recoverySafe(*recOut, false, e)
}

// initDone is nfltr org init's last step and words: this machine's
// service installed when it is in its organisation, where the recovery key
// is, and the next command.
func initDone(ready, recOut string, e env) error {
	next := "Next: %s keeps the organisation running; nfltr machines add <name> adds a machine."
	keep := agentsvc.Next(nil)
	// A machine in its organisation serves it as its service at once: no terminal to keep open, and one command fewer.
	finished := true
	if _, err := os.Stat(filepath.Join(e.dir, "machine", orgmachine.CertFile)); err == nil && e.daemon != nil {
		teststep.Here("org-init/daemon")
		if err := e.daemon(io.Discard); err != nil {
			finished, keep = false, agentsvc.Next(err) // a re-run installs it
			if agentsvc.Foreground(err) {
				next = "Next: leave %s running in a terminal of its own (it keeps the organisation running); then nfltr machines add <name> adds a machine."
			}
			fmt.Fprintf(e.stderr, "The organisation is not kept running yet: %v\n", err)
		} else {
			next = "This machine keeps it running as its service (nfltr daemon status). Next: nfltr machines add <name> adds a machine."
		}
	}
	next = strings.Replace(next, "%s", keep, 1)
	if finished {
		if err := initFinished(e.dir); err != nil {
			return err
		}
	}
	loginSignInRule(e, true) // the relay's named IdP as the default sign-in rule (relay spec/orgidp); a re-run signs it when an interrupt did not
	var second string
	rec := fmt.Sprintf("The recovery key is in %s: move it offline now.", recOut)
	if fileExists(recOut + ".2") {
		second = fmt.Sprintf("The second one is in %s.2: move it offline too, to another place than the first.\n", recOut)
	}
	if _, err := os.Stat(recOut); err != nil { // finishInit: the first run's --recovery-out
		rec = "The recovery key is where the first nfltr org init wrote it: move it offline now."
	}
	fmt.Fprintf(e.stdout, "%s\n%s\n%sThe two together replace the root if this machine is lost (nfltr org rotate); one of them and the root replace the other (nfltr org recovery-key). Whoever holds two of the three has the organisation.\n%s\n", ready, rec, second, next)
	return nil
}

// initRefusal refuses, before init makes anything, an init that would
// leave the machine half-done: a machine in an organisation already
// (init would make a second one, bind the relay account to it and fail to
// join), or one with a relay certificate whose relay its join cannot
// reach (the organisation made, this machine out of it).
func initRefusal(e env) error {
	if _, err := os.Stat(filepath.Join(e.dir, "machine", orgmachine.CertFile)); err == nil {
		return errors.New("this machine is in an organisation already (nfltr org status names it): make a new one on a machine in none (nfltr org init there); nothing was made")
	}
	if e.self == nil {
		return nil
	}
	if _, err := e.self(); errors.Is(err, os.ErrNotExist) {
		return nil // no relay account: init says how to join later
	} else if err != nil {
		return fmt.Errorf("this machine's relay certificate: %w; nothing was made", err)
	}
	if e.mailbox != nil {
		if _, err := e.mailbox(); err != nil {
			return fmt.Errorf("%w; nothing was made", err)
		}
	}
	return secondOrgRefusal(e)
}

// secondOrgRefusal refuses an init in a relay account that holds an
// organisation already: the relay keeps one organisation's status per
// account (relay spec/people/PersonEnrol.tla BindOrg; org_status.go
// errOtherOrg), so it would never refuse a machine the second one
// revokes. A relay that does not answer is left to bindRelay, but
// for a program (e.talk), whose person would not see the warning.
func secondOrgRefusal(e env) error {
	if e.relay == nil {
		return nil
	}
	unasked := func(err error) error {
		if e.talk == nil {
			return nil
		}
		return steps.Error(steps.Offline, fmt.Errorf("the relay does not say whether the account has an organisation: %w; nothing was made", err))
	}
	api, err := e.relay()
	if err != nil {
		return unasked(err)
	}
	var a struct {
		Account string  `json:"account"`
		OrgID   *string `json:"org_id"`
	}
	if err := api.Do(http.MethodGet, orgBindPath, nil, &a); err != nil {
		return unasked(err)
	}
	if a.OrgID == nil || *a.OrgID == "" {
		return nil
	}
	return steps.Error(steps.OtherOrg, fmt.Errorf("relay account %s has organisation %s already, and the relay keeps one organisation per account: it could never refuse a machine a second organisation revokes. Make the new organisation signed in with its own relay account: nfltr logout, nfltr login with that account, then nfltr org init (to be in %s instead: nfltr join with an invite from its admin); nothing was made", a.Account, *a.OrgID, *a.OrgID))
}

// stoppedInit refuses, before the root is asked, an init over the files an
// init stopped before its organisation existed (no audit log) left: its
// root, issuer key, member log, checkpoint and recovery keys certify an
// organisation that never was. clearStoppedInit removed those its marker
// lists; any left were not made by an init that marked them, and are named
// to remove: nothing removes a key it did not make.
func stoppedInit(s *orgissuer.Store, label, recOut string, e env) error {
	var left []string
	for _, p := range []string{s.Path(orgissuer.IssuerKeyFile), s.Path(orgissuer.MemberLogFile), s.Path(orgissuer.CheckpointFile)} {
		if _, err := os.Stat(p); err == nil {
			left = append(left, p)
		}
	}
	// Either kind's root: Create never writes over a reference or a key.
	for _, ext := range []string{".key", ".enclave"} {
		if p := filepath.Join(e.dir, "root-"+label+ext); fileExists(p) {
			left = append(left, p)
		}
	}
	if len(left) == 0 {
		return nil
	}
	for _, p := range []string{recOut, recOut + ".2"} {
		if fileExists(p) {
			left = append(left, p)
		}
	}
	return fmt.Errorf("an earlier nfltr org init stopped before it made the organisation, and its keys certify no organisation: remove them, then run it again: rm %s && nfltr org init", strings.Join(left, " "))
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// upFileLoads checks an up file as nfltr up loads it (nfltr daemon install's check).
func upFileLoads(path string) error {
	_, err := upcli.Load(path, upcli.Common{})
	return err
}

// makeOrg is nfltr org init's organisation: the root primary of kind, the
// recovery key written to recOut (and the log's second recovery key to
// recOut.2), an issuer for groups gs, and the member log the issuer
// sequences: the root's genesis, the owner a person, and a
// code for this machine's own join in gs, whose key it returns, and the
// root's first checkpoint of that log (a machine holding
// none admits no one), which the issuer carries. It returns the root, for
// adminSelf.
func makeOrg(kind, label, recOut string, gs []string, e env) (_ ed25519.PrivateKey, _ crypto.Signer, err error) {
	_, statErr := os.Stat(e.dir)
	marked := false
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		s.Unlock()
		// A refusal (no terminal, a passphrase mismatch) leaves no
		// directory init made holding only its lock.
		if err != nil && !orgissuer.Exists(e.dir) { // no organisation: nothing for a re-run to finish
			if marked { // what this run made certifies nothing: gone, not left for the user to rm
				_, _ = removeInitMade(e.dir)
			}
			_ = os.Remove(s.Path(initMarker))
		}
		if ents, _ := os.ReadDir(e.dir); err != nil && os.IsNotExist(statErr) && len(ents) == 1 && ents[0].Name() == "lock" {
			_ = os.Remove(filepath.Join(e.dir, "lock"))
			_ = os.Remove(e.dir)
		}
	}()
	if _, err := os.Stat(s.Path(orgissuer.LogFile)); err == nil {
		return nil, nil, errors.New("an organisation exists on this machine already")
	}
	if err := clearStoppedInit(e); err != nil {
		return nil, nil, err
	}
	if err := stoppedInit(s, label, recOut, e); err != nil {
		return nil, nil, err
	}
	for _, p := range []string{recOut, recOut + ".2"} {
		if _, err := os.Stat(p); err == nil {
			return nil, nil, fmt.Errorf("%s exists; the recovery key is never written over a file: name another place, nfltr org init --recovery-out FILE", p)
		}
	}
	// None of these exists (stoppedInit, the check above): the marker
	// lists only files this init makes, which a re-run may remove.
	if err := writeInitMarker(e.dir, initMade(e.dir, label, recOut)); err != nil {
		return nil, nil, err
	}
	marked = true
	now := e.now()
	// Never another kind than chosen: a failed Secure Enclave is an error,
	// not a file root.
	root, err := e.roots[kind].Create(label, "make the organisation's root and its issuer (30 days)")
	if err != nil {
		return nil, nil, err
	}
	orgID, err := orgpki.OrgID(root.Public())
	if err != nil {
		return nil, nil, err
	}
	_, recKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	_, issKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	rootCert, err := orgpki.NewRoot(root, orgID, now)
	if err != nil {
		return nil, nil, err
	}
	recCert, err := orgpki.NewRecovery(recKey, orgID, now)
	if err != nil {
		return nil, nil, err
	}
	issCert, err := orgpki.CertifyIssuer(rootCert, root, issKey.Public().(ed25519.PublicKey), gs, now)
	if err != nil {
		return nil, nil, err
	}
	lines, err := orgpki.Genesis(rootCert, recCert, label, kind, issCert, now)
	if err != nil {
		return nil, nil, err
	}
	teststep.Here("org-init/recovery-key")
	if err := orgissuer.WriteKey(recOut, orgissuer.PEMRecovery, recKey, true); err != nil {
		return nil, nil, fmt.Errorf("recovery key: %w", err)
	}
	teststep.Here("org-init/issuer-key")
	if err := orgissuer.WriteKey(s.Path(orgissuer.IssuerKeyFile), orgissuer.PEMIssuer, issKey, true); err != nil {
		return nil, nil, err
	}
	members, code, err := memberLog(root, orgID, label, recKey, recOut, gs, now)
	if err != nil {
		return nil, nil, err
	}
	teststep.Here("org-init/member-log")
	if err := atomicfile.WriteNew(s.Path(orgissuer.MemberLogFile), append(bytes.Join(members, []byte("\n")), '\n'), 0o600); err != nil {
		return nil, nil, err
	}
	var signed orglog.Numbers
	if slices.Contains(gs, defaultGroup) {
		signed.Rules = 1 // defaultRule, below
	}
	cp, err := firstCheckpoint(root, members, signed, now)
	if err != nil {
		return nil, nil, err
	}
	teststep.Here("org-init/checkpoint")
	if err := atomicfile.WriteNew(s.Path(orgissuer.CheckpointFile), cp, 0o600); err != nil {
		return nil, nil, err
	}
	teststep.Here("org-init/log")
	if err := atomicfile.WriteNew(s.Path(orgissuer.LogFile), append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
		return nil, nil, err
	}
	teststep.Here("org-init/rule")
	if err := defaultRule(s, root, orgID, gs, now); err != nil {
		return nil, nil, err
	}
	teststep.Here("org-init/bind-relay")
	bindRelay(e, orgID, rootCert, root)
	return code, root, nil
}

// DefaultRule is a new organisation's first access rule, signed by its
// root at nfltr org init when its machines are in group all: the
// organisation's own machines reach its services. nfltr access remove
// takes it away like any rule; an organisation made before it has none.
var DefaultRule = orgid.Rule{Who: orgid.KindGroup + ":" + defaultGroup, Where: orgid.KindGroup + ":" + defaultGroup, Service: orgid.AnyService}

// defaultRule has the issuer in s take the root's first policy, DefaultRule
// (number 1), when gs holds group all.
func defaultRule(s *orgissuer.Store, root crypto.Signer, orgID string, gs []string, now time.Time) error {
	if !slices.Contains(gs, defaultGroup) {
		return nil
	}
	sp, err := orgpki.SignPolicy(root, orgid.Policy{OrgID: orgID, Number: 1, Rules: []orgid.Rule{DefaultRule}})
	if err != nil {
		return err
	}
	iss, err := s.Open()
	if err != nil {
		return err
	}
	_, err = iss.TakePolicy(sp, now)
	return err
}

// memberLog is a new organisation's member log, the root's:
// its genesis naming the root and two recovery keys (recKey, and a second
// written to recOut.2: the two together rotate), the owner a person, and a
// code for the owner's machine in gs (JoinBundleTTL), whose key it
// returns.
func memberLog(root crypto.Signer, orgID, name string, recKey ed25519.PrivateKey, recOut string, gs []string, now time.Time) ([][]byte, ed25519.PrivateKey, error) {
	_, rec2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	teststep.Here("org-init/second-recovery-key")
	if err := orgissuer.WriteKey(recOut+".2", orgissuer.PEMRecovery, rec2, true); err != nil {
		return nil, nil, fmt.Errorf("the second recovery key: %w", err)
	}
	g, err := orgpki.MemberLogGenesis(root, orgID, name, [2]crypto.PublicKey{recKey.Public(), rec2.Public()}, now)
	if err != nil {
		return nil, nil, err
	}
	ch := [][]byte{g}
	org, prev, n, err := head(ch)
	if err != nil {
		return nil, nil, err
	}
	owner := ownerPerson(orgID)
	add, err := orgpki.SignLogEntry(root, org, prev, n, orglog.OpPersonAdd, orglog.PersonAdd{Email: owner}, now)
	if err != nil {
		return nil, nil, err
	}
	ch = append(ch, add)
	line, code, err := codeEntry(root, ch, ownCode(owner, gs), now.Add(JoinBundleTTL), now)
	if err != nil {
		return nil, nil, err
	}
	return append(ch, line), code, nil
}

func cmdToken(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org token", flag.ContinueOnError)
	name := fs.String("name", "", "the new machine's `name` (required)")
	groups := fs.String("group", "", "its `groups`, comma separated (required)")
	machineID := fs.String("machine-id", "", "its machine `id`, carried in its certificate")
	rebind := fs.String("rebind", "", "an enrolled `name` to move to --machine-id")
	ttl := fs.Duration("ttl", time.Hour, "how long the token can be redeemed")
	bundle := fs.Bool("bundle", false, "print the join bundle (lines root, recovery and token) instead of the bare token: after an own relay's enrolment code (code <code>), the file nfltr login --code-file enrols and joins with")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	switch {
	case fs.NArg() != 0:
		return usageError{errors.New("no arguments")}
	case *rebind != "" && (*name != "" || *groups != "" || *machineID == ""):
		return usageError{errors.New("--rebind takes --machine-id and no --name or --group (the name keeps its groups)")}
	case *rebind == "" && (*name == "" || *groups == ""):
		return usageError{errors.New("--name and --group are required")}
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return err
	}
	var tok string
	switch {
	case iss.MemberLogState() != nil && *rebind != "": // the member log, not the issuer, says which key a name has
		return usageError{errors.New("--rebind: under the organisation's member log a machine joins again under a new name with a new code (nfltr org token --name NEW), its old name revoked (nfltr machines revoke OLD)")}
	case iss.MemberLogState() != nil: // a code this machine signs into the log (code.go)
		tok, _, err = makeCode(iss, e, CodeAsk{Name: *name, TTL: *ttl}, splitList(*groups), e.now())
	case *rebind != "":
		*name = *rebind
		tok, err = iss.MakeRebindToken(*rebind, *machineID, *ttl, e.now())
	default:
		tok, err = iss.MakeToken(*name, splitList(*groups), *machineID, *ttl, e.now())
	}
	if err != nil {
		return err
	}
	if *bundle {
		fmt.Fprint(e.stdout, formatJoinBundle(iss, tok))
	} else {
		fmt.Fprintln(e.stdout, tok)
	}
	fmt.Fprintf(e.stderr, "Single use, for %s, until %s. Provision it with the root %s and the recovery %s.\n",
		*name, e.now().Add(*ttl).UTC().Format(time.RFC3339), orgid.Fingerprint(iss.Root()), orgid.Fingerprint(iss.Recovery()))
	return nil
}

// revokeName revokes enrolled name in the issuer of dir: no renewal from
// now, and every unexpired certificate of it in a new CRL (nfltr machines
// revoke on the issuer's machine). Run again it is AlreadyRevoked, after
// finishing what an interrupted run left (the CRL, the member log).
func revokeName(e env, name string, now time.Time) error {
	dir := e.dir
	s, err := orgissuer.Lock(dir)
	if err != nil {
		return err
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return err
	}
	already := false
	if err := iss.Revoke(name, now); err != nil {
		if err.Error() == name+" is not enrolled" { // orgpki Issuer.revokeName's words (TestStatusListsTheOrganisationsMachines)
			return fmt.Errorf("%s is not a machine of the organisation: nfltr org status lists them", name)
		}
		if err.Error() != name+" is revoked already" { // orgpki Issuer.revokeName's words (TestRevokeAgainOnTheIssuerIsNothingToDo)
			return err
		}
		already = true
	}
	crl, err := iss.CRL(now)
	if err != nil {
		return err
	}
	if err := s.WriteCRL(crl, iss.Cert()); err != nil {
		return err
	}
	if _, err := adminRemove(iss, dir, name, now); err != nil {
		return fmt.Errorf("revoked %s at the issuer (the CRL lists it), not in the member log: %w", name, err)
	}
	stillLogged(e, iss, name)
	if already {
		return AlreadyRevoked{Name: name}
	}
	return nil
}

// stillLogged says so while the member log of iss names name: its
// certificate is revoked here, but this machine holds no admin's key to
// remove its entry with, and what name signs in the log (a code, an admin's
// checkpoint) counts until one does.
func stillLogged(e env, iss *orgpki.Issuer, name string) {
	st := iss.MemberLogState()
	if st == nil {
		return
	}
	for _, m := range st.Machines {
		if m.Machine == name {
			fmt.Fprintf(e.stderr, "%s's certificate is revoked, but the member log still names %s: this machine holds no admin's key to remove it. Next: nfltr machines revoke %s on an admin's machine\n", name, name, name)
			return
		}
	}
}

// rootFlagHelp is --root's help, the same for init and rotate.
const rootFlagHelp = "the root primary's `kind`: secure-enclave (a Mac's Secure Enclave, Touch ID per signature: the default where there is one) or file (a passphrase-encrypted file: the default elsewhere)"

// enclaveAvailable is nil where this machine has a Secure Enclave to keep
// the root in.
func enclaveAvailable(e env) error {
	se, ok := e.roots[orgpki.RootSecureEnclave].(interface{ available() error })
	if !ok {
		return secureenclave.ErrUnavailable
	}
	return se.available()
}

func cmdRotate(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org rotate", flag.ContinueOnError)
	var recFiles fileList
	fs.Var(&recFiles, "recovery-key-file", "a recovery key's `FILE`, - for stdin (required; give it twice, for both recovery keys: FILE's other half, FILE.2, is found by itself)")
	yes := fs.Bool("yes", false, "with both keys in an organisation made before v2.1.146: do not ask whether two keys replace its root from now on (scripts)")
	label := fs.String("key-label", "", "the new root's `label` (default: the current one with the date)")
	kindFlag := fs.String("root", "", rootFlagHelp)
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if len(recFiles) == 0 || fs.NArg() != 0 {
		return usageError{errors.New("--recovery-key-file is required")}
	}
	switch *kindFlag {
	case "", orgpki.RootFile:
	case orgpki.RootSecureEnclave:
		if err := enclaveAvailable(e); err != nil {
			return fmt.Errorf("%v, so it cannot keep the new root; nothing was made. nfltr org rotate --recovery-key-file FILE --root file keeps it in a passphrase-protected file", err)
		}
	default:
		return usageError{fmt.Errorf("--root %q: secure-enclave or file", *kindFlag)}
	}
	given, err := readRecoveryKeys(recFiles, e)
	if err != nil {
		return err
	}
	// The new root is made with the directory's lock released: its prompts
	// (a new passphrase twice, or the Secure Enclave's key) wait for the
	// owner, and the issuer service answers enrolments and renewals under
	// that lock meanwhile. Rotate checks the cross-certificate against the
	// root as it is once locked again.
	cur, err := func() (*orgpki.Issuer, error) {
		s, err := orgissuer.Lock(e.dir)
		if err != nil {
			return nil, err
		}
		defer s.Unlock()
		return s.Open()
	}()
	if err != nil {
		return err
	}
	recKey, second, err := rotators(cur, given, recFiles)
	if err != nil {
		return err
	}
	if second != nil && !cur.Keys().Joint && !*yes {
		if err := confirmTwo(e, "nfltr org rotate --recovery-key-file FILE --recovery-key-file FILE.2 --yes"); err != nil {
			return err
		}
	}
	now := e.now()
	if *label == "" {
		*label = cur.RootLabel() + "-" + now.UTC().Format("20060102T150405")
	}
	// --root names the new root's kind; else it keeps the root's, but where
	// the Enclave is not (the Mac holding the root lost, the issuer moved
	// off it) it is a passphrase-protected file: the only root this machine
	// can keep.
	kind := *kindFlag
	if kind == "" {
		kind = cur.RootKind()
		if kind == orgpki.RootSecureEnclave && enclaveAvailable(e) != nil {
			kind = orgpki.RootFile
			fmt.Fprintln(e.stderr, "This machine has no Secure Enclave: the new root is a passphrase-protected file here (to keep it in a Secure Enclave, run nfltr org rotate on a Mac with one).")
		}
	}
	keys, err := rootKeysOf(kind, e)
	if err != nil {
		return err
	}
	if cur.RootKind() == orgpki.RootSecureEnclave && kind == orgpki.RootFile {
		fmt.Fprintln(e.stderr, "The root leaves the Secure Enclave: the new root is a passphrase-protected file, a file that can be copied off this machine.")
	}
	created, err := keys.Create(*label, "rotate the organisation's root")
	if nt := (noTerminal{}); errors.As(err, &nt) {
		return fmt.Errorf("%w: run it at a terminal: nfltr org rotate --recovery-key-file FILE --root file; nothing was made", err)
	}
	if err != nil {
		return err
	}
	// One approval (passphrase or Touch ID) for the new root's signatures:
	// the access rules again, the new issuer, the log's checkpoint, and the
	// member log's checkpoint when the organisation has one.
	summary, n := "rotate the organisation's root: its access rules again, its new issuer (30 days), the log's checkpoint", 3
	if cur.MemberLogState() != nil {
		summary, n = summary+", the member log's checkpoint", 4
	}
	// A root whose key the passphrase just typed twice made signs them with
	// it: asked a third time, an Enter there left the organisation closed.
	root, ok := created.(batchSigner)
	if !ok {
		if root, err = keys.OpenBatch(*label, created.Public(), summary, n); err != nil {
			return err
		}
	}
	defer func() { _ = root.Close() }()
	cross, err := orgpki.CrossSign(cur.Recovery(), recKey, root.Public(), cur.Root(), now)
	if err != nil {
		return err
	}
	_, issKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	// ponytail: the new root's one approval for its signatures below (the
	// access rules again, its issuer, the log's checkpoint) is asked under
	// the lock; asking it released needs the org module to split Rotate as
	// it splits the issuer's renewal.
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return err
	}
	if err := orgissuer.WriteKey(s.Path(orgissuer.IssuerKeyFile+".new"), orgissuer.PEMIssuer, issKey, false); err != nil {
		return err
	}
	// The member log first: its rotate entry is what lets a machine take
	// the new root (one the issuer's log lacks is made good by the next
	// rotation).
	if err := iss.CheckRotate(cross); err != nil {
		return err
	}
	if ch := iss.MemberLog(); ch != nil {
		line, err := rotateEntry(ch, recKey, second, cross, now)
		if err != nil {
			return err
		}
		if _, err := iss.AppendLog(line, now); err != nil {
			return fmt.Errorf("the member log's rotate entry: %w", err)
		}
	}
	teststep.Here("org-rotate/issuer")
	if err := iss.Rotate(cross, *label, kind, root, issKey, iss.Groups(), now); err != nil {
		return fmt.Errorf("%w. The member log names the new root already, so machines let nobody in until this command is run again: run it now", err)
	}
	if iss.MemberLog() != nil {
		// The new root's checkpoint of the log, the batch's third signature:
		// a machine holds the old root's no longer (orgid: fail closed
		// until a newer one).
		p, err := iss.Policy() // signed again by the new root under its number; a version for a relay is not (nfltr org delegate)
		if err != nil {
			return err
		}
		cp, err := firstCheckpoint(root, iss.MemberLog(), orglog.Numbers{Rules: p.Number}, now)
		if err != nil {
			return err
		}
		if _, err := iss.TakeCheckpointAt(cp, now); err != nil {
			return fmt.Errorf("the new root's checkpoint: %w", err)
		}
		if err := s.WriteCheckpoint(cp); err != nil {
			return err
		}
	}
	if err := os.Rename(s.Path(orgissuer.IssuerKeyFile+".new"), s.Path(orgissuer.IssuerKeyFile)); err != nil {
		return err
	}
	// The rotation's record, for the organisations that work with this
	// one: the relay carries it too, but a relay can withhold it.
	record, recErr := writeRotation(e.dir, iss.MemberLog())
	fmt.Fprintf(e.stdout, "rotated: root %s (%s %q), certified by %s; a new issuer. Machines renew into it on their next contact.\n",
		orgid.Fingerprint(cross), iss.RootKind(), *label, whoRotated(second))
	if f, ok := keys.(fileRoot); ok {
		path, err := f.path(*label)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "Next: back up %s (the new root; keep its passphrase apart from it), then check the root with nfltr org status.\n", path)
	} else {
		fmt.Fprintln(e.stdout, "Next: nfltr org status shows the new root.")
	}
	if recErr != nil {
		// The rotation is done and is not run again for a file: the
		// record itself is printed, to save and send.
		if r := orgpki.RecordOfLog(iss.MemberLog()); r != nil {
			if b, err := json.Marshal(r); err == nil {
				fmt.Fprintf(e.stdout, "%s\n", b)
			}
		}
		return fmt.Errorf("the root is rotated, but %s was not written (%w). The line printed above is the rotation's record: save it to a file and send that file to the organisations that work with this one (nfltr org partner FILE there takes it). Do not rotate again for it", RotationFile, recErr)
	}
	if record != "" {
		rotationSaid(e.stdout, record)
	}
	return nil
}

// rootKind is init's root: the one --root names, else the Secure Enclave
// where this machine has one (Touch ID, no passphrase to keep), else the
// file root.
func rootKind(flag string, e env) (string, error) {
	switch flag {
	case orgpki.RootSecureEnclave, orgpki.RootFile:
		return flag, nil
	case "":
		if se, ok := e.roots[orgpki.RootSecureEnclave].(interface{ available() error }); ok && se.available() == nil {
			return orgpki.RootSecureEnclave, nil
		}
		return orgpki.RootFile, nil
	}
	return "", usageError{fmt.Errorf("--root %q: secure-enclave or file", flag)}
}

// rootKeysOf is the organisation's own kind of root: one per organisation,
// recorded at init.
func rootKeysOf(kind string, e env) (rootKeys, error) {
	keys := e.roots[kind]
	if keys == nil {
		return nil, fmt.Errorf("the organisation's root is of kind %q, which this nfltr does not know", kind)
	}
	return keys, nil
}

// cmdStatus is what an operator watches on the issuer's machine: when the
// CRL members read lapses, every organisation session in the fleet is
// refused (fail closed). It reads that CRL from the relay as a member
// does, since the issuer's own can be current while the relay refuses
// its publish.
func cmdStatus(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, `print the organisation's id as JSON ({"id": ...}): what a vendor's engineer passes to nfltr access request --org; on a member machine also the organisation status the relay holds (rules_status_*)`)
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{errors.New("usage: nfltr org status [--json]")}
	}
	if !orgissuer.Exists(e.dir) {
		switch {
		case isMember(e) && *asJSON:
			return statusJSON(e, "")
		case isMember(e):
			return memberStatus(e)
		}
		return orgissuer.ErrNoOrganisation
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	iss, err := s.Open()
	var lines [][]byte
	if err == nil {
		lines, err = s.Lines()
	}
	logFile := s.Path(orgissuer.LogFile)
	s.Unlock()
	if errors.Is(err, orgpki.ErrMoved) {
		return statusMoved(e)
	}
	if err != nil {
		return err
	}
	if *asJSON {
		return statusJSON(e, iss.OrgID())
	}
	logLine, entries, err := verifiedLog(lines, logFile)
	if err != nil {
		return err
	}
	now := e.now().UTC()
	served := orgenrol.Serving(e.dir)
	number, next := iss.LastCRL()
	until := iss.Cert().NotAfter.UTC()
	// root and recovery as nfltr org init prints them: what nfltr org join
	// --root/--recovery take.
	fmt.Fprintf(e.stdout, "organisation %s (a vendor's engineer passes it to nfltr access request --org)\nroot      %s\nrecovery  %s\nissuer certificate until %s (%s; nfltr org issuer renew before then)\nissuer key %s (what nfltr org issuer revoke takes, on the root's machine)\n",
		iss.OrgID(), orgid.Fingerprint(iss.Root()), orgid.Fingerprint(iss.Recovery()), until.Format(time.RFC3339), left(until, now), orgid.KeyFingerprint(iss.Cert().PublicKey))
	if l := rotatePosition(iss.MemberLog()); l != "" {
		fmt.Fprintln(e.stdout, l)
	}
	var problems []error
	over, stop := iss.Passed()
	unknown, stopped := passedLines(over, stop)
	for _, l := range append(keyLines(iss.Keys()), unknown...) {
		fmt.Fprintln(e.stdout, l)
	}
	if stopped != nil {
		problems = append(problems, stopped)
	}
	fmt.Fprintln(e.stdout, logLine)
	if p, err := iss.Policy(); err == nil { // the rules the issuer holds (nfltr access list: the relay's copy)
		fmt.Fprintf(e.stdout, "rules number %d\n", p.Number)
		for _, r := range p.Rules {
			fmt.Fprintf(e.stdout, "  %s may use %s/%s\n", r.Who, r.Where, r.Service)
		}
	}
	printMachines(e.stdout, iss.Roster(now), entries, iss.MemberLogState())
	if number == 0 {
		fmt.Fprintln(e.stdout, "CRL: none signed yet")
	} else {
		fmt.Fprintf(e.stdout, "CRL #%d next update %s (%s)\n", number, next.UTC().Format(time.RFC3339), left(next, now))
	}
	// The issuer signed its CRL within a publish round (CRLLife before its
	// NextUpdate): one the relay does not hold yet may be on its way.
	signedNow := now.Sub(next.Add(-orgpki.CRLLife)) <= orgenrol.PublishGrace
	switch pubNumber, pubNext, err := publishedCRL(e, iss.Root(), now); {
	case errors.Is(err, orgenrol.ErrNoMessage) && number != 0 && served && signedNow:
		fmt.Fprintf(e.stdout, "published CRL: none yet: CRL #%d is on its way to the relay (until it is there, members may refuse sessions)\n", number)
	case err != nil:
		fmt.Fprintf(e.stdout, "published CRL: %v\n", err)
		if number != 0 {
			problems = append(problems, fmt.Errorf("the published CRL is not known (%w): members may be refusing every organisation session", err))
		}
	default:
		fmt.Fprintf(e.stdout, "published CRL #%d next update %s (%s)\n", pubNumber, pubNext.UTC().Format(time.RFC3339), left(pubNext, now))
		if err := orgenrol.PublishedLate(pubNext, now); err != nil {
			problems = append(problems, err)
		}
		if pubNumber < number && !signedNow {
			problems = append(problems, fmt.Errorf("the published CRL #%d lags the issuer's #%d: its publish is not reaching the relay", pubNumber, number))
		}
	}
	if p, ok := orgenrol.PublishFailing(e.dir); ok && served {
		fmt.Fprintf(e.stdout, "publish: failing since %s: %s\n", p.Since.UTC().Format(time.RFC3339), p.Error)
		problems = append(problems, fmt.Errorf("the issuer's publish has failed since %s: %s", p.Since.UTC().Format(time.RFC3339), p.Error))
	}
	switch {
	case served:
		fmt.Fprintln(e.stdout, "served: yes (by nfltr on this machine: its service, or nfltr up)")
	case agentsvc.Installed():
		fmt.Fprintln(e.stdout, "served: no (nfltr daemon is installed here but does not serve it: nfltr daemon status, then its log)")
	default:
		fmt.Fprintln(e.stdout, "served: no ("+agentsvc.NotInstalled+")")
	}
	switch {
	case number != 0 && !now.Before(next):
		problems = append(problems, errors.New("the CRL has lapsed: every organisation session is refused until the issuer publishes a new one"))
	case !served:
		problems = append(problems, errors.New("no process serves the issuer: the CRL lapses at its next update"))
	}
	var warnings []string
	line, w, p := transportcli.HostedStatus(e.dir, now) // a hosted organisation's version (nfltr org delegate)
	if line != "" {
		fmt.Fprintln(e.stdout, line)
	}
	if p != nil {
		problems = append(problems, p)
	}
	if w != "" {
		warnings = append(warnings, w)
	}
	if w, err := transportcli.IssuerExpiry(until, now); err != nil {
		problems = append(problems, err)
	} else if w != "" {
		warnings = append(warnings, w)
	}
	force, err := inForce(iss, filepath.Join(e.dir, orgissuer.VersionFile))
	if err != nil {
		return err
	}
	cw, cp := checkpointStatus(e.stdout, iss.Checkpoint(), force, now)
	if cp == nil && cw != "" {
		warnings = append(warnings, cw)
	}
	problems = append(problems, cp...)
	apart, unfinished := logGaps(iss.LogGaps())
	problems, warnings = append(problems, apart...), append(warnings, unfinished...)
	gaps, less := roleGaps(iss.People(), iss.MemberLogState())
	for _, g := range gaps {
		problems = append(problems, errors.New(g))
	}
	warnings = append(warnings, less...)
	for _, l := range partnerLines(e, now) {
		fmt.Fprintln(e.stdout, l)
	}
	for _, l := range []string{RecoveryReminder(e.dir), AloneReminder(e.dir, now)} {
		if l != "" {
			warnings = append(warnings, l)
		}
	}
	for _, w := range warnings {
		fmt.Fprintln(e.stderr, "Warning: "+w)
	}
	return errors.Join(problems...)
}

// isMember: this machine is enrolled in an organisation (orgmachine.Dir
// of the config directory holds its certificate).
// memberStatus is nfltr org status on a member machine: its organisation,
// this machine's certificate in it and the organisation status the relay
// holds; the whole organisation (root, issuer, machines) is on the
// issuer's machine.
func memberStatus(e env) error {
	m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
	if err != nil {
		return err
	}
	cert, _ := m.Current()
	fmt.Fprintf(e.stdout, "organisation %s: this machine is a member, %s (groups %s) until %s\n",
		m.OrgID(), cert.Subject.CommonName, strings.Join(cert.Subject.OrganizationalUnit, ","), cert.NotAfter.UTC().Format(time.RFC3339))
	unknown, stopped := passedLines(m.Verifier().Passed())
	for _, l := range append(keyLines(m.Verifier().Keys()), unknown...) {
		fmt.Fprintln(e.stdout, l)
	}
	if stopped != nil {
		return stopped
	}
	newest := m.Verifier().Newest()
	fmt.Fprintf(e.stdout, "newest signed by the root, as this machine was shown: %s\n", numbers(newest))
	if err := m.Verifier().CheckpointFault(e.now()); err != nil { // no failure: its next session asks the relay for a newer one
		fmt.Fprintf(e.stdout, "this machine admits no one with the checkpoint it holds: %v\nIt takes a newer one when a session opens or its service starts again.\n", err)
	}
	at, issuer, problem, err := readRulesStatus(e)
	switch {
	case err != nil && problem == "invalid":
		return fmt.Errorf("the organisation's status on the relay is refused (%w); on the issuer's machine nfltr org status says which rules are in force", err)
	case err != nil:
		return fmt.Errorf("the organisation's status is not read from the relay (%w): nfltr status checks this machine and its relay", err)
	}
	fmt.Fprintf(e.stdout, "rules status signed %s by issuer %s\nThe organisation's root, issuer and machines: nfltr org status on its issuer's machine.\n",
		at.UTC().Format(time.RFC3339), issuer.key)
	for _, l := range partnerLines(e, e.now()) {
		fmt.Fprintln(e.stdout, l)
	}
	if m.VersionBehind() {
		return m.RulesBehind()
	}
	return nil
}

// onMember is err said to a member machine: one the organisation's root is
// not on, whose way on is that machine, never nfltr org init here.
func onMember(err error, e env) error {
	if !errors.Is(err, orgissuer.ErrNoOrganisation) || !isMember(e) {
		return err
	}
	return errors.New("this machine is a member of its organisation, and this runs on the machine that holds the organisation's root and issuer (the owner's, where nfltr org init ran; nfltr org status here names the organisation); nothing was changed")
}

func isMember(e env) bool {
	_, err := os.Stat(filepath.Join(e.dir, "machine", orgmachine.CertFile))
	return err == nil
}

// statusJSON is status --json: the organisation's id (id: the issuer's,
// else this member machine's) and, on a member machine, the organisation's
// signed status as the relay holds it, read as this machine reads it: when
// its issuer signed it (rules_status_signed_at; the issuer signs one at
// least every copy round, so an old one is an issuer that stopped signing)
// and that issuer's
// key, or why none was taken (rules_status_problem: "unreachable", the
// relay not read or holding none; "invalid", one the machine's rules check
// (orgid.Rules.Take) refuses: its signature, organisation, issuer or
// life). It exits 0 either way: the id is printed.
func statusJSON(e env, id string) error {
	out := struct {
		ID       string `json:"id"`
		SignedAt string `json:"rules_status_signed_at,omitempty"`
		Issuer   string `json:"rules_status_issuer,omitempty"`
		Problem  string `json:"rules_status_problem,omitempty"`
		Error    string `json:"rules_status_error,omitempty"`
	}{ID: id}
	if isMember(e) {
		at, issuer, problem, err := readRulesStatus(e)
		if out.ID == "" {
			out.ID = issuer.orgID
		}
		if err != nil {
			out.Problem, out.Error = problem, err.Error()
		} else {
			out.SignedAt, out.Issuer = at.UTC().Format(time.RFC3339), issuer.key
		}
	}
	return json.NewEncoder(e.stdout).Encode(out)
}

type statusSigner struct{ orgID, key string }

// readRulesStatus reads the relay's copy of the organisation's status as
// this member machine does (readSelf, readMember) and checks it as its agent takes
// one (orgid.Rules.Take, under the machine's verifier: the root it pins,
// the issuers in force): its signed time and issuer key, else the
// problem ("unreachable" or "invalid") and why.
func readRulesStatus(e env) (time.Time, statusSigner, string, error) {
	id, err := orgid.Load(filepath.Join(e.dir, "machine")) // orgmachine.Dir of the config directory
	if err != nil {
		return time.Time{}, statusSigner{}, "unreachable", err
	}
	pins := orgpki.Pins{OrgID: id.OrgID(), Root: id.Verifier().Root()}
	who := statusSigner{orgID: pins.OrgID}
	mb, err := e.mailbox()
	if err != nil {
		return time.Time{}, who, "unreachable", err
	}
	sr, ok := mb.(statusReader)
	if !ok {
		return time.Time{}, who, "unreachable", errors.New("this relay client holds no organisation status")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw, err := sr.OrgStatus(ctx, pins.OrgID)
	if err == nil && raw == nil {
		err = errors.New("the relay holds no status of this organisation")
	}
	if err != nil {
		return time.Time{}, who, "unreachable", err
	}
	st, err := checkStatus(raw, pins)
	var iss *x509.Certificate
	if err == nil {
		iss, err = x509.ParseCertificate(st.Issuer)
	}
	if err == nil {
		var r orgid.Rules
		_, err = r.Take(raw, id.Verifier(), e.now())
	}
	if err != nil {
		return time.Time{}, who, "invalid", err
	}
	who.key = orgid.KeyFingerprint(iss.PublicKey)
	return st.At, who, "", nil
}

// verifiedLog is status's line of the issuer's hash-chained log, file,
// once its chain and every signature verify: the entries, the head and the
// last root checkpoint (the monthly issuer renewal's). The log's acts are
// its file's JSON lines.
func verifiedLog(lines [][]byte, file string) (string, []orgpki.Entry, error) {
	entries, head, err := orgpki.VerifyLog(lines)
	if err != nil {
		return "", nil, fmt.Errorf("the issuer's log %s: %w", file, err)
	}
	last := "none"
	for _, en := range entries {
		if en.Act == orgpki.ActCheckpoint && en.RootSig != nil {
			last = en.Time.UTC().Format(time.RFC3339)
		}
	}
	return fmt.Sprintf("log: verified %d entries; head %s; last root checkpoint %s (%s)", len(entries), head, last, file), entries, nil
}

// printMachines is org status's list of the organisation's machines: every
// name the issuer's log issued, its person and groups, what it may do (the
// powers its entry in the member log st names, "all" for every one, and
// whether the root delegated its key; "-": revoked, or not in the log), live (live: the
// issuer's roster, not revoked and unexpired), revoked, or expired.
// Nothing secret: no key, serial or token.
func printMachines(w io.Writer, live []orgpki.RosterMachine, entries []orgpki.Entry, st *orglog.State) {
	type machine struct {
		person  string
		groups  []string
		revoked bool
	}
	ms := map[string]*machine{}
	for _, en := range entries {
		switch en.Act {
		case orgpki.ActIssued, orgpki.ActRenewed, orgpki.ActRebound, orgpki.ActAdopted:
			ms[en.Name] = &machine{person: en.Person, groups: en.Groups}
		case orgpki.ActRegrouped:
			if m := ms[en.Name]; m != nil {
				m.groups = en.Groups
			}
		case orgpki.ActRevoked:
			for name, m := range ms {
				if name == en.Name || en.Person != "" && m.person == en.Person || slices.ContainsFunc(en.Filed, func(f orgpki.Filed) bool { return f.Name == name }) {
					m.revoked = true
				}
			}
		}
	}
	may := map[string]string{}
	if st != nil {
		for key, m := range st.Machines {
			does := strings.ReplaceAll(mayText(m.May), " ", "")
			if len(m.May) == len(orglog.Powers()) {
				does = "all"
			} else if _, admin := st.Admins[key]; admin {
				does += " (an admin key)" // the log takes its codes and removals; the relay reads its entry's powers
			}
			may[m.Machine] = does
		}
	}
	state := map[string]string{}
	for _, m := range live {
		ms[m.Machine] = &machine{person: m.Person, groups: m.Groups}
		state[m.Machine] = "live"
	}
	fmt.Fprintf(w, "machines (%d live; nfltr machines revoke <name> ends one):\n", len(live))
	for _, name := range slices.Sorted(maps.Keys(ms)) {
		m, is := ms[name], state[name]
		switch {
		case is != "":
		case m.revoked:
			is, may[name] = "revoked", ""
		default:
			is = "expired"
		}
		person := cmp.Or(m.person, "owner")                                                // a token's name: the owner's
		if strings.HasPrefix(person, "owner@") && strings.HasSuffix(person, ".internal") { // ownerPerson: the owner's code's leaf names it
			person = "owner"
		}
		fmt.Fprintf(w, "  %-20s person %-24s groups %-16s may %-14s %s\n", name, person, strings.Join(m.groups, ","), cmp.Or(may[name], "-"), is)
	}
}

// publishedCRL is the CRL of root's organisation as members read it from
// the relay: refused unless its issuer certificate verifies under root at
// now, as members check it.
func publishedCRL(e env, root *x509.Certificate, now time.Time) (int64, time.Time, error) {
	mb, err := e.mailbox()
	if err != nil {
		return 0, time.Time{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return orgenrol.PublishedCRL(ctx, transportcli.DeclareOrg(mb, mailboxclient.ShareMember), root, now)
}

// left is t relative to now, for a status line.
func left(t, now time.Time) string {
	if d := t.Sub(now).Round(time.Minute); d > 0 {
		return "in " + d.String()
	}
	return "passed"
}

func cmdJoin(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org join", flag.ContinueOnError)
	root := fs.String("root", os.Getenv("NFLTR_ORG_ROOT"), "the organisation root's `fingerprint`, sha256:... (default $NFLTR_ORG_ROOT)")
	rec := fs.String("recovery", os.Getenv("NFLTR_ORG_RECOVERY"), "its recovery key's `fingerprint` (default $NFLTR_ORG_RECOVERY)")
	tokenFile := fs.String("token-file", "", "the single-use token's `file`, - for stdin (required)")
	wait := fs.Duration("wait", orgenrol.AnswerWait, "how long to wait for the issuer (nfltr up)")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	dir := filepath.Join(e.dir, "machine") // orgmachine.Dir of the config directory
	_, enrolled := os.Stat(filepath.Join(dir, orgmachine.CertFile))
	if *root == "" || *rec == "" || *tokenFile == "" || fs.NArg() != 0 {
		return usageError{errors.New("--root, --recovery and --token-file are required")}
	}
	var data []byte
	var err error
	if *tokenFile == "-" {
		data, err = io.ReadAll(io.LimitReader(e.stdin, 4<<10))
	} else {
		data, err = os.ReadFile(*tokenFile) // #nosec G304 -- the operator names the token file
	}
	if err != nil {
		return err
	}
	if enrolled == nil {
		var outOfLog func(*orgmachine.Machine) bool
		if orgID, _, _, ok, err := parseCode(string(data)); ok && err == nil {
			outOfLog = codeOutOfLog(orgID, e, min(orgenrol.AnswerWait, *wait))
		}
		aside, serr := setAsideDead(dir, e.now(), outOfLog)
		if serr != nil {
			return errors.Join(fmt.Errorf("this machine is enrolled already (%s)", dir), serr)
		}
		if aside == "" {
			if _, _, name, ok, err := parseCode(string(data)); ok && err == nil && name != "" {
				if m, err := orgmachine.Open(dir); err == nil {
					if cur, _ := m.Current(); cur != nil && cur.Subject.CommonName != name {
						fmt.Fprintf(e.stderr, "The code for %s was not spent: it still joins %s until it expires.\n", name, name)
					}
				}
			}
			return fmt.Errorf("%w (%s); %s", errEnrolled, dir, revokedWayBack(dir))
		}
		fmt.Fprintf(e.stderr, "set aside the old enrolment (expired, or not in the organisation's member log) at %s\n", aside)
	}
	mb, err := e.mailbox()
	if err != nil {
		return err
	}
	pins := orgenrol.Pins{Root: *root, Recovery: *rec, MachineID: relayMachineID(filepath.Dir(e.dir))}
	if orgID, code, name, ok, err := parseCode(string(data)); ok { // a code: the machine's redeem entry
		if err != nil {
			return err
		}
		if strings.HasSuffix(name, "*") { // the code's text names no one machine: this machine's own name is asked for
			self := ""
			if e.self != nil {
				self, _ = e.self()
			}
			if self == "" {
				return fmt.Errorf("this code is for machines named %s, and this machine has no name yet: nfltr join --machine NAME with a name that begins so; nothing was changed", name)
			}
			name = self
		}
		// The signed code entry says what the code makes of this machine,
		// and which names it takes, before the code's key signs anything.
		j, err := orgenrol.JoinByCodeReviewed(context.Background(), transportcli.DeclareOrg(mb, mailboxclient.ShareMember), dir, pins, orgID, code, name, reviewCode(e, orgID, name), *wait, e.now)
		if err != nil {
			return codeRefusal(err, name)
		}
		fmt.Fprintf(e.stdout, "enrolled as %s (groups %s) until %s; %s\n",
			j.Cert.Subject.CommonName, strings.Join(j.Cert.Subject.OrganizationalUnit, ","), j.Cert.NotAfter.UTC().Format(time.RFC3339), joinedNext(e, j.Cert.Subject.CommonName, false))
		linkPersonMachine(e, dir, j.Cert)
		return nil
	}
	j, err := orgenrol.Join(context.Background(), transportcli.DeclareOrg(mb, mailboxclient.ShareMember), dir, pins, strings.TrimSpace(string(data)), *wait, e.now)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "enrolled as %s (groups %s) until %s; %s\n",
		j.Cert.Subject.CommonName, strings.Join(j.Cert.Subject.OrganizationalUnit, ","), j.Cert.NotAfter.UTC().Format(time.RFC3339), joinedNext(e, j.Cert.Subject.CommonName, false))
	linkPersonMachine(e, dir, j.Cert)
	return nil
}

// linkPersonMachine links this relay machine to the person a code's or
// token's leaf (cert, enrolled in dir) names, as an invite's join does:
// the relay's admin follows the person, and a machine linked to no person
// does no admin task (the owner's rule: admin follows the person). The owner's code's
// leaf names the owner; a leaf naming no person has nothing to link.
func linkPersonMachine(e env, dir string, cert *x509.Certificate) {
	if len(cert.EmailAddresses) != 1 {
		return
	}
	m, err := orgmachine.Open(dir)
	if err != nil {
		return
	}
	_, key := m.Current()
	linkRelay(e, dir, m.OrgID(), cert, key)
}

// revokedWayBack is how a machine whose enrolment was revoked (or
// expired) joins its organisation again: a revoked or enrolled name is
// never certified again (code.go), and a code's join sets aside an
// enrolment that expired or the member log no longer admits
// (setAsideDead, codeOutOfLog).
func revokedWayBack(dir string) string {
	return "if this machine was revoked or its certificate expired, it joins again: " + machinecli.OrgWayBack(dir)
}

// joinedNext ends a join's success line: what renews the enrolment and
// the next step. A join at a terminal (a person's) installs the service
// when none is, as nfltr org init does: a machine without it lapses a
// day later; with no terminal it names nfltr daemon install. A machine
// whose relay name the organisation gave another machine before has two
// names: it is said here, once, with what each does; it cannot serve yet
// (transportcli.CheckOrgName). invited: a person's machine, who came to
// use something, so the next step is that; so it is for two names.
func joinedNext(e env, name string, invited bool) string {
	installed := agentsvc.Installed
	if e.installed != nil {
		installed = e.installed
	}
	daemon := "nfltr daemon install renews it (no service is installed here yet)"
	switch {
	case installed():
		daemon = "the nfltr daemon (installed here) renews it"
	case e.daemon != nil && e.tty != nil && e.tty():
		if err := e.daemon(io.Discard); err != nil {
			daemon = fmt.Sprintf("%s renews it (installing its service here failed: %v)", agentsvc.Next(err), err)
		} else {
			daemon = "this machine's nfltr service renews it, installed now (nfltr daemon status)"
		}
	}
	const use = "\nNext: nfltr services lists what is online; nfltr pipe <machine>/<service> (or nfltr forward) uses what a rule lets you use."
	if e.self != nil {
		if self, err := e.self(); err == nil && self != name {
			return daemon + fmt.Sprintf("\nThis machine is %s in the organisation and %s at the relay: the organisation gave the name %s to a machine before, or keeps it for another one. nfltr machines revoke takes either name.", name, self, self) + use
		}
	}
	if invited {
		return daemon + use
	}
	return daemon + "\nNext: nfltr serve <service> --forward <host:port> serves a service of this machine to the organisation."
}

// atTerminal reports whether standard input and error are terminals.
func atTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd())) // #nosec G115 -- file descriptors
}

// HelpDoc is the registry help of `nfltr org`.
func HelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr org init|issuer renew|issuer sign|rotate|recovery-key|partner|status|move|sso|audit-sink|export|diff|apply ...",
		Examples: []string{
			"nfltr org init --groups web,db --recovery-out /Volumes/USB/recovery.key   Root (Secure Enclave on a Mac, else a file), recovery key, issuer",
			"nfltr org issuer renew                                                    Monthly: the issuer for 30 more days (the passphrase)",
			"nfltr org issuer renew --request-out req.json                             Monthly, root elsewhere: the issuer's renewal request",
			"nfltr org issuer sign --request req.json --answer-out ans.json            On the root's machine: answer it (the passphrase)",
			"nfltr org issuer renew --answer ans.json                                  Back on the issuer's machine: install the answer",
			"nfltr org rotate --recovery-key-file -                                    A new root, by both recovery keys; writes rotation.json to send to the organisations that work with this one",
			"nfltr org recovery-key --keep /Volumes/USB/recovery.key                   The other recovery key is lost or stolen: a new one in place of it, signed by the root and this one",
			"nfltr org partner rotation.json                                          On a machine that works with another organisation: take the record file of its root rotation, sent by its owner",
			"nfltr org status                                                          The issuer's certificate, the root's rotate position, the machines, its CRL, the CRL members read, whether it is served, and the roots held of other organisations",
			"nfltr org move receive --root sha256:...                                  On the new machine: a receive key, then the organisation from the relay",
			"nfltr org move send --to nfltr-move1:...                                  On the old machine: fence its issuer and send the organisation, sealed",
			"nfltr org move finish                                                     On the old machine, once the new one serves: delete the moved issuer key",
			"nfltr org sso add --id google --issuer https://accounts.google.com --client-id ID --groups staff   People you invite sign in with Google",
			"nfltr org export > organisation.yaml                                      The organisation as one file, to keep in git",
			"nfltr org diff organisation.yaml                                          What the file would change (exit 0: nothing, 1: something)",
			"nfltr org apply organisation.yaml                                         Make it so, after one question and one approval",
		},
		Footer: []string{"On a Mac with a Secure Enclave the root primary is a key made in it that never leaves it: every signature asks Touch ID (or the login password), and the organisation's directory holds only its reference, which no other Mac can use. Elsewhere (or with --root file) it is a passphrase-encrypted file in that directory, 0600, asked for its passphrase on the terminal at every signature. Machines enrol and renew with the issuer, which signs without a touch."},
	}
}

// flagSet reports whether the command line set the flag name.
func flagSet(fs *flag.FlagSet, name string) (set bool) {
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}
