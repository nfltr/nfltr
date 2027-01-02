// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr join: a person's first machine joins the organisation by the
// invite they were sent. The person signs in at the organisation's IdP in the
// browser (relay client/appenrol SignIn: PKCE, loopback), the ID token's
// nonce naming this machine's two keys; the machine proves the invite over
// them (orgpki ProveInvite: the invite itself never leaves it) and the
// issuer answers with the organisation certificate (orgenrol.JoinSignIn).
// The invite is read at a prompt, from a file or stdin, never from argv,
// which other users of the machine can read.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/appenrol"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// signInWait bounds the person's sign-in in the browser.
const signInWait = 10 * time.Minute

// inviteBundle is what nfltr people invite prints and nfltr join reads:
// the invite (the secret), the organisation's root and recovery
// fingerprints (what this machine trusts), and the sign-in rule with its
// IdP and client id (where the person signs in), and, on a relay you run,
// the relay code that admits the person's machine to it, or, when the
// inviter's machine mints none, the relay's address alone (Relay, a machine
// code's encoding either way; "" none: nfltr.xyz).
type inviteBundle struct {
	Invite, Root, Recovery, Rule, IdP, Client, Relay string
}

var inviteKeys = []string{"invite", "root", "recovery", "sign-in", "idp", "client"}

func formatInvite(b inviteBundle) string {
	relay := ""
	if b.Relay != "" {
		relay = " relay " + b.Relay
	}
	return fmt.Sprintf("invite %s root %s recovery %s sign-in %s idp %s client %s%s\n", b.Invite, b.Root, b.Recovery, b.Rule, b.IdP, b.Client, relay)
}

// parseInviteBundle reads the pairs of an invite's text, on one line or
// several; a missing, repeated or unknown key refuses it.
func parseInviteBundle(data []byte) (inviteBundle, error) {
	f := strings.Fields(string(data))
	bad := errors.New("not an nfltr code or invite: paste the whole text you were sent. A code (nfltr machines add, nfltr-relay machines code) starts with " + MachineCodePrefix + " and an invite (nfltr people invite) with \"invite nfltr-org-invite-v1.\"; nothing was changed")
	if len(f) > 0 && f[0] == "invite" {
		bad = errors.New("not a whole nfltr invite: paste the whole text you were sent (it starts with \"invite nfltr-org-invite-v1.\"); nothing was changed")
	}
	if len(f)%2 != 0 {
		return inviteBundle{}, bad
	}
	v := map[string]string{}
	for i := 0; i < len(f); i += 2 {
		if _, dup := v[f[i]]; dup {
			return inviteBundle{}, bad
		}
		v[f[i]] = f[i+1]
	}
	for _, k := range inviteKeys {
		if v[k] == "" {
			return inviteBundle{}, bad
		}
	}
	_, relay := v["relay"]
	if len(v) != len(inviteKeys)+map[bool]int{true: 1}[relay] {
		return inviteBundle{}, bad
	}
	b := inviteBundle{Invite: v["invite"], Root: v["root"], Recovery: v["recovery"], Rule: v["sign-in"], IdP: v["idp"], Client: v["client"], Relay: v["relay"]}
	if relay {
		if _, err := inviteRelay(b); err != nil {
			return inviteBundle{}, bad
		}
	}
	if _, err := orgpki.InviteOrgID(b.Invite); err != nil {
		return inviteBundle{}, bad
	}
	return b, nil
}

// JoinCmd is `nfltr join`; joinCode joins with a machine code (nfltr
// machines add's: the relay enrolment, then the organisation's), which the
// caller owns (config: it enrols this machine at the relay first);
// enrolCode enrols it by an invite's relay code.
func JoinCmd(joinCode func(text []byte, replaceOrg bool, machine string, stdout, stderr io.Writer) error,
	enrolCode func(text []byte, machine string, stderr io.Writer) error) func([]string) int {
	return func(args []string) int {
		e := defaultEnv()
		e.joinCode, e.enrolCode, e.confirm = joinCode, enrolCode, stdinConfirm
		return runJoin(args, e)
	}
}

func runJoin(args []string, e env) int {
	err := cmdJoinInvite(args, e)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(e.stderr, "nfltr join: %v\n", err)
		if _, ok := errors.AsType[usageError](err); ok {
			return 2
		}
		return 1
	}
	return 0
}

func cmdJoinInvite(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr join", flag.ContinueOnError)
	file := fs.String("code-file", "", "read the code (nfltr machines add's) or the invite from `FILE`, - for stdin (default: a prompt on the terminal)")
	fs.StringVar(file, "invite-file", "", "the same as --code-file")
	wait := fs.Duration("wait", orgenrol.AnswerWait, "how long to wait for the organisation's issuer to answer an invite")
	replaceOrg := fs.Bool("replace-org", false, "replace this machine's organisation of one (nfltr login made it; no other member, code, invite or grant) without asking: for a join with no terminal")
	machine := fs.String("machine", "", "this machine's `name`: at the relay, for a relay's code (nfltr-relay machines code; default: asked at a terminal, the host name offered, else the code's name); in the organisation, for a code made for several names (nfltr machines add 'NAME*'; default: its name at the relay)")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if *machine != "" && !identity.ValidMachineName(*machine) {
		return usageError{fmt.Errorf("--machine %q: a machine name is 1-63 lower-case letters, digits and '-', not starting or ending with '-'; nothing was changed", *machine)}
	}
	var data []byte
	switch {
	case fs.NArg() == 1 && *file == "": // a relay's sign-in link: public, no code
		if m, err := ParseMachineCode([]byte(fs.Arg(0))); err != nil || !m.IsRelayLink() {
			return usageError{errors.New("the argument is a relay's sign-in link (nfltr-relay machines link); a code is never an argument (other users of this machine can read a command line): run nfltr join and paste it at the prompt, or nfltr join --code-file FILE|-")}
		}
		data = []byte(fs.Arg(0))
	case fs.NArg() != 0:
		return usageError{errors.New("the code is never an argument (other users of this machine can read a command line): run nfltr join and paste it at the prompt, or nfltr join --code-file FILE|-")}
	default:
		var err error
		if data, err = readInvite(*file, e); errors.Is(err, os.ErrNotExist) && *file != "" {
			return noCodeFile(*file, e)
		} else if err != nil {
			return err
		}
	}
	if IsMachineCode(data) {
		if e.joinCode == nil {
			return errors.New("this nfltr joins no machine code here")
		}
		return e.joinCode(data, *replaceOrg, *machine, e.stdout, e.stderr)
	}
	b, err := parseInviteBundle(data)
	if err != nil {
		return err
	}
	orgID, _ := orgpki.InviteOrgID(b.Invite)
	resumeReplace(e.dir)
	aside, _, err := prepareReplace(e, orgID, *replaceOrg)
	if err != nil {
		return err
	}
	orgDir := e.dir
	if aside != "" { // join beside the organisation of one, then swap (replace.go)
		orgDir += joiningSuffix
	}
	dir := filepath.Join(orgDir, "machine") // orgmachine.Dir of the config directory
	old, _ := orgmachine.Open(dir)          // an enrolment here, perhaps revoked
	// The invite's relay code admits this machine to the inviter's relay
	// first, unless it holds a relay account already; an invite naming
	// only its relay needs a code from that relay's operator.
	// A machine that was revoked holds one the relay refuses: the code makes
	// a new one.
	r, _ := inviteRelay(b)
	if first := relayMachineID(filepath.Dir(e.dir)) == ""; r.Relay != "" && (first || old != nil && r.Code != "") {
		if r.Code == "" {
			return fmt.Errorf("this machine has no relay account, and the invite names relay %s without a code: ask whoever invited you for a relay code for this machine (on the relay: nfltr-relay machines code --name NAME), then run nfltr login --join INVITE --code-file CODE (it enrols this machine there, then joins); nothing was changed", r.Relay)
		}
		if e.enrolCode == nil {
			return errors.New("this nfltr enrols no machine at a relay here")
		}
		if err := e.enrolCode([]byte(b.Relay), *machine, e.stderr); err != nil && (first || !errors.Is(err, ErrAtRelay)) {
			return fmt.Errorf("the invite's relay enrolment: %w (its relay code lasts an hour, the invite a week: ask whoever invited you for a new relay code, then run nfltr login --join INVITE --code-file CODE)", err)
		}
	}
	if old != nil {
		gone, err := setAsideDead(dir, e.now(), codeOutOfLog(orgID, e, min(orgenrol.AnswerWait, *wait)))
		if err != nil {
			return err
		}
		if gone == "" {
			linkOnUp(e) // a relay enrolment made above is this enrolment's person's
			return fmt.Errorf("this machine is in organisation %s already (%s): one organisation per machine. nfltr status says whether it still works; to join by this invite instead, leave first (nfltr logout), then run nfltr join again; the invite was not used", old.OrgID(), dir)
		}
		fmt.Fprintf(e.stderr, "set aside the old enrolment (expired, or not in the organisation's member log) at %s\n", gone)
	}
	mb, err := e.mailbox()
	if err != nil {
		return err
	}
	relayKey, err := e.relayKey()
	if err != nil {
		return fmt.Errorf("this machine has no relay account yet (%v): run nfltr login --join - and paste the same invite (it signs this machine in, then joins; it makes no organisation of one)", err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), signInWait)
	defer cancel()
	token, err := appenrol.SignIn(ctx, appenrol.SignInConfig{Issuer: b.IdP, ClientID: b.Client, RelayKey: relayKey, OrgKey: key.Public(), Open: e.open})
	if err != nil {
		return fmt.Errorf("the sign-in at %s: %w (run nfltr join again)", b.IdP, err)
	}
	// One name for one machine: the organisation's is the relay's, which
	// people see, dial and revoke. One the member log gave before takes a
	// number (orgenrol.FreeName; joinedNext says so).
	name := "nfltr-" // no relay name known: the first free nfltr-<n>
	if e.self != nil {
		if self, err := e.self(); err == nil && self != "" {
			name = self
		}
	}
	cert, err := orgenrol.JoinSignIn(context.Background(), transportcli.DeclareOrg(mb, mailboxclient.ShareMember), dir, orgenrol.Pins{Root: b.Root, Recovery: b.Recovery, Name: name}, orgID, b.Rule, token, b.Invite, key, relayKey, *wait, e.now)
	if errors.Is(err, orgenrol.ErrIssuerRefused) {
		return fmt.Errorf("%w (sign in with the account the invite is for, or ask whoever invited you for a new invite)", err)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "joined organisation %s as %s (%s) until %s; %s\n",
		orgID, strings.Join(cert.EmailAddresses, ","), cert.Subject.CommonName, cert.NotAfter.UTC().Format(time.RFC3339), joinedNext(e, cert.Subject.CommonName, true))
	linkRelay(e, dir, orgID, cert, key)
	if aside != "" {
		return finishReplace(e.dir, aside, e.stdout)
	}
	return nil
}

// ErrAtRelay: a relay code for a machine its relay enrolled already, and
// still accepts.
var ErrAtRelay = errors.New("this machine is enrolled at that relay already; nothing was changed")

// readInvite is the invite's text from file (- stdin) or, with none, the
// terminal's prompt (not echoed).
func readInvite(file string, e env) ([]byte, error) {
	switch file {
	case "":
		b, err := e.prompt("Paste the code or invite you were sent: ")
		if errors.As(err, new(noTerminal)) {
			return nil, fmt.Errorf("%w: give it in a file, nfltr join --code-file FILE (or --code-file - on stdin); nothing was changed", err)
		}
		return b, err
	case "-":
		if e.typed != nil && e.typed(e.stdin) {
			return readInvite("", e)
		}
		return io.ReadAll(io.LimitReader(e.stdin, 8<<10))
	}
	return os.ReadFile(file) // #nosec G304 -- the person names the invite's file
}

// noCodeFile is nfltr join's end when its code file does not exist: a
// machine in an organisation keeps its enrolment (a container that starts
// again runs the same join after its code's Secret was deleted); any
// other needs a code.
func noCodeFile(file string, e env) error {
	m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
	if err != nil {
		return fmt.Errorf("the code file %s does not exist, and this machine is in no organisation: nfltr machines add NAME on a machine in the organisation makes a code; put it in that file and run nfltr join again; nothing was changed", file)
	}
	cert, _ := m.Current()
	fmt.Fprintf(e.stdout, "the code file %s does not exist; this machine is in organisation %s already as %s and stays in it. Next: nfltr up\n", file, m.OrgID(), cert.Subject.CommonName)
	return nil
}

// typedAt: stdin is a terminal, where a person pastes a code and presses
// Enter: read to its end, - would wait without a word for Ctrl+D.
func typedAt(stdin io.Reader) bool {
	f, ok := stdin.(*os.File)
	return ok && term.IsTerminal(int(f.Fd())) // #nosec G115 -- a file descriptor
}

// PastedCode is the code or invite a person pastes at nfltr join's prompt
// for the - of nfltr login --join and --code-file; ok is false when stdin is no terminal, to be
// read to its end.
func PastedCode(stdin io.Reader) (text []byte, ok bool, err error) {
	if !typedAt(stdin) {
		return nil, false, nil
	}
	text, err = readInvite("", defaultEnv())
	return text, true, err
}

// openSignIn shows the person the IdP's sign-in page: the URL, and the
// browser when one opens.
func openSignIn(stderr io.Writer) func(string) error {
	return func(url string) error {
		fmt.Fprintf(stderr, "Sign in with the account the invite is for, in the browser: %s\n", url)
		_ = cliutil.OpenBrowser(url)
		return nil
	}
}

// JoinHelpDoc is the registry help of `nfltr join`.
func JoinHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr join [--code-file FILE|-] | nfltr join <relay link>",
		Examples: []string{
			"nfltr join                                   Paste the code (nfltr machines add, nfltr-relay machines code) or the invite you were sent",
			"nfltr join --code-file - < ana.invite        The code or invite from stdin",
			"nfltr join nfltr-join-v1.cmVsYXkg...         Sign in as your relay's admin (the link: nfltr-relay machines link)",
		},
		Footer: []string{"The code or invite is read at a prompt, from a file or from stdin, never as an argument. A relay's sign-in link (nfltr-relay machines link; public, no code) is the one argument: this machine signs in at the relay's IdP as the relay's admin, and the relay enrols it once. A relay code (nfltr-relay machines code on a relay you run) enrols this machine at that relay: its address, URL and certificate pin are in it. A machine's code (nfltr machines add on the organisation's machine) enrols this machine with the relay and joins it, once, within 15 minutes. With an invite you sign in at your organisation's IdP with the account the invite is for; the invite itself never leaves this machine (it proves it over this machine's keys), and this machine needs its relay account first (nfltr login)."},
	}
}

// JoinText is nfltr join with text, a code or an invite (nfltr login
// --join's, read already), as --machine machine ("": none given).
func JoinText(text []byte, machine string, joinCode func(text []byte, replaceOrg bool, machine string, stdout, stderr io.Writer) error,
	enrolCode func(text []byte, machine string, stderr io.Writer) error) int {
	e := defaultEnv()
	e.joinCode, e.enrolCode, e.stdin, e.confirm = joinCode, enrolCode, bytes.NewReader(text), stdinConfirm
	return runJoin([]string{"--code-file", "-", "--machine", machine}, e)
}

// CheckJoinText refuses text that is neither a code nor an invite, before
// anything is done with it.
func CheckJoinText(text []byte) error {
	if IsMachineCode(text) {
		_, err := ParseMachineCode(text)
		return err
	}
	_, err := parseInviteBundle(text)
	return err
}

// EnrolsByItself reports whether text, a code or an invite, carries the
// relay enrolment that signs a new machine in (nfltr login --join then
// needs no sign-in of its own).
func EnrolsByItself(text []byte) bool {
	if IsMachineCode(text) {
		m, err := ParseMachineCode(text)
		return err == nil && (m.Code != "" || m.IsRelayLink())
	}
	r, ok := InviteRelay(text)
	return ok && r.Code != ""
}

// InviteRelay is the relay an invite names, with its code when it carries
// one (ok false: not an invite, or one naming no relay: nfltr.xyz).
func InviteRelay(text []byte) (MachineCode, bool) {
	b, err := parseInviteBundle(text)
	if err != nil || b.Relay == "" {
		return MachineCode{}, false
	}
	r, err := inviteRelay(b)
	return r, err == nil
}

// inviteRelay is b's relay: a relay code, or the relay's address alone
// (MachineCode{} for none).
func inviteRelay(b inviteBundle) (MachineCode, error) {
	if b.Relay == "" {
		return MachineCode{}, nil
	}
	if m, err := ParseMachineCode([]byte(b.Relay)); err == nil {
		if m.Join != nil || m.Code == "" {
			return MachineCode{}, errBadMachineCode
		}
		return m, nil
	}
	return parseRelayAt(b.Relay)
}
