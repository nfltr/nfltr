// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr access: the organisation's access rules. On the root's machine allow and remove read the
// policy the issuer carries in its status (the relay's copy, verified under
// the root this machine pins), change one rule, and the root signs the whole
// policy again under the next number (Touch ID or passphrase); the issuer
// takes it from the enrol drop box (orgenrol.SendPolicy) and carries it in
// every status, where each serving agent takes it (relay client/orgid
// TakeStatus) and admits a client only by a rule. The relay can withhold
// a newer policy only within the status's life and forges none (nfltr-relay's
// spec/GroupMirror.tla PeerRuleStaleBound; relay spec/proverif/svc_access.pv
// query 4). A copy the relay held back is caught at the issuer: a number not
// above the one it holds is refused, and allow says to run again.

import (
	"cmp"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

const accessUsage = `Usage: nfltr access <command> [flags]

The organisation's access rules: who may use which service. A serving
machine in organisation mode (nfltr up e2ee: true, nfltr serve --e2ee)
admits a client of the organisation only by a rule the root signed; no
rule, no session.

  list [--json]          the rules the issuer carries in its status (the relay's
                         copy, checked under the root this machine pins); on a
                         member's machine, what they let it use
  allow WHO WHERE/SERVICE [--pass-on N [--outside]]
                         on the root's machine: let WHO use SERVICE (or *, every
                         service) at WHERE; the root signs the new rules (its
                         passphrase) and the issuer (nfltr up) takes them.
                         --pass-on 1: WHO may pass it on (pass, below) and nobody
                         after them; 2 or 3: that many in a row. A rule there is
                         takes the new number; --pass-on 0 ends it. --outside: to people of
                         other organisations too, such as a vendor's engineer
  remove [--yes] WHO WHERE/SERVICE
                         on the root's machine: drop that rule, signed the same way; removing
                         all all/* (every machine may use every service) first says what it
                         cuts and asks (--yes: without a terminal)
  approvers WHERE/SERVICE [PERSON...]
                         on the root's machine: who approves grants of SERVICE at WHERE
                         (none: nobody), signed the same way
  approvers --enrol PERSON --origin URL
                         on the root's machine: enrol a passkey of PERSON for the approvals
                         page your organisation serves at URL (https; nfltr up approvals:).
                         Prints a one-time link PERSON opens on their phone to create the
                         passkey, waits for it (--wait, 10m), and signs once you confirm the
                         fingerprint the phone shows. The passkey approves, denies and
                         revokes for PERSON as their machine does, and nothing else
  approvers --remove-key KEYID --lost|--replaced [--yes]
                         on the root's machine: remove that passkey (removing the person
                         removes all theirs). --lost: the computers only that phone paired
                         lose access at once (listed and confirmed first; no terminal:
                         --yes). --replaced: refused until the new phone re-signed them

  invite MACHINE/SERVICE [--for 24h] [--approver PERSON]
                         on the root's machine: print one code a vendor's engineer passes
                         to access request in place of the organisation id, machine and
                         service; signed by the root (its passphrase), it ends after --for
                         (at most 720h) and names PERSON (default: the owner), whom the
                         root names approver of SERVICE when it has none. It grants
                         nothing: each request is approved as any other

Passes: access you hand on yourself, where the rule says --pass-on.

  pass MACHINE/SERVICE TO [--for 2h | --until fri] [--more N]
                         let the member machine TO use what this machine may use by a rule,
                         for a while: 2h unless you say, 168h at most, and never past your
                         own access. Prints one line to send; it works on TO only, but it
                         names you, TO and the service. --more N: TO may pass it on N times.
                         TO of another organisation (the rule says --outside) is the line
                         its nfltr access key prints: compare its code by phone first, on a
                         number you know, or give the one you were read with --code CODE.
                         --org ID: pass on, to a colleague, what organisation ID's member
                         passed to you
  key                    print this machine's key for somebody of another organisation who
                         lets you in, and the code they ask you for by phone. Nothing in
                         it is secret
  take LINE              on TO: keep the pass that line holds; pipe, forward, ssh and cat
                         reach the service from then on (another organisation's: with
                         --org ID)
  pass MACHINE/SERVICE [--for 2h | --until 18:00] [--name NAME] -- COMMAND [ARG...]
                         run COMMAND with the service at a port of this machine, its address
                         in $NFLTR_MACHINE_SERVICE (db-1/pg: $NFLTR_DB_1_PG), until COMMAND
                         ends or the time is over (24h at most). The key is made for this run and stays in
                         this process: no file, variable or argument holds it. The audit
                         shows NAME (the command's own) and you. Other programs of this
                         machine reach the port meanwhile
  revoke PASS            end a pass you gave, and what was passed on from it; its sessions
                         end with it. An admin ends anybody's
  With no command, nfltr access lists the passes this machine gave and took.

A pass or a grant, for a vendor's engineer? A pass, when somebody who uses the
service lets them in on their own word. A grant (below), when an approver decides
each time.

Grants: time-limited access to one service, approved by a person.

  request WHERE/SERVICE [--for 1h] [--reason TEXT] [--org ID [--group GROUP] | --qr QR]
                         ask for it from this member machine (at most 168h); --org: of
                         another organisation (its owner's nfltr org status --json id),
                         as a vendor's engineer: WHERE is one of its machines, every
                         session is recorded there, and the grant lasts at most 7 days;
                         --group: for this organisation's group GROUP (this machine is
                         in it) instead of its person; --qr: the text of the QR an
                         approver's phone shows, in this organisation: that approver
                         sees the request as the one the QR introduced (a QR works once,
                         15 minutes; it proves no one's identity)
  request INVITE [--for 1h] [--reason TEXT] [--group GROUP]
                         the same with a customer's access invite: its organisation,
                         machine and service; a forged, altered or ended invite is
                         refused before anything is sent
  grants [--json]        the open requests and the grants in force; this machine's
                         sessions present the grants it holds from then. What this
                         machine asked of another organisation is listed too: on
                         whom it waits and since when, or how it ended
  approve REQUEST [--yes] [--vendor-name NAME]
                         on an approver's machine: grant it (its key signs the whole
                         request) once you answer y on the terminal to the request it
                         prints; the issuer refuses an approver the root did not name
                         (an admin's machine approves a member's request unnamed, not
                         another organisation's: on the root's machine approve first
                         names the owner the approvers of a service with none, the
                         root's passphrase; elsewhere the refusal names the approvers
                         command) and the requester's own approval; a serving machine admits it
                         only for what the request asked, until the request's end. An
                         approver's machine is the one the root's invite enrolled for them,
                         or an admin's: a machine added from another (nfltr machines add:
                         a server, a second device) approves nothing, unless its code named
                         --may approve, and is refused here, naming where to approve. The grant ends no later than this
                         machine's certificate (a day at most): approve says when.
                         A member's request approved with a passkey (approvers --enrol)
                         lasts the whole time asked; a passkey approves no other
                         organisation's request
                         A request of another organisation is shown by that
                         organisation's id, its own words only as a quoted claim;
                         --vendor-name NAME keeps your name for it on this machine,
                         shown first on its later requests and grants
  deny REQUEST           on an approver's machine: the request's final answer
  revoke GRANT|REQUEST   an approver of its service or its holder: the issuer's next CRL
                         lists it (a request: every grant of it, and it is granted no
                         more) and serving machines end its sessions. On the machine
                         that asked another organisation (request --org): give the
                         request, or the access it got, back

Audit: every organisation session, signed and numbered by the machine
that served it, sent sealed to the issuer (metadata only: who, which
service, what admitted it, when, how long, the bytes; never content).
A machine sends at most once every 30 s, so a session reaches the log up
to 30 s after it opens or ends (shown open until its end arrives).

  log [--service S] [--person P] [--machine M] [--since T] [--until T] [--json]
                         on the issuer's machine: the sessions, then the findings (a record
                         lost, edited, out of order or held back, a machine silent with
                         sessions open); exit 1 with a finding. T: RFC 3339 or a duration
                         back (24h). nfltr org audit-sink exports them

WHO is a group, a machine or a person (an e-mail address); WHERE a machine
or a group (every machine of it). A name is a member machine or one of the
issuer's groups as the organisation's status lists them; group:NAME,
machine:NAME and person:NAME say which when it could be both. machine:NAME
may also be a machine still to come: no invited or paired machine gets that
name, only one that joins by a code for it (nfltr machines add NAME).

Examples:
  nfltr access allow ops db/pg              # group ops may use pg on every machine of group db
  nfltr access allow alice@example.com crm/web # a person
  nfltr access allow ci-1 web-1/*           # a machine, every service of web-1
  nfltr access allow ops db-1/pg --pass-on 1 # ... and each of ops may pass it on
  nfltr access pass db-1/pg ben-laptop --until fri
  nfltr access pass db-1/pg --for 2h -- psql-report
  nfltr access allow ana@example.com crm/web --pass-on 2 --outside
  nfltr access pass crm/web nfltr-key1.... --for 4h --more 1 # to a vendor's engineer
  nfltr access list
  nfltr access approvers crm/web alice@example.com
  nfltr access invite web-1/web --for 48h     # for a vendor's engineer
  nfltr access request crm/web --for 4h --reason INC-1234
  nfltr access approve r-...                # on alice's machine
  nfltr access log --service pg --since 24h # on the issuer's machine
`

func runAccess(args []string, e env) int {
	if len(args) == 0 && orgid.HasPasses(memberDir(e)) {
		if err := listPasses(e); err != nil {
			fmt.Fprintf(e.stderr, "nfltr access: %v\n", err)
			return 1
		}
		return 0
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(e.stdout, accessUsage)
		return 0
	}
	cmds := map[string]func([]string, env) error{
		"list":      cmdAccessList,
		"allow":     func(a []string, e env) error { return cmdAccessChange(a, e, true) },
		"remove":    func(a []string, e env) error { return cmdAccessChange(a, e, false) },
		"approvers": cmdAccessApprovers,
		"invite":    cmdAccessInvite,
		"request":   cmdAccessRequest,
		"grants":    cmdAccessGrants,
		"approve":   func(a []string, e env) error { return cmdAccessAnswer(a, e, orgpki.GrantApprove) },
		"deny":      func(a []string, e env) error { return cmdAccessAnswer(a, e, orgpki.GrantDeny) },
		"revoke":    cmdAccessRevoke,
		"key":       cmdAccessKey,
		"pass":      cmdAccessPass,
		"take":      cmdAccessTake,
		"log":       cmdAccessLog,
	}
	f := cmds[args[0]]
	if f == nil {
		cliutil.UnknownSubcommand(e.stderr, "access", args[0], slices.Sorted(maps.Keys(cmds)))
		return 2
	}
	if err := f(args[1:], e); err != nil {
		if code, ok := errors.AsType[commandExit](err); ok { // of the command that access pass ran: it said why itself
			return int(code)
		}
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(e.stderr, "nfltr access %s: %v\n", args[0], onMember(err, e))
		if _, ok := errors.AsType[usageError](err); ok {
			return 2
		}
		return 1
	}
	return 0
}

// accessView is the organisation's status as the relay holds it, checked
// under the pinned root, with the policy it carries (none: Number 0).
type accessView struct {
	pins   orgpki.Pins
	mb     orgenrol.Mailbox
	st     orgpki.Status
	policy orgid.Policy
	next   int64 // the number of the rules the root signs next: above these, and above any it was shown (ownNewest)
}

func readAccess(ctx context.Context, e env) (accessView, error) {
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return accessView{}, err
	}
	lines, err := s.Lines()
	s.Unlock()
	if err != nil {
		return accessView{}, err
	}
	pins, err := orgpki.ReadPins(lines)
	if err != nil {
		return accessView{}, err
	}
	mb, err := e.mailbox()
	if err != nil {
		return accessView{}, err
	}
	sr, ok := mb.(statusReader)
	if !ok {
		return accessView{}, errors.New("this relay client holds no organisation status")
	}
	st, err := verifiedStatus(ctx, sr, pins)
	if err != nil {
		return accessView{}, err
	}
	v := accessView{pins: pins, mb: mb, st: st, policy: orgid.Policy{OrgID: pins.OrgID}}
	if st.Policy != nil {
		if v.policy, err = orgid.VerifyPolicy(*st.Policy, pins.Root, pins.OrgID); err != nil {
			return accessView{}, err
		}
	}
	v.next = max(v.policy.Number, ownNewest(e.dir).Rules) + 1
	return v, nil
}

func cmdAccessList(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr access list", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the policy as JSON")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if isMember(e) && !onRootMachine(e) {
		return listForMember(ctx, e, *asJSON)
	}
	v, err := readAccess(ctx, e)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(e.stdout).Encode(v.policy)
	}
	fmt.Fprintf(e.stdout, "rules number %d\n", v.policy.Number)
	if len(v.policy.Rules) == 0 {
		fmt.Fprintln(e.stdout, "no rules: no client is admitted (nfltr access allow on the root's machine)")
	}
	for _, r := range v.policy.Rules {
		fmt.Fprintf(e.stdout, "%s may use %s/%s%s\n", r.Who, r.Where, r.Service, passWords(r))
	}
	for _, a := range v.policy.Approvers {
		fmt.Fprintf(e.stdout, "%s/%s approved by %s\n", a.Where, a.Service, strings.Join(a.People, ", "))
	}
	return nil
}

// listForMember is access list on a member's machine: what the rules, as the
// issuer's signed status carries them, let this machine use.
func listForMember(ctx context.Context, e env, asJSON bool) error {
	m, err := readMember(ctx, e)
	if err != nil {
		return fmt.Errorf("the access rules are not read from the relay (%w): nfltr status checks this machine and its relay", err)
	}
	p := orgid.Policy{OrgID: m.pins.OrgID}
	if m.st.Policy != nil {
		if p, err = orgid.VerifyPolicy(*m.st.Policy, m.pins.Root, m.pins.OrgID); err != nil {
			return err
		}
	}
	if asJSON {
		return json.NewEncoder(e.stdout).Encode(p)
	}
	cert, err := m.id.Certificate()
	if err != nil {
		return err
	}
	me := cert.Leaf
	name, person := me.Subject.CommonName, orgid.PersonOf(me)
	who := []string{orgid.KindMachine + ":" + name, orgid.KindPerson + ":" + person}
	for _, g := range me.Subject.OrganizationalUnit {
		who = append(who, orgid.KindGroup+":"+g)
	}
	n := 0
	for _, r := range p.Rules {
		if !slices.Contains(who, r.Who) {
			continue
		}
		if n++; n == 1 {
			fmt.Fprintf(e.stdout, "%s may use:\n", name)
		}
		fmt.Fprintf(e.stdout, "  %s%s\n", strings.Replace(plainService(r.Where, r.Service), "* on", "every service on", 1), passWords(r))
	}
	if n == 0 {
		fmt.Fprintf(e.stdout, "no rule lets %s use a service: ask the organisation's owner (nfltr access allow %s MACHINE/SERVICE), or ask for a time: nfltr access request MACHINE/SERVICE --for 4h\n", name, cmp.Or(person, name))
		return nil
	}
	fmt.Fprintln(e.stdout, "Next: nfltr services shows which of them are online. Access for a time is in nfltr access grants")
	return nil
}

func cmdAccessChange(args []string, e env, allow bool) error {
	verb := map[bool]string{true: "allow", false: "remove"}[allow]
	fs := flag.NewFlagSet("nfltr access "+verb, flag.ContinueOnError)
	wait := fs.Duration("wait", orgenrol.AnswerWait, "how long to wait for the issuer (nfltr up) to take the rules")
	yes := new(bool)
	if !allow {
		yes = fs.Bool("yes", false, "remove the rule that lets every machine use every service (all all/*) without asking on the terminal (scripts)")
	}
	passOn := new(int)
	if allow {
		passOn = fs.Int("pass-on", 0, fmt.Sprintf("how many `times` the access may be passed on, one person to the next (nfltr access pass; 0 to %d): 1 lets WHO pass it on, and nobody after them; given again for a rule there is, it changes that", orgid.MaxPassSteps))
	}
	outside := new(bool)
	if allow {
		outside = fs.Bool("outside", false, "with --pass-on: to people of other organisations too (a vendor's engineer); --outside=false ends that")
	}
	pos, err := parseArgs(fs, args, e)
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	if err != nil {
		return usageError{err}
	}
	where, service, ok := strings.Cut(strings.Join(pos[min(len(pos), 1):], " "), "/")
	if len(pos) != 2 || !ok {
		return usageError{fmt.Errorf("usage: nfltr access %s WHO WHERE/SERVICE", verb)}
	}
	if *passOn < 0 || *passOn > orgid.MaxPassSteps {
		return usageError{fmt.Errorf("--pass-on %d: access may be passed on 0 to %d times", *passOn, orgid.MaxPassSteps)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *wait+30*time.Second)
	defer cancel()
	v, err := readAccess(ctx, e)
	if err != nil {
		return err
	}
	r := orgid.Rule{Service: service}
	if r.Who, err = v.principal(pos[0], true); err != nil {
		return usageError{err}
	}
	if r.Where, err = v.principal(where, false); err != nil {
		return usageError{err}
	}
	if allow {
		if err := askUnjoined(v, r, e); err != nil {
			return err
		}
	}
	p := v.policy
	i := slices.IndexFunc(p.Rules, func(x orgid.Rule) bool { return x.Access() == r })
	was := orgid.Rule{}
	if i >= 0 {
		was = p.Rules[i]
	}
	p.Rules = slices.DeleteFunc(slices.Clone(p.Rules), func(x orgid.Rule) bool { return x.Access() == r })
	r.Pass, r.Outside = was.Pass, was.Outside // a rule there is keeps what no flag names
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "pass-on":
			if r.Pass = *passOn; r.Pass == 0 {
				r.Outside = false
			}
		case "outside":
			r.Outside = *outside
		}
	})
	if *outside && r.Pass == 0 {
		return usageError{errors.New("--outside says to whom the access may be passed on: say how many times too, --pass-on 1 or more")}
	}
	if !allow {
		r = r.Access()
	}
	switch {
	case allow && i >= 0 && was == r:
		if was.Pass > 0 {
			fmt.Fprintf(e.stdout, "%s may use %s/%s%s already: nothing was signed (--pass-on 0 ends the passing on)\n", r.Who, r.Where, r.Service, passWords(was))
			return nil
		}
		fmt.Fprintf(e.stdout, "%s may use %s/%s already: nothing was signed\n", r.Who, r.Where, r.Service)
		return nil
	case !allow && len(p.Rules) == len(v.policy.Rules):
		return fmt.Errorf("no rule lets %s use %s/%s (nfltr access list); nothing was signed", r.Who, r.Where, r.Service)
	case allow:
		p.Rules = append(p.Rules, r)
	}
	p.Number = v.next
	if err := p.Valid(); err != nil {
		return usageError{err}
	}
	everyone := !allow && r == everyRule // (r of a remove says nothing of passing on)
	if everyone {
		if err := confirmCutAll(v, p, *yes, e); err != nil {
			return err
		}
	}
	root, done, err := openRulesKey(e, v, accessQuestion(allow, r))
	if err != nil {
		return err
	}
	defer done()
	teststep.Here("access-" + verb + "/send")
	if err := sendRules(ctx, e, v, root, p, *wait); err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, accessDone)
	if !allow && hosted(e) {
		fmt.Fprintln(e.stdout, hostedBound)
	}
	if everyone {
		fmt.Fprintln(e.stdout, "Next: "+allowBack)
	}
	redelegate(e, root) // the issuer took the rules: the relay's hosted signer gets them
	return nil
}

// everyRule is the rule nfltr org init makes: every machine of the
// organisation may use every service on every machine (all all/*).
var everyRule = orgid.Rule{Who: orgid.KindGroup + ":all", Where: orgid.KindGroup + ":all", Service: "*"}

// isEveryRule: r is everyRule, whether or not it may be passed on.
func isEveryRule(r orgid.Rule) bool { return r.Access() == everyRule }

// allowBack is the commands that let machines back in, one service at a
// time, once everyRule is gone.
const allowBack = "nfltr access allow <machine or group> <machine>/<service> for each service a machine needs (for example nfltr access allow work-laptop home-server/proxy); nfltr access list shows the rules left"

// confirmCutAll says what removing everyRule cuts (the rules after it:
// p) and asks once on the terminal; without one it refuses unless yes.
func confirmCutAll(v accessView, p orgid.Policy, yes bool, e env) error {
	machines := 0
	for _, m := range v.st.Members {
		if !m.Revoked {
			machines++
		}
	}
	fmt.Fprintf(e.stderr, "Removing all all/* cuts every machine's access to every service in the organisation: none of its machines (%d now) reaches a service on another except through the %d other rules (nfltr access list).\nAfterwards: %s.\n", machines, len(p.Rules), allowBack)
	if yes {
		return nil
	}
	if e.confirm == nil {
		return errors.New("no terminal is attached to confirm removing all all/*: run it at a terminal, or add --yes (nfltr access remove --yes all all/*); nothing was signed")
	}
	ok, err := e.confirm("Remove it? [y/N] ")
	if err != nil {
		return fmt.Errorf("%w: run it at a terminal, or add --yes (nfltr access remove --yes all all/*); nothing was signed", err)
	}
	if !ok {
		return errors.New("not removed; nothing was signed")
	}
	return nil
}

// openRulesKey is the root's key once its holder answered question, to sign
// v's next rules; done closes it.
func openRulesKey(e env, v accessView, question string) (root crypto.Signer, done func(), err error) {
	keys, err := rootKeysOf(v.pins.RootKind, e)
	if err != nil {
		return nil, nil, err
	}
	if hosted(e) { // one approval signs the rules and the hosted signer's next version (redelegate)
		b, err := keys.OpenBatch(v.pins.RootLabel, v.pins.Root.PublicKey, question, 2)
		if err != nil {
			return nil, nil, err
		}
		return b, func() { _ = b.Close() }, nil
	}
	root, err = keys.Open(v.pins.RootLabel, v.pins.Root.PublicKey, question)
	return root, func() {}, err
}

// sendRules has root sign p, the rules after v's, and posts them to the
// issuer, waiting up to wait for its answer, then up to copyWait for the
// relay's copy of the issuer's status to carry them: the issuer answers
// before its next round puts that copy, which the next nfltr access reads
// (a second nfltr access allow at once was refused "run again").
func sendRules(ctx context.Context, e env, v accessView, root crypto.Signer, p orgid.Policy, wait time.Duration) error {
	sp, err := orgpki.SignPolicy(root, p)
	if err != nil {
		return err
	}
	held, err := orgenrol.SendPolicy(ctx, transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), p.OrgID, sp, wait)
	if errors.Is(err, orgenrol.ErrIssuerRefused) && held >= p.Number {
		// A run stopped after it sent these rules to an issuer that was
		// down, and run again before the issuer, back, put the status
		// with them on the relay: the issuer holds the very rules signed
		// again here, so they are in force (journey interrupts).
		if q, ok := copyAt(ctx, v, held, false); ok && samePolicy(q, p) {
			noteRules(e.dir, sp)
			return nil
		}
		return fmt.Errorf("the issuer holds rules number %d, newer than the relay's copy of its status (%d): nothing changed; run again once the copy is current: %w", held, v.policy.Number, err)
	}
	if err != nil {
		return fmt.Errorf("the root signed the rules, the issuer did not take them: %w", err)
	}
	noteRules(e.dir, sp)
	if !copyCurrent(ctx, v, p.Number) {
		fmt.Fprintf(e.stderr, "The issuer took rules number %d; the relay's copy of its status does not show them yet (is nfltr up running on the issuer's machine?): nfltr access list shows them once it does, and a change made before then is refused.\n", p.Number)
	}
	return nil
}

// copyWait bounds copyCurrent, a safety net: the issuer puts its status
// on the relay's copy before it answers (relay StatusCopy.tla), so the
// copy is behind only when that put failed or the relay lost its copy
// (an issuer before that fix put it in the round after its answer).
var copyWait = 15 * time.Second // a test shortens it

// copyBehind counts the reads that found the copy behind the answer: the
// net caught one (TestMain fails a run whose tests made it catch one
// they did not expect).
var copyBehind atomic.Int64

// copyCurrent reports whether the relay's copy of the issuer's status
// carries rules number n or newer within copyWait.
func copyCurrent(ctx context.Context, v accessView, n int64) bool {
	_, ok := copyAt(ctx, v, n, true)
	return ok
}

// samePolicy reports whether a and b are the same rules under the same
// number.
func samePolicy(a, b orgid.Policy) bool {
	return a.OrgID == b.OrgID && a.Number == b.Number && a.Machines == b.Machines && slices.Equal(a.Rules, b.Rules) &&
		slices.EqualFunc(a.Approvers, b.Approvers, func(x, y orgid.Approver) bool {
			return x.Where == y.Where && x.Service == y.Service && slices.Equal(x.People, y.People)
		})
}

// copyAt is the rules the relay's copy of the issuer's status carries
// once they are number n or newer, waited for up to copyWait; count
// counts a first read found behind in copyBehind.
func copyAt(ctx context.Context, v accessView, n int64, count bool) (orgid.Policy, bool) {
	sr, ok := v.mb.(statusReader)
	if !ok {
		return orgid.Policy{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, copyWait)
	defer cancel()
	for first := true; ; first = false {
		if st, err := verifiedStatus(ctx, sr, v.pins); err == nil && st.Policy != nil {
			if p, err := orgid.VerifyPolicy(*st.Policy, v.pins.Root, v.pins.OrgID); err == nil && p.Number >= n {
				return p, true
			}
		}
		if first && count {
			copyBehind.Add(1)
		}
		select {
		case <-ctx.Done():
			return orgid.Policy{}, false
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// grantChange is people invite --allow's rule (Part B
// (a)): the rules after v's with the rule for the person added (p), or nil
// policy when they hold it already.
type grantChange struct {
	v    accessView
	rule orgid.Rule
	p    *orgid.Policy
	cut  bool   // p is without everyRule, the organisation's first (onlyNamed)
	asks string // --allow's words: the place as nfltr access allow takes it
}

// unsent says what person may or may not do while g's rules are not in
// force, and names the commands that put them there.
func (g *grantChange) unsent(person string) (what, run string) {
	var whats, runs []string
	if !slices.Contains(g.v.policy.Rules, g.rule) {
		whats = append(whats, person+" may not use "+plainService(g.rule.Where, g.rule.Service)+" by a rule of their own yet")
		runs = append(runs, "nfltr access allow "+cliutil.ShellQuote(person)+" "+cliutil.ShellQuote(g.asks))
	}
	if g.cut {
		whats = append(whats, "every machine may still use every service")
		runs = append(runs, "nfltr access remove all 'all/*'")
	}
	return strings.Join(whats, ", and "), strings.Join(runs, ", then ")
}

// inviteGrant is the rule letting person use where/service, checked
// before the root signs anything. The person is the one the invite is
// for, so no question about an address no one has joined with
// (askUnjoined): the owner typed it for the invite.
func inviteGrant(e env, person, allow string) (*grantChange, error) {
	where, service, ok := strings.Cut(allow, "/")
	if !ok || where == "" || service == "" {
		return nil, usageError{fmt.Errorf("--allow %q: want MACHINE/SERVICE or GROUP/SERVICE", allow)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	v, err := readAccess(ctx, e)
	if err != nil {
		return nil, err
	}
	g := &grantChange{v: v, asks: allow, rule: orgid.Rule{Who: orgid.KindPerson + ":" + person, Service: service}}
	if g.rule.Where, err = v.principal(where, false); err != nil {
		return nil, usageError{err}
	}
	if slices.ContainsFunc(v.policy.Rules, func(r orgid.Rule) bool { return r.Access() == g.rule }) {
		return g, nil
	}
	p := v.policy
	p.Rules = append(slices.Clone(p.Rules), g.rule)
	p.Number = v.next
	if err := p.Valid(); err != nil {
		return nil, usageError{err}
	}
	g.p = &p
	return g, nil
}

// saysMore names, before the root signs, the rules that let the invited
// person use more than --allow's service: their machines join groups, and
// an organisation's first rule lets all of group all use everything.
func saysMore(w io.Writer, rules []orgid.Rule, rule orgid.Rule, person string, groups []string) {
	also := ""
	if rule != (orgid.Rule{}) {
		also = "also "
	}
	for _, r := range rules {
		k, group, _ := strings.Cut(r.Who, ":")
		if k != orgid.KindGroup || !slices.Contains(groups, group) || r.Where == rule.Where && r.Service == rule.Service {
			continue
		}
		_, where, _ := strings.Cut(r.Where, ":")
		fmt.Fprintf(w, "Note: %s will %sbe able to use %s: their machines join group %s, and a rule lets that group use it. To end that rule, for everyone in the group: nfltr access remove %s '%s/%s'\n",
			person, also, plainService(r.Where, r.Service), group, group, where, r.Service)
	}
}

// saysAll is saysMore for an invite that names no service: what the person
// may use by the rules as they are. Rules it cannot read are not told.
func saysAll(e env, person string, groups []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if v, err := readAccess(ctx, e); err == nil {
		saysMore(e.stderr, v.policy.Rules, orgid.Rule{}, person, groups)
	}
}

// onlyNamed asks, when the organisation's first rule would let the invited
// person use everything, whether to end that rule with this invite, under
// the same approval: g's rules are then without it. A no, or no terminal,
// leaves it, and saysMore says what the person may use besides.
func onlyNamed(e env, g *grantChange, person string, groups []string) error {
	_, all, _ := strings.Cut(everyRule.Who, ":")
	if e.confirm != nil && e.tty != nil && e.tty() && slices.Contains(groups, all) && slices.ContainsFunc(g.v.policy.Rules, isEveryRule) {
		p := g.v.policy
		if g.p != nil {
			p = *g.p
		}
		p.Number = g.v.next
		p.Rules = slices.DeleteFunc(slices.Clone(p.Rules), isEveryRule)
		fmt.Fprintf(e.stderr, "Today every machine of your organisation may use every service, and %s's would too.\nWithout that rule only what a rule names is allowed, for your own machines too: %s.\n", person, allowBack)
		ok, err := e.confirm(fmt.Sprintf("End that rule, so that %s may use %s only? [y/N] ", person, plainService(g.rule.Where, g.rule.Service)))
		if err != nil {
			return fmt.Errorf("%w; nothing was signed", err)
		}
		if ok {
			g.p, g.cut = &p, true
		}
	}
	rules := g.v.policy.Rules
	if g.p != nil {
		rules = g.p.Rules
	}
	saysMore(e.stderr, rules, g.rule, person, groups)
	return nil
}

// inviteSigned has the root sign the invite n (what: its question)
// and, with g, its rule, under one approval (OpenBatch: one passphrase or
// Touch ID for both, the prompt naming both), and posts them to the
// issuer: the invite first, then the rules. show shows the invite's text
// as soon as the invite stands: whatever stops after that, the person who
// invites has it.
func inviteSigned(e env, v rootView, n madeInvite, what string, g *grantChange, show func() error) error {
	if g == nil || g.p == nil {
		if _, err := ownerAct(e, n.act, question{what: what, groups: n.groups}); err != nil {
			return err
		}
		if g != nil {
			fmt.Fprintf(e.stderr, "%s may use %s/%s already: no rule was signed\n", g.rule.Who, g.rule.Where, g.rule.Service)
		}
		return show()
	}
	b, err := openPeople(e, v)
	if err != nil {
		return err
	}
	if err := b.read(0); err != nil {
		return fmt.Errorf("%w; nothing was signed; then run it again", err)
	}
	keys, err := rootKeysOf(v.pins.RootKind, e)
	if err != nil {
		return err
	}
	q := what + ", and a" + strings.TrimPrefix(strings.TrimSuffix(accessQuestion(true, g.rule), "?"), "A") + ", in organisation " + v.pins.OrgID
	signs := 3 // the act, the member log's invite entry, the rules
	if g.cut {
		q += ", and remove the rule that lets every machine use every service"
		if hosted(e) {
			signs++ // redelegate's next version
		}
	}
	root, err := keys.OpenBatch(v.pins.RootLabel, v.pins.Root.PublicKey, q, signs)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	b.root, b.groups = root, n.groups
	if _, err := b.do(n.act, changed{}); err != nil {
		return err
	}
	shown := show()
	ctx, cancel := context.WithTimeout(context.Background(), orgenrol.AnswerWait+30*time.Second)
	defer cancel()
	if err := sendRules(ctx, e, g.v, root, *g.p, orgenrol.AnswerWait); err != nil {
		what, run := g.unsent(n.act.Person)
		return errors.Join(shown, fmt.Errorf("the invite above stands, but %s: %w; to finish, run: %s", what, err, run))
	}
	fmt.Fprintln(e.stderr, "The rule is signed. "+accessDone) // stdout may be the invite
	if g.cut {
		redelegate(e, root) // hosted: the members the relay renews lose the rule too
	}
	return shown
}

// learnBound is when serving machines hold a rule change the issuer took
// (the CLI prints it once the issuer answered): the issuer signs a CRL with
// it and the relay pushes that CRL, whose take makes a machine read the
// relay's status copy, the rules (demo smoke row 5's bound; 8 s on
// nfltr.xyz); without the push, the machine's own read of the status
// copy (every orgid.StatusEvery), and whatever the relay withholds or
// serves again, the end of the rules it holds orgid.RulesLife after the
// issuer signed them (relay
// TestAccessRulesEndWithTheStatusAge).
const learnBound = "Machines learn it within 30 seconds, within 10 minutes if the relay withholds the push, and within 1 hour if a relay replays an older status (clients from v2.1.104; earlier clients up to 24 hours)."

// hostedBound is learnBound's exception where the relay renews machines: the
// relay says, under its own key, which version of the root's is the newest,
// so keeping the next one back gains it an hour, and a false word the time
// until the machine is shown the next checkpoint, which names the newer
// version, or its checkpoint lapses (orglog.MaxCheckpointLife;
// docs/spec/security.md).
const hostedBound = "For a machine the relay renews it is the same, unless the relay signs that nothing changed although you just did: then up to 7 days."

// accessDone is allow's and remove's result.
const accessDone = "Done. " + learnBound

// accessQuestion is what the root's prompt asks before it signs r: the
// file root asks it with "Passphrase:" (rootPrompt), the Secure Enclave
// shows it with Touch ID.
func accessQuestion(allow bool, r orgid.Rule) string {
	if allow {
		return fmt.Sprintf("Allow %s to use %s%s?", plainWho(r.Who), plainService(r.Where, r.Service), passWords(r))
	}
	return fmt.Sprintf("Remove the rule that lets %s use %s?", plainWho(r.Who), plainService(r.Where, r.Service))
}

// passWords is what a rule says of passing its access on, "" when nobody
// may.
func passWords(r orgid.Rule) string {
	out := ""
	if r.Outside {
		out = ", to people of other organisations too"
	}
	switch r.Pass {
	case 0:
		return ""
	case 1:
		return " and pass it on once" + out
	}
	return fmt.Sprintf(" and pass it on, up to %d times in a row%s", r.Pass, out)
}

// plainWho is a typed principal as a person reads it: group all, machine
// ci-1, ana@example.com.
func plainWho(p string) string {
	k, n, _ := strings.Cut(p, ":")
	if k == orgid.KindPerson {
		return n
	}
	return k + " " + n
}

// plainService is a rule's service at its place: work-laptop/hello, or
// pg on every machine of group db.
func plainService(where, service string) string {
	k, n, _ := strings.Cut(where, ":")
	if k == orgid.KindGroup {
		return service + " on every machine of group " + n
	}
	return n + "/" + service
}

// askUnjoined: a rule for a person no machine of the organisation's
// status belongs to yet is signed only once the owner says so (a typo
// would admit nobody, or the wrong person once they join).
func askUnjoined(v accessView, r orgid.Rule, e env) error {
	k, person, _ := strings.Cut(r.Who, ":")
	if k != orgid.KindPerson || slices.ContainsFunc(v.st.Members, func(m orgpki.StatusMember) bool { return m.Person == person && !m.Revoked }) {
		return nil
	}
	q := fmt.Sprintf("No one with the address %s has joined the organisation yet. Allow them anyway? [y/N] ", person)
	if e.confirm == nil {
		return fmt.Errorf("no one with the address %s has joined the organisation yet, and no terminal is attached to ask whether to allow them anyway; nothing was signed", person)
	}
	ok, err := e.confirm(q)
	if err != nil {
		return fmt.Errorf("%w; nothing was signed", err)
	}
	if !ok {
		return errors.New("not allowed; nothing was signed")
	}
	return nil
}

// principal is name as a typed principal: as given when typed, a person
// when it holds @, else a member machine or one of the issuer's groups
// (who: a person too), refused when it is both or neither.
func (v accessView) principal(name string, who bool) (string, error) {
	if k, n, ok := strings.Cut(name, ":"); ok {
		if k == orgid.KindPerson && !who {
			return "", fmt.Errorf("%s: a place is a machine or a group", name)
		}
		return k + ":" + n, nil
	}
	if strings.Contains(name, "@") {
		if !who {
			return "", fmt.Errorf("%s: a place is a machine or a group", name)
		}
		return orgid.KindPerson + ":" + name, nil
	}
	machine := slices.ContainsFunc(v.st.Members, func(m orgpki.StatusMember) bool { return m.Name == name && !m.Revoked })
	var group bool
	if c, err := x509.ParseCertificate(v.st.Issuer); err == nil {
		group = slices.Contains(c.Subject.OrganizationalUnit, name)
	}
	switch {
	case machine && group:
		return "", fmt.Errorf("%s is a machine and a group of the organisation: say machine:%s or group:%s", name, name, name)
	case machine:
		return orgid.KindMachine + ":" + name, nil
	case group:
		return orgid.KindGroup + ":" + name, nil
	}
	return "", fmt.Errorf("%s is no member machine or group in the organisation's status: nfltr org status on the root's machine lists them (group:%s or machine:%s names one it will have, which joins by nfltr machines add %s)", name, name, name, name)
}

// AccessHelpDoc is the registry help of `nfltr access`.
func AccessHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr access list|allow|remove|approvers|pass|take|request|grants|approve|deny|revoke ...",
		Examples: []string{
			"nfltr access allow ops db/pg                Group ops may use pg on every machine of group db (the passphrase)",
			"nfltr access allow alice@example.com crm/web   A person",
			"nfltr access allow ci-1 web-1/*             A machine, every service of web-1",
			"nfltr access remove ci-1 web-1/*            Drop that rule",
			"nfltr access list                           The rules the organisation's serving machines admit by",
			"nfltr access allow ops db-1/pg --pass-on 1  Each of ops may also pass it on",
			"nfltr access pass db-1/pg ben-laptop --until fri   Pass it on to a colleague's machine: prints the line to send",
			"nfltr access take nfltr-pass1.eyJ...        On ben-laptop: use it",
			"nfltr access pass db-1/pg --for 2h -- ./report   Let one command use it, at $NFLTR_DB_1_PG",
			"nfltr access                                The passes this machine gave and took",
			"nfltr access approvers crm/web alice@example.com   Who approves grants of crm/web",
			"nfltr access request crm/web --for 4h --reason INC-1234   Ask for crm/web for 4 hours",
			"nfltr access approve r-...                  On an approver's machine: grant it",
			"nfltr access grants                         Open requests and grants; this machine presents its own",
		},
		Footer: []string{"A machine serving in organisation mode (nfltr up e2ee: true, nfltr serve --e2ee) admits a client of the organisation only by a rule the root signed, carried in the issuer's status: no rule, no session. The relay can hold a newer rule back only until the status's CRL next update, and forge none.",
			"Running nfltr access approve REQUEST again is safe: it is at-least-once, so a run stopped after it sent the grant and before this machine recorded it sends it a second time (a re-run after a finished run sends none). The duplicate is harmless: the issuer answers a request once (a second approval is refused as answered already), and a direct grant is keyed by its request id, so the requester's machine presents one grant of that id's one serial and one nfltr access revoke REQUEST ends both. Then nfltr access grants shows the grant."},
	}
}
