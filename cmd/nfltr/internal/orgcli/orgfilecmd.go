// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr org export, diff and apply (web/docs/guides/organisations.md). apply
// is no second engine: it opens the root once and calls what nfltr people and
// nfltr access call, in the order of orgPlan.

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// errDifferent: diff found a difference, and printed it.
var errDifferent = errors.New("the file and the organisation differ")

// readNow is the organisation as signed: its issuer's status, checked under
// the root this machine pins, and on the issuer's own machine the issuer's
// word itself, so that a relay that holds a newer one back hides nothing.
func readNow(e env) (orgNow, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second+logBehind)
	defer cancel()
	var v orgNow
	err := untilLogged(ctx, func() (bool, error) {
		var own bool
		var err error
		v, own, err = readSigned(ctx, e)
		return own || len(v.gaps()) == 0, err
	})
	if err != nil {
		return v, err
	}
	if age := e.now().Sub(v.st.At); age > orgid.RulesWarnAge {
		fmt.Fprintf(e.stderr, "Warning: this is the organisation as its issuer signed it at %s, %s ago: the issuer stopped (nfltr up on its machine), or the relay holds a newer one back\n", v.st.At.UTC().Format(time.RFC3339), age.Truncate(time.Minute))
	}
	return v, nil
}

// readSigned is one reading of the status and the member log; own: both are
// this machine's issuer's, of one moment.
func readSigned(ctx context.Context, e env) (v orgNow, own bool, err error) {
	v = orgNow{root: onRootMachine(e)}
	defer func() { v.own = own }()
	if isMember(e) {
		id, err := orgid.Load(memberDir(e))
		if err != nil {
			return v, false, err
		}
		cert, err := id.Certificate()
		if err != nil {
			return v, false, err
		}
		v.me = orgid.PersonOf(cert.Leaf)
	}
	if !v.root {
		m, err := readMember(ctx, e)
		if err != nil {
			return v, false, fmt.Errorf("the organisation is not read from the relay (%w): nfltr status checks this machine and its relay", err)
		}
		v.pins, v.mb, v.st = m.pins, m.mb, m.st
	} else {
		if v.accessView, err = readAccess(ctx, e); err != nil {
			return v, false, err
		}
		if own, err = v.askIssuer(ctx, e); err != nil {
			return v, false, err
		}
	}
	if !own {
		l, err := orgenrol.ReadLog(ctx, transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), v.pins.OrgID, v.pins.Root.PublicKey, 0)
		if err != nil {
			return v, false, fmt.Errorf("the member log is not read from the relay: %w", err)
		}
		if l != nil {
			v.logged = l.State()
			_, v.logN = l.Head()
		}
	}
	if v.st.Truncated {
		return v, own, errors.New("the organisation is too large for one status, which lists a part of it: a file of it would leave the rest out")
	}
	v.policy = orgid.Policy{OrgID: v.pins.OrgID}
	if v.st.Policy != nil {
		if v.policy, err = orgid.VerifyPolicy(*v.st.Policy, v.pins.Root, v.pins.OrgID); err != nil {
			return v, own, err
		}
	}
	v.next = max(v.policy.Number, ownNewest(e.dir).Rules) + 1
	return v, own, nil
}

// askIssuer takes the status and the member log from this machine's issuer;
// one that moved away leaves the relay's (own false).
func (v *orgNow) askIssuer(ctx context.Context, e env) (own bool, err error) {
	for {
		err = nil
		ownIssuer(e.dir, v.pins.OrgID, func(iss *orgpki.Issuer) {
			var s orgpki.SignedStatus
			if s, err = iss.SignedStatus(e.now()); err == nil {
				v.st = orgpki.Status{}
				err = json.Unmarshal(s.Body, &v.st)
				v.logged, own = iss.MemberLogState(), true
			}
		})
		if !errors.Is(err, orgpki.ErrCRLDue) {
			return own, err
		}
		select { // a machine's groups changed: the issuer's next round signs the CRL
		case <-ctx.Done():
			return false, fmt.Errorf("%w: is nfltr up running on this machine?", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func cmdOrgExport(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org export", flag.ContinueOnError)
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageError{errors.New("usage: nfltr org export > FILE (it writes to stdout)")}
	}
	v, err := readNow(e)
	if err != nil {
		return err
	}
	for _, s := range gapWords(v.gaps()) {
		fmt.Fprintln(e.stderr, "Warning: "+s)
	}
	b, err := v.file().yaml()
	if err != nil {
		return err
	}
	_, err = e.stdout.Write(b)
	return err
}

// orgFileArg is the file a command names, read.
func orgFileArg(fs *flag.FlagSet, args []string, e env) (path string, f orgFile, err error) {
	name := fs.Name()
	pos, err := parseOrgFileArgs(fs, args, e)
	if err != nil {
		return "", f, err
	}
	if len(pos) != 1 {
		return "", f, usageError{fmt.Errorf("usage: %s", flagHelp[name][0])}
	}
	data, err := os.ReadFile(pos[0]) // #nosec G304 -- the file the person names
	if err != nil {
		return "", f, fmt.Errorf("%w (nfltr org export > %s writes one)", err, cliutil.ShellQuote(pos[0]))
	}
	if f, err = readOrgFile(data); err != nil {
		return "", f, fmt.Errorf("%s: %w; nothing was compared or changed", pos[0], err)
	}
	return pos[0], f, nil
}

func parseOrgFileArgs(fs *flag.FlagSet, args []string, e env) ([]string, error) {
	h := flagHelp[fs.Name()]
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: %s\n%s\nExample: %s\n\n", h[0], h[1], h[2])
		fs.PrintDefaults()
	}
	pos, err := parseArgs(fs, args, e)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		err = usageError{err}
	}
	return pos, err
}

// ofThis refuses a file of another organisation.
func (v orgNow) ofThis(path string, f orgFile) error {
	if f.Organisation != v.pins.OrgID {
		return fmt.Errorf("%s is the file of organisation %s, and this machine is in %s; nothing was compared or changed", path, f.Organisation, v.pins.OrgID)
	}
	return nil
}

func cmdOrgDiff(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org diff", flag.ContinueOnError)
	check := fs.Bool("check", false, "read FILE alone, for CI: is it well formed (exit 0) or not (2); no organisation, no relay, no key")
	path, f, err := orgFileArg(fs, args, e)
	if err != nil {
		return err
	}
	for _, s := range f.strangers() {
		fmt.Fprintf(e.stderr, "Note: %s %s\n", path, s)
	}
	if *check {
		fmt.Fprintf(e.stdout, "%s is well formed (people: %d, machines: %d, rules: %d, approver entries: %d). Not compared with the organisation: nfltr org diff %s does, on a machine of it\n",
			path, len(f.People), len(f.Machines), len(f.Rules), len(f.Approvers), cliutil.ShellQuote(path))
		return nil
	}
	v, err := readNow(e)
	if err != nil {
		return err
	}
	if err := v.ofThis(path, f); err != nil {
		return err
	}
	p := planOf(f, v, false)
	p.show(e.stdout)
	if p.same() {
		fmt.Fprintf(e.stdout, "%s and organisation %s are the same\n", path, v.pins.OrgID)
		return nil
	}
	if p.changes() > 0 && len(p.refuse) == 0 {
		fmt.Fprintf(e.stdout, "Next: nfltr org apply %s, on the owner's machine\n", cliutil.ShellQuote(path))
	}
	return errDifferent
}

func cmdOrgApply(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr org apply", flag.ContinueOnError)
	prune := fs.Bool("prune", false, "also remove the people, invites, rules and approvers that FILE leaves out, once you type what goes")
	signIn := fs.String("sign-in", "", "the sign-in `rule` that the people it invites sign in by (nfltr org sso list; default the only one)")
	path, f, err := orgFileArg(fs, args, e)
	if err != nil {
		return err
	}
	for _, s := range f.strangers() {
		fmt.Fprintf(e.stderr, "Note: %s %s\n", path, s)
	}
	read := func() (orgNow, orgPlan, error) {
		v, err := readNow(e)
		if err == nil {
			err = v.ofThis(path, f)
		}
		if err != nil {
			return v, orgPlan{}, fmt.Errorf("%w; nothing was signed", err)
		}
		p := planOf(f, v, *prune)
		if !v.root {
			p.asAdmin(v)
		}
		return v, p, nil
	}
	v, p, err := read()
	if err != nil {
		return err
	}
	for {
		p.show(e.stdout)
		if len(p.refuse) > 0 {
			return errors.New("the file is refused, for what is said above; nothing was signed")
		}
		if p.changes() == 0 {
			fmt.Fprintln(e.stdout, "Nothing to apply: nothing was signed")
			return nil
		}
		if len(p.invite) > 0 {
			if _, err := signInRule(e, *signIn); err != nil { // before the question
				return fmt.Errorf("%w; nothing was signed", err)
			}
		}
		if err := askApply(e, p); err != nil {
			return err
		}
		if now, again, err := read(); err != nil {
			return err
		} else if !reflect.DeepEqual(again, p) {
			v, p = now, again
			fmt.Fprintln(e.stdout, "The organisation changed since this was shown; nothing was signed. Now:")
			continue
		}
		root, done, err := openApply(e, v, p, fmt.Sprintf("apply the changes just listed (%d) to organisation %s", p.changes(), v.pins.OrgID))
		if err != nil {
			return err
		}
		now, again, err := read() // the approval took its time
		if err == nil && reflect.DeepEqual(again, p) {
			rest, err := applyPlan(e, now, p, root, *signIn, time.Time{})
			done()
			rest()
			if err != nil {
				return fmt.Errorf("%w. What was done before it stands: nfltr org diff %s shows what is left, and nfltr org status names a change that stopped half way", err, cliutil.ShellQuote(path))
			}
			fmt.Fprintf(e.stdout, "Applied %s. %s\nNext: nfltr org diff %s shows what is left, if anything\n", path, learnBound, cliutil.ShellQuote(path))
			return nil
		}
		done()
		if err != nil {
			return err
		}
		v, p = now, again
		fmt.Fprintln(e.stdout, "The organisation changed since this was shown; nothing was signed. Now:")
	}
}

// askApply asks once, at the terminal: a yes, or, for whom the plan removes or
// makes or unmakes an admin, those words.
func askApply(e env, p orgPlan) error {
	if e.ask == nil {
		return errors.New("nfltr org apply asks at a terminal, and none is attached; nothing was signed (in CI: nfltr org diff --check FILE)")
	}
	want := strings.Join(p.typed, ", ")
	prompt := "Apply what is listed to apply? [y/N] "
	if want != "" {
		prompt = fmt.Sprintf("To apply what is listed, type: %s\n> ", want)
	}
	got, err := e.ask(prompt)
	if err != nil {
		return fmt.Errorf("%w; nothing was signed (in CI: nfltr org diff --check FILE)", err)
	}
	got = strings.Join(strings.Fields(strings.ToLower(got)), " ")
	if want == "" && (got == "y" || got == "yes") || want != "" && got == strings.ToLower(want) {
		return nil
	}
	return errors.New("not applied; nothing was signed")
}

// openedRoot is the root opened once for a whole apply: what apply calls opens
// it again and gets this one.
type openedRoot struct{ shownRoot }

func (openedRoot) Create(string, string) (crypto.Signer, error) {
	return nil, errors.New("an open root makes no other")
}

func (r openedRoot) Open(_ string, pub crypto.PublicKey, _ string) (crypto.Signer, error) {
	return r.OpenBatch("", pub, "", 0)
}

func (r openedRoot) OpenBatch(_ string, pub crypto.PublicKey, _ string, _ int) (batchSigner, error) {
	if k, ok := r.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !k.Equal(pub) {
		return nil, errors.New("the organisation's root is another one than was opened: it was rotated")
	}
	return leftOpen(r), nil
}

type leftOpen struct{ shownRoot }

func (leftOpen) Close() error { return nil }

// openApply opens the root for p and asks its one approval, which says what;
// nil on an admin's machine, whose own key signs.
func openApply(e env, v orgNow, p orgPlan, what string) (root batchSigner, done func(), err error) {
	if !v.root {
		return nil, func() {}, nil
	}
	n := 2 + len(p.approvers) // the rules and, hosted, the signer's next version
	for _, m := range p.moves {
		var keys []string
		if v.logged != nil {
			keys, _ = loggedAs(v.logged, m.name)
		}
		n += machineSigns(keys)
	}
	for _, who := range slices.Concat(p.remove, p.demote, p.promote) {
		n += 3 // people.signatures, with every machine the person ever had
		for _, m := range v.st.Members {
			if m.Person == who {
				n++
			}
		}
	}
	n += 2*len(p.invite) + 3*len(p.cancel) // an act and its entries of the log
	for _, m := range p.end {
		var keys []string
		if v.logged != nil {
			keys, _ = loggedAs(v.logged, m.name)
		}
		n += machineSigns(keys)
	}
	keys, err := rootKeysOf(v.pins.RootKind, e)
	if err != nil {
		return nil, nil, err
	}
	root, err = keys.OpenBatch(v.pins.RootLabel, v.pins.Root.PublicKey, what, n)
	if err != nil {
		return nil, nil, err
	}
	if err := root.Approve(); err != nil {
		_ = root.Close()
		return nil, nil, err
	}
	return root, func() { _ = root.Close() }, nil
}

// applyPlan does p in its order. Each step is the one the command of its own
// takes, with its words; the root signs nothing that p does not hold, and
// nothing from until on (zero: no end). rest says what became of the removed
// people's relay machines, which waits.
func applyPlan(e env, v orgNow, p orgPlan, root batchSigner, signIn string, until time.Time) (rest func(), err error) {
	if root != nil {
		shown := shownRoot{batchSigner: root, v: v, p: p, hosted: hosted(e), now: e.now, until: until}
		root = shown
		e.roots = map[string]rootKeys{v.pins.RootKind: openedRoot{shown}}
	}
	var rests []func()
	rest = func() {
		for _, r := range rests {
			r()
		}
	}
	return rest, applySteps(e, v, p, root, signIn, question{notAfter: until, answerBy: until}, &rests)
}

func applySteps(e env, v orgNow, p orgPlan, root batchSigner, signIn string, q question, rests *[]func()) error {
	for _, who := range p.remove {
		rest, err := removePerson(e, who, q)
		if err != nil {
			return fmt.Errorf("remove %s: %w", who, err)
		}
		*rests = append(*rests, rest)
	}
	for _, who := range p.cancel {
		if _, err := ownerAct(e, orgpki.PeopleAct{Act: orgpki.PeopleCancel, Person: who, NotAfter: q.notAfter}, q); err != nil {
			return fmt.Errorf("end %s's open invite: %w", who, err)
		}
		fmt.Fprintf(e.stdout, "removed %s's open invite: it cannot be redeemed\n", who)
	}
	for _, who := range p.demote {
		if _, err := setRole(e, who, orgpki.RoleMember, q); err != nil {
			return fmt.Errorf("make %s a member: %w", who, err)
		}
	}
	teststep.Here("org-apply/rules")
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(1+len(p.approvers)+len(p.moves)+len(p.end))*(orgenrol.AnswerWait+30*time.Second))
	defer cancel()
	log := func(op string, body any) error {
		return rootLogged(ctx, transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), v.pins.OrgID, v.pins.Root.PublicKey, root, op, body, e.now())
	}
	// The member log's approvers before the rules: the plan sees only the rules,
	// so a stop in between leaves a difference, and the next apply does both.
	for _, a := range p.approvers {
		if err := log(orglog.OpApprovers, orglog.Approvers{Service: a.Service, Place: a.Where, Persons: sorted(a.People)}); err != nil {
			return fmt.Errorf("the approvers of %s in the member log: %w", plainService(a.Where, a.Service), err)
		}
	}
	if p.policy != nil {
		next := *p.policy
		next.Number = v.next
		if err := next.Valid(); err != nil {
			return err
		}
		if err := sendRules(ctx, e, v.accessView, root, next, orgenrol.AnswerWait); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "the rules are signed, number %d\n", next.Number)
	}
	for _, m := range p.end {
		i := slices.IndexFunc(v.st.Members, func(x orgpki.StatusMember) bool { return x.Name == m.name })
		a, err := readMachineAct(ctx, v.mb, v.pins, v.st, v.st.Members[i])
		if err == nil {
			err = a.revoke(ctx, e, orgenrol.AnswerWait)
		}
		if err != nil {
			return fmt.Errorf("revoke %s: %w", m.name, err)
		}
		fmt.Fprintf(e.stdout, "%s is revoked\n", m.name)
	}
	for _, m := range p.moves {
		i := slices.IndexFunc(v.st.Members, func(x orgpki.StatusMember) bool { return x.Name == m.name })
		a, err := readMachineAct(ctx, v.mb, v.pins, v.st, v.st.Members[i])
		if err == nil {
			err = a.move(ctx, e, m.groups, orgenrol.AnswerWait)
		}
		if err != nil {
			return fmt.Errorf("the groups of %s: %w", m.name, err)
		}
		fmt.Fprintf(e.stdout, "%s is in %s from now; it renews into them by itself\n", m.name, groupWords(m.groups))
	}
	if root != nil && (p.policy != nil || len(p.moves)+len(p.end) > 0) {
		redelegate(e, root)
	}
	for _, who := range p.promote {
		if _, err := setRole(e, who, orgpki.RoleAdmin, q); err != nil {
			return fmt.Errorf("make %s an admin: %w", who, err)
		}
	}
	for _, x := range p.invite {
		if err := inviteOne(e, x, signIn, q); err != nil {
			return fmt.Errorf("invite %s: %w", x.Email, err)
		}
	}
	return nil
}

func signInRule(e env, id string) (orgpki.SignInRule, error) {
	v, err := readRoot(e)
	if err != nil {
		return orgpki.SignInRule{}, err
	}
	return pickRule(v.rules, id)
}

func inviteOne(e env, x orgFilePerson, signIn string, q question) error {
	v, err := readRoot(e)
	if err != nil {
		return err
	}
	r, err := pickRule(v.rules, signIn)
	if err != nil {
		return err
	}
	if x.Groups != nil {
		r.Groups = x.Groups
	}
	n, err := makeInvite(e, v, x.Email, x.Role, r)
	if err != nil {
		return err
	}
	n.act.NotAfter, q.groups = q.notAfter, n.groups
	if _, err := ownerAct(e, n.act, q); err != nil {
		return err
	}
	return showInvite(e, n, "")
}
