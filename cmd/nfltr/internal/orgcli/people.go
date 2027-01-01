// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr people: who is in the organisation and what they may do
// (relay
// spec/people/People.tla, spec/proverif/people.pv). The roster is the
// issuer's log. Each act (invite, set, remove) is the owner's: one root
// signature (Touch ID or passphrase) over the act on the root's machine,
// posted to the issuer on the enrol drop box (orgenrol.SendPeople), which
// checks and logs it (orgpki.ApplyPeople). list reads this
// machine's copy of the issuer's log.

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// JoinGuideURL is the public guide an invite's text points to: it carries
// no secret.
const JoinGuideURL = "https://nfltr.xyz/docs/guides/join-an-organisation#join"

const peopleUsage = `Usage: nfltr people <command> [flags]

Who is in your organisation and what they may do. A person joins by an
invite (nfltr join on their machine, signing in at your IdP) and is an
admin or a member; you, the root's holder, are the owner. Run these on the
machine that holds the organisation's root and its issuer; each change is
one root signature (the passphrase). An admin runs remove for a
member on any machine of theirs, wherever the issuer runs: its key signs.
Every member runs list and leave on their own machine.

  invite EMAIL [--admin] [--allow MACHINE/SERVICE] [--sign-in RULE|URL [--client-id ID] [--group G]] [--out FILE]
                         a single-use invite for EMAIL, valid 7 days, printed once
                         (or written to FILE, 0600): send it to them with the text shown.
                         --allow lets them use that service, and asks whether to end the
                         first rule, by which everyone may use every service
  list [--json]          the people, their roles and machines, and open invites
  set EMAIL admin|member change a person's role
  limit N                how many machines each member may add and keep (0: no limit, as at
                         the start). Admins and you have none; a lower number ends no machine
  leave [--yes]          on a member's machine: leave the organisation yourself. Every
                         machine of yours is removed, this one last; run it again if it
                         stopped half way. A new invite brings you back
  remove EMAIL           remove a person in one act: every machine of theirs revoked
                         (organisation certificate and relay credential), the grants
                         they hold or approved revoked, their invites and codes void;
                         prints what it did and what is out of reach; an invited
                         person's open invite is voided (invite them again after)
`

// PeopleCmd is `nfltr people`; forget removes this machine's enrolment from
// it (fleetcli.Forget), the end of a leave.
func PeopleCmd(forget func(stdout, stderr io.Writer) int) func([]string) int {
	return func(args []string) int {
		e := defaultEnv()
		e.forget = forget
		return runPeople(args, e)
	}
}

func runPeople(args []string, e env) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(e.stdout, peopleUsage)
		return 0
	}
	cmds := map[string]func([]string, env) error{
		"invite": cmdPeopleInvite, "list": cmdPeopleList, "set": cmdPeopleSet,
		"leave": cmdPeopleLeave, "limit": cmdPeopleLimit, "remove": cmdPeopleRemove,
	}
	f := cmds[args[0]]
	if f == nil {
		cliutil.UnknownSubcommand(e.stderr, "people", args[0], slices.Sorted(maps.Keys(cmds)))
		return 2
	}
	if err := f(args[1:], e); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(e.stderr, "nfltr people %s: %v\n", args[0], err)
		if _, ok := errors.AsType[usageError](err); ok {
			return 2
		}
		return 1
	}
	return 0
}

// errNoIssuer is what a people command says on a machine without the
// organisation's issuer: a member's, or one of no organisation.
func errNoIssuer(dir string) error {
	if isMember(env{dir: dir}) {
		return errors.New("this machine is a member of its organisation, and only its owner's machine does this, the one that holds the organisation's root and issuer (nfltr org status says so there): run it there, or ask the owner to; nfltr people list here shows who is in the organisation; nothing was changed")
	}
	return fmt.Errorf("no organisation issuer on this machine (%s): run nfltr people on the machine that holds the root and the issuer (nfltr org status there), or make an organisation with nfltr org init", dir)
}

// rootView is the organisation as this machine's copy of the issuer's
// log holds it (the root's machine keeps the log, after a move too): its
// entries, its pins, its recovery key and its sign-in rules.
type rootView struct {
	entries  []orgpki.Entry
	pins     orgpki.Pins
	recovery *x509.Certificate // the one it began with, or a rotation's; recoveryNow is today's
	rules    []orgpki.SignInRule
	access   []orgid.Rule // the access rules the issuer holds
	head     string       // the log's head, which an act names (orgpki.PeopleAct.Head)
	moved    bool         // the issuer moved to another machine: the log here ends there
}

func readRoot(e env) (rootView, error) {
	if !orgissuer.Exists(e.dir) {
		return rootView{}, errNoIssuer(e.dir)
	}
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return rootView{}, err
	}
	lines, err := s.Lines()
	s.Unlock()
	if err != nil {
		return rootView{}, err
	}
	entries, head, err := orgpki.VerifyLog(lines)
	if err != nil {
		return rootView{}, err
	}
	pins, err := orgpki.ReadPins(lines)
	if err != nil {
		return rootView{}, err
	}
	v := rootView{entries: entries, head: head, pins: pins, rules: signInRules(entries)}
	for _, en := range entries { // the init line's, or the latest rotation's
		if c, err := x509.ParseCertificate(en.Recovery); err == nil {
			v.recovery = c
		}
		if en.Act == orgpki.ActPolicy {
			var p orgid.Policy
			if err := json.Unmarshal(en.Policy, &p); err != nil {
				return rootView{}, fmt.Errorf("the issuer's access rules: %w", err)
			}
			v.access = p.Rules
		}
		if en.Act == orgpki.ActMoved || en.Act == orgpki.ActArrived {
			v.moved = en.Act == orgpki.ActMoved
		}
	}
	return v, nil
}

// cancelLogged cancels each invite of person the member log l holds open,
// by an entry of it that write signs and appends: from there no holder of
// the log takes a join by it (relay spec/rootheld/OneShotUse.tla
// NoUseAfterCancel). The roster's cancel is the issuer's own.
func cancelLogged(l *orglog.Log, person string, now time.Time, write func(orglog.CodeCancel) error) error {
	if l == nil {
		return nil
	}
	for _, id := range l.State().OpenInvites(person, now) {
		if err := write(orglog.CodeCancel{Code: id}); err != nil {
			return fmt.Errorf("%s's invite was not cancelled, it can still be redeemed (run nfltr people remove %s again): %w", person, person, err)
		}
	}
	return nil
}

func cmdPeopleInvite(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr people invite", flag.ContinueOnError)
	admin := fs.Bool("admin", false, "invite an admin (who may invite and remove members); default a member")
	rule := fs.String("sign-in", "", "the sign-in `rule` the person signs in by (nfltr org sso list; default the only one), or your IdP's issuer URL: its rule, added when there is none (with --client-id and --group)")
	client := fs.String("client-id", "", "a new rule's nfltr app client `id` at the IdP (--sign-in URL)")
	group := fs.String("group", defaultGroup, "a new rule's `groups`, comma separated: the groups the person's machines join (--sign-in URL)")
	out := fs.String("out", "", "write the invite to `FILE` (0600) instead of printing it")
	allow := fs.String("allow", "", "also let the person use `MACHINE/SERVICE` (or GROUP/SERVICE): the rule nfltr access allow EMAIL MACHINE/SERVICE signs, signed with the invite under one passphrase")
	pos, err := parseArgs(fs, args, e)
	if err != nil {
		return usageError{err}
	}
	if len(pos) != 1 || !strings.Contains(pos[0], "@") {
		return usageError{errors.New("usage: nfltr people invite EMAIL [--admin] [--sign-in RULE|URL [--client-id ID] [--group G]] [--allow MACHINE/SERVICE] [--out FILE]")}
	}
	person, role := strings.ToLower(pos[0]), orgpki.RoleMember
	if *admin {
		role = orgpki.RoleAdmin
	}
	v, err := readRoot(e)
	if err != nil {
		return err
	}
	has, err := invitable(rosterOf(v.entries, e.now()), person)
	if err != nil { // before a sign-in rule or a passphrase
		return err
	}
	if has != "" && has != role {
		if *admin {
			return fmt.Errorf("%s; nothing was signed", orgpki.OtherRole(person, has, role))
		}
		role = has // back as who they are
	}
	if strings.HasPrefix(*rule, "https://") || strings.HasPrefix(*rule, "http://") {
		if *rule, err = ruleAt(e, v.rules, *rule, *client, *group); err != nil {
			return err
		}
		if v, err = readRoot(e); err != nil {
			return err
		}
	}
	if len(v.rules) == 0 && *rule == "" {
		return fmt.Errorf("the issuer has no sign-in rule, so an invited person cannot sign in: name your IdP with the invite, nfltr people invite %s --sign-in https://YOUR-IDP --client-id ID (it adds the rule; or nfltr org sso add first); nothing was signed", person)
	}
	r, err := pickRule(v.rules, *rule)
	if err != nil {
		return err
	}
	var grant *grantChange
	if *allow != "" {
		if grant, err = inviteGrant(e, person, *allow); err != nil {
			return err
		}
		if err := onlyNamed(e, grant, person, r.Groups); err != nil {
			return err
		}
	} else {
		saysAll(e, person, r.Groups)
	}
	if open := rosterOf(v.entries, e.now()).Invites; has != "" && slices.ContainsFunc(open, func(i inviteView) bool { return i.Email == person }) {
		// Not by people remove, which ends the invite of somebody new: this
		// person it would remove for good.
		if _, err := ownerAct(e, orgpki.PeopleAct{Act: orgpki.PeopleCancel, Person: person}, question{what: "cancel " + person + "'s earlier invite, for a new one,"}); err != nil {
			return err
		}
		fmt.Fprintf(e.stderr, "cancelled %s's earlier invite: it cannot be redeemed\n", person)
		if v, err = readRoot(e); err != nil {
			return err
		}
	}
	rules := v.access
	if grant != nil && grant.p != nil {
		rules = grant.p.Rules
	}
	saysAhead(e.stderr, v.entries, rules)
	n, err := makeInvite(e, v, person, role, r)
	if err != nil {
		return err
	}
	return inviteSigned(e, v, n, "invite "+person+" as "+role, grant, func() error { return showInvite(e, n, *out) })
}

// invitable refuses an invite the issuer would refuse for who person is
// in the roster, and says what works instead. role is the person's when the
// invite brings them back (in the roster, no live machine left), "" for a
// new person.
func invitable(r rosterView, person string) (role string, err error) {
	for _, p := range r.People {
		switch {
		case p.Email != person:
		case p.Removed:
			return "", fmt.Errorf("%s was removed, and a removed address never joins again (an invite is for a new person): invite another address of theirs, nfltr people invite OTHER-EMAIL; nothing was signed", person)
		case p.live != "":
			return "", fmt.Errorf("%s. To let them use a service: nfltr access allow %s MACHINE/SERVICE; nothing was signed", orgpki.InOrganisation(person, p.live), person)
		default:
			return p.Role, nil
		}
	}
	return "", nil
}

// madeInvite is an invite not signed yet: the act the root signs and the
// text the person gets.
type madeInvite struct {
	act  orgpki.PeopleAct
	text string
	// groups are the sign-in rule's: the member log's invite names them,
	// and the device's join takes them, as the issuer's sign-in did.
	groups []string
	// back: the person is in the organisation, and comes back on a new
	// machine.
	back bool
}

// saysAhead says which machines rules name that the organisation never had:
// the issuer gives such a name to no invited machine.
func saysAhead(w io.Writer, entries []orgpki.Entry, rules []orgid.Rule) {
	names := slices.DeleteFunc(orgpki.RuleMachines(rules), func(n string) bool {
		return slices.ContainsFunc(entries, func(en orgpki.Entry) bool { return en.Act == orgpki.ActIssued && en.Name == n })
	})
	if len(names) == 0 {
		return
	}
	add := "NAME"
	if len(names) == 1 {
		add = names[0]
	}
	fmt.Fprintf(w, "Note: an access rule names %s, not in the organisation yet, and an invited machine never gets such a name: a code gives it (nfltr machines add %s).\n", strings.Join(names, ", "), add)
}

// makeInvite is an invite for person as role under the sign-in rule r
// (nfltr people invite; a dashboard request's, approveRequest): the relay
// code for their machine first (a refusal costs no passphrase), the
// invite and its key. Nothing is signed.
func makeInvite(e env, v rootView, person, role string, r orgpki.SignInRule) (madeInvite, error) {
	relayCode := ""
	if e.relayCode != nil {
		var err error
		// A name no machine of the organisation had, and no access rule
		// names: the machine takes its relay name there too, and a removed
		// machine's or a rule's is refused.
		relayCode, err = e.relayCode(orgenrol.NumberedName(inviteMachineName(person), func(n string) bool {
			return slices.ContainsFunc(v.entries, func(en orgpki.Entry) bool { return en.Name == n }) ||
				slices.Contains(orgpki.RuleMachines(v.access), n) // RULED
		}))
		if errors.Is(err, errNoRelayCode) {
			relayCode, err = "", nil
		}
		if err != nil {
			return madeInvite{}, fmt.Errorf("the relay code for %s's machine: %w (nothing was signed)", person, err)
		}
	}
	invite, key, err := orgpki.NewInvite(v.pins.OrgID)
	if err != nil {
		return madeInvite{}, err
	}
	return madeInvite{
		groups: r.Groups,
		back:   slices.ContainsFunc(rosterOf(v.entries, e.now()).People, func(p personView) bool { return p.Email == person }),
		act:    orgpki.PeopleAct{Act: orgpki.PeopleInvite, Person: person, Role: role, InviteKey: key},
		text:   formatInvite(inviteBundle{Invite: invite, Root: orgid.Fingerprint(v.pins.Root), Recovery: orgid.Fingerprint(recoveryNow(e, v)), Rule: r.ID, IdP: r.Issuer, Client: r.ClientIDs[0], Relay: relayCode}),
	}, nil
}

// inviteWords go with an invite to the person it is for. The hosted
// dashboard shows the same words.
const inviteWords = "On your computer, run: curl -fsSL https://nfltr.xyz/install.sh | sh -s -- %s   Paste this invite when it asks. It works once, for %s, until %s. Step by step: %s"

// showInvite shows a signed invite's text once on this machine (stdout,
// or the 0600 file out) with the words to send it with. A file that could
// not be written loses no invite: it is shown on stdout then, and the
// error says so.
func showInvite(e env, n madeInvite, out string) error {
	person, role, text := n.act.Person, n.act.Role, n.text
	until := e.now().Add(orgpki.InviteLife).UTC().Format(time.RFC3339)
	useBy := until // when the machine must have joined: a relay code in the invite ends first
	// An invite naming no relay is nfltr.xyz's: nfltr login --join signs a
	// new machine in in the browser first (a signed-in one joins only).
	how := "login --join -"
	r, ok := InviteRelay([]byte(text))
	if ok {
		how = "join"
	}
	if r.Code != "" {
		useBy = e.now().Add(relayCodeLife).UTC().Format(time.RFC3339)
	}
	send := fmt.Sprintf("Send %s the invite with this: \""+inviteWords+"\"", person, how, person, useBy, JoinGuideURL)
	if r.Code != "" {
		again := fmt.Sprintf("nfltr people remove %s, then invite again", person)
		if n.back { // a removal of theirs is for good
			again = fmt.Sprintf("nfltr people invite %s again, which ends this invite", person)
		}
		send += " (Its relay code lasts an hour. After that: " + again + ".)"
	}
	if ok && r.Code == "" { // this machine mints no relay code (inviterelay.go)
		send = fmt.Sprintf("The invite names relay %s, which enrols %s's machine by a relay code that only its admin machine or operator makes: on the relay, nfltr-relay machines code --name %s --account ACCOUNT (an hour). Send %s both with this: \"Install nfltr (%s), save the invite and the relay code, and run nfltr login --join INVITE --code-file CODE. The invite works once, for %s, until %s.\"",
			r.Relay, person, inviteMachineName(person), person, JoinGuideURL, person, until)
	}
	if role == orgpki.RoleAdmin && !n.back {
		send += fmt.Sprintf("\nOnce %s has joined, run here: nfltr people set %s admin. It gives their machine the key an admin signs with.", person, person)
	}
	if l := AloneReminder(e.dir, e.now()); l != "" {
		send += "\nWarning: " + l
	}
	var unwritten error
	if out != "" {
		if err := atomicfile.Write(out, []byte(text), 0o600); err != nil {
			unwritten = fmt.Errorf("the invite above stands, but it is not in %s (%w): save it from here", out, err)
		}
	}
	if out != "" && unwritten == nil {
		fmt.Fprintf(e.stdout, "invited %s as %s until %s; the invite is in %s\n%s\n", person, role, until, out, send)
		return nil
	}
	fmt.Fprintf(e.stderr, "invited %s as %s until %s. The invite below is shown once and works once.\n%s\n", person, role, until, send)
	fmt.Fprint(e.stdout, text)
	return unwritten
}

// ruleAt is the id of the sign-in rule at the IdP issuer (people invite
// --sign-in URL), added (as nfltr org sso add, id the
// URL's host as a DNS label) with client and groups when the issuer has none there.
func ruleAt(e env, rules []orgpki.SignInRule, issuer, client, groups string) (string, error) {
	for _, r := range rules {
		if r.Issuer == issuer {
			return r.ID, nil
		}
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return "", usageError{fmt.Errorf("--sign-in %q: not an issuer URL", issuer)}
	}
	if client == "" {
		return "", usageError{fmt.Errorf("the issuer has no sign-in rule at %s: name the nfltr app's client id there with --client-id", issuer)}
	}
	r := orgpki.SignInRule{ID: ruleID(u.Host), Issuer: issuer, ClientIDs: splitList(client), App: "nfltr", Groups: splitList(groups)}
	if err := withIssuer(e, func(iss *orgpki.Issuer) error { return iss.AddSignInRule(r, e.now()) }); err != nil {
		return "", err
	}
	fmt.Fprintf(e.stderr, "sign-in rule %s: people you invite sign in at %s and their machines join groups %s\n", r.ID, r.Issuer, strings.Join(r.Groups, ","))
	return r.ID, nil
}

// signInRules are the issuer's sign-in rules as its log holds them.
func signInRules(entries []orgpki.Entry) []orgpki.SignInRule {
	rules := map[string]orgpki.SignInRule{}
	for _, en := range entries {
		switch {
		case en.Act == orgpki.ActRule && en.Rule != nil:
			rules[en.Rule.ID] = *en.Rule
		case en.Act == orgpki.ActRuleRemoved:
			delete(rules, en.Name)
		}
	}
	return slices.SortedFunc(maps.Values(rules), func(a, b orgpki.SignInRule) int { return strings.Compare(a.ID, b.ID) })
}

func pickRule(rules []orgpki.SignInRule, id string) (orgpki.SignInRule, error) {
	ids := make([]string, len(rules))
	for i, r := range rules {
		if r.ID == id {
			return r, nil
		}
		ids[i] = r.ID
	}
	switch {
	case len(rules) == 0:
		return orgpki.SignInRule{}, errors.New("the issuer has no sign-in rule, so an invited person cannot sign in: add your IdP first (nfltr org sso add --id ID --issuer URL --client-id ID --groups G); nothing was signed")
	case id != "":
		return orgpki.SignInRule{}, usageError{fmt.Errorf("no sign-in rule %q: the issuer has %s", id, strings.Join(ids, ", "))}
	case len(rules) > 1:
		return orgpki.SignInRule{}, usageError{fmt.Errorf("the issuer has sign-in rules %s: say which with --sign-in", strings.Join(ids, ", "))}
	}
	return rules[0], nil
}

func cmdPeopleSet(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr people set", flag.ContinueOnError)
	pos, err := parseArgs(fs, args, e)
	if err != nil {
		return usageError{err}
	}
	if len(pos) != 2 || pos[1] != orgpki.RoleAdmin && pos[1] != orgpki.RoleMember {
		return usageError{errors.New("usage: nfltr people set EMAIL admin|member (the owner is the root's holder: nfltr org move moves it)")}
	}
	person := strings.ToLower(pos[0])
	_, err = setRole(e, person, pos[1], question{what: "make " + person + " " + pos[1]})
	return err
}

func cmdPeopleRemove(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr people remove", flag.ContinueOnError)
	pos, err := parseArgs(fs, args, e)
	if err != nil {
		return usageError{err}
	}
	if len(pos) != 1 {
		return usageError{errors.New("usage: nfltr people remove EMAIL")}
	}
	person := strings.ToLower(pos[0])
	rest, err := removePerson(e, person, question{})
	if err != nil {
		return err
	}
	rest()
	return nil
}

// invitedOnly reports whether person holds an open invite and is not in
// the roster (people remove voids the invite then). Off the root's
// machine an admin's member log decides: a person it holds no live
// entry of is taken as an invite, which the issuer refuses if there is
// none.
func invitedOnly(e env, person string) bool {
	if !onRootMachine(e) {
		m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
		if err != nil || !m.HoldsLog() {
			return false // adminPeopleAct reports it
		}
		o, err := linkOf(e, m)
		if err != nil {
			return false
		}
		st := o.l.State()
		_, in := st.Persons[person]
		return !in && !st.RemovedPersons[person]
	}
	v, err := readRoot(e)
	if err != nil {
		return false // ownerAct reports it
	}
	if v.moved { // the issuer's log here ends at the move: an invite made since is in the member log
		b, err := openPeople(e, v)
		if err != nil || b.read(0) != nil || b.l == nil {
			return false // as above
		}
		st := b.l.State()
		_, in := st.Persons[person]
		return !in && len(st.OpenInvites(person, e.now())) > 0
	}
	if slices.ContainsFunc(v.entries, func(en orgpki.Entry) bool { return en.Act == orgpki.ActIssued && en.Person == person }) {
		return false // a machine of theirs got in, whatever the roster says of the invite
	}
	r := rosterOf(v.entries, e.now())
	return !slices.ContainsFunc(r.People, func(p personView) bool { return p.Email == person && !p.Removed }) &&
		slices.ContainsFunc(r.Invites, func(i inviteView) bool { return i.Email == person })
}

// printRemoval is the list of what a removal did (relay
// spec/people/People.tla Offboard): every credential of every machine of
// the person, their grants, and what is out of reach.
func printRemoval(w io.Writer, r orgpki.Removal) {
	fmt.Fprintf(w, "removed %s, in one act:\n", r.Person)
	fmt.Fprintf(w, "  roster: %s left it; their invites and machine codes are void\n", r.Person)
	if len(r.Filed) == 0 {
		fmt.Fprintln(w, "  machines: none")
	}
	for _, f := range r.Filed {
		fmt.Fprintf(w, "  %s: organisation certificate revoked, in the issuer's new CRL (members end its sessions as it reaches them, seconds while nfltr up runs; at worst the CRL's life)\n", f.Name)
	}
	if len(r.Grants) == 0 {
		fmt.Fprintf(w, "  grants: none held or approved by %s\n", r.Person)
	}
	for _, g := range r.Grants {
		fmt.Fprintf(w, "  grant %s: revoked (held or approved by %s), in the new CRL\n", g, r.Person)
	}
}

// roster is the people part of the log: each person's role and machines,
// and the invites not redeemed.
type rosterView struct {
	People  []personView `json:"people"`
	Invites []inviteView `json:"invites"`
}

type personView struct {
	Email    string   `json:"email"`
	Role     string   `json:"role"`
	Removed  bool     `json:"removed,omitempty"`
	Machines []string `json:"machines"`
	// When they were removed, or left by themselves (nfltr people leave).
	RemovedAt time.Time `json:"removed_at,omitzero"`
	LeftAt    time.Time `json:"left_at,omitzero"`
	// live is one of Machines that still renews, "" when none does: an
	// invite brings the person back (orgpki's comesBack).
	live string
}

type inviteView struct {
	Email   string    `json:"email"`
	Role    string    `json:"role"`
	Expires time.Time `json:"expires"`
}

func rosterOf(entries []orgpki.Entry, now time.Time) rosterView {
	people := map[string]*personView{}
	invites := map[string]inviteView{}
	machines := map[string]string{} // name -> person
	until := map[string]time.Time{} // name -> its newest certificate's end
	for _, en := range entries {
		if en.Name != "" && !en.NotAfter.IsZero() {
			until[en.Name] = en.NotAfter
		}
		switch {
		case en.Act == orgpki.ActInvite:
			invites[en.Invite] = inviteView{Email: en.Person, Role: en.Role, Expires: en.NotAfter}
		case en.Act == orgpki.ActInviteVoid:
			delete(invites, en.Invite)
		case en.Act == orgpki.ActIssued && en.Invite != "":
			delete(invites, en.Invite)
			people[en.Person] = &personView{Email: en.Person, Role: en.Role}
			machines[en.Name] = en.Person
		case en.Act == orgpki.ActIssued && en.Person != "":
			machines[en.Name] = en.Person
		case en.Act == orgpki.ActRole && people[en.Person] != nil:
			people[en.Person].Role = en.Role
		case en.Act == orgpki.ActRevoked && en.Person != "":
			if p := people[en.Person]; p != nil {
				if !p.Removed {
					p.RemovedAt = en.Time
				}
				p.Removed = true
			}
			for n, p := range machines {
				if p == en.Person {
					delete(machines, n)
				}
			}
		case en.Act == orgpki.ActRevoked && en.Name != "":
			delete(machines, en.Name)
		}
	}
	var v rosterView
	for _, p := range people {
		p.Machines = []string{}
		for n, who := range machines {
			if who == p.Email {
				p.Machines = append(p.Machines, n)
			}
		}
		slices.Sort(p.Machines)
		if i := slices.IndexFunc(p.Machines, func(n string) bool { return orgpki.Renews(until[n], now) }); i >= 0 {
			p.live = p.Machines[i]
		}
		v.People = append(v.People, *p)
	}
	slices.SortFunc(v.People, func(a, b personView) int { return strings.Compare(a.Email, b.Email) })
	for _, inv := range invites {
		if now.Before(inv.Expires) {
			v.Invites = append(v.Invites, inv)
		}
	}
	slices.SortFunc(v.Invites, func(a, b inviteView) int { return strings.Compare(a.Email, b.Email) })
	return v
}

func cmdPeopleList(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr people list", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the roster as JSON")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	iv, err := readRoot(e)
	if isMember(e) && (iv.moved || !onRootMachine(e)) { // the issuer is elsewhere: its status says who is in
		return listFromStatus(e, *asJSON)
	}
	if err != nil {
		return err
	}
	v := rosterOf(iv.entries, e.now())
	if err := markLeft(e, iv.pins.Root, &v); err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(e.stdout).Encode(v)
	}
	if orgissuer.RootHere(e.dir) {
		fmt.Fprintf(e.stdout, "organisation %s; you, the root's holder, are its owner\n", iv.pins.OrgID)
	} else {
		fmt.Fprintf(e.stdout, "organisation %s; this machine runs its issuer\n", iv.pins.OrgID)
	}
	if len(v.People) == 0 && len(v.Invites) == 0 {
		fmt.Fprintln(e.stdout, "Only you so far: nfltr people invite EMAIL")
	}
	printRoster(e, v)
	if l := AloneReminder(e.dir, e.now()); l != "" {
		fmt.Fprintln(e.stderr, "Warning: "+l)
	}
	return nil
}

func printRoster(e env, v rosterView) {
	for _, p := range v.People {
		ms := strings.Join(p.Machines, ", ")
		if ms == "" {
			ms = "no machine"
		}
		if p.Removed {
			fmt.Fprintf(e.stdout, "%-30s removed%s\n", p.Email, onDay(p.RemovedAt))
			continue
		}
		if !p.LeftAt.IsZero() {
			fmt.Fprintf(e.stdout, "%-30s left%s\n", p.Email, onDay(p.LeftAt))
			continue
		}
		fmt.Fprintf(e.stdout, "%-30s %-7s %s\n", p.Email, p.Role, ms)
	}
	for _, inv := range v.Invites {
		fmt.Fprintf(e.stdout, "%-30s %-7s invited, expires %s\n", inv.Email, inv.Role, inv.Expires.UTC().Format(time.RFC3339))
	}
}

// onDay is " on" and at's day; nothing for no date.
func onDay(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return " on " + at.UTC().Format(time.DateOnly)
}

// markLeft dates in v each person who left by themselves, as this machine's
// member log, the issuer's own, has it.
func markLeft(e env, root *x509.Certificate, v *rosterView) error {
	s, err := orgissuer.Lock(e.dir)
	if err != nil {
		return err
	}
	lines, err := s.MemberLines()
	s.Unlock()
	if err != nil || len(lines) == 0 {
		return err
	}
	l, err := orgpki.PinMemberLog(root.PublicKey, lines)
	if err != nil {
		return err
	}
	left := l.State().LeftAt
	for i, p := range v.People {
		if !p.Removed {
			v.People[i].LeftAt = left[p.Email]
		}
	}
	return nil
}

// listFromStatus is people list off the issuer's machine: the roster as the
// issuer's signed status has it.
func listFromStatus(e env, asJSON bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m, err := readMember(ctx, e)
	if err != nil {
		return fmt.Errorf("who is in the organisation is not read from the relay (%w): nfltr status checks this machine and its relay", err)
	}
	var v rosterView
	for _, p := range m.st.People {
		pv := personView{Email: p.Email, Role: p.Role, Removed: p.Removed, Machines: []string{}, RemovedAt: p.RemovedAt, LeftAt: p.LeftAt}
		for _, sm := range m.st.Members {
			if sm.Person == p.Email && !sm.Revoked {
				pv.Machines = append(pv.Machines, sm.Name)
			}
		}
		v.People = append(v.People, pv)
	}
	for _, i := range m.st.Invites {
		v.Invites = append(v.Invites, inviteView{Email: i.Person, Role: i.Role, Expires: i.Expires})
	}
	if asJSON {
		return json.NewEncoder(e.stdout).Encode(v)
	}
	fmt.Fprintf(e.stdout, "organisation %s, as its issuer signed it at %s\n", m.pins.OrgID, m.st.At.UTC().Format(time.RFC3339))
	printRoster(e, v)
	if m.st.MachineLimit > 0 {
		fmt.Fprintln(e.stdout, limitWords(m.st.MachineLimit))
	}
	return nil
}

// PeopleHelpDoc is the registry help of `nfltr people`.
func PeopleHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr people invite|list|set|limit|leave|remove ...",
		Examples: []string{
			"nfltr people invite ana@example.com          A single-use invite for a member, valid 7 days (the passphrase)",
			"nfltr people invite lee@example.com --admin --out lee.invite   An admin's, written to a 0600 file",
			"nfltr people invite ana@example.com --allow db-1/pg   The invite and ana's rule for db-1/pg, one passphrase",
			"nfltr people list                            People, roles, machines and open invites",
			"nfltr people set ana@example.com admin       Make ana an admin",
			"nfltr people limit 3                         Each member may have up to 3 machines",
			"nfltr people leave                           On your own machine: leave the organisation",
			"nfltr people remove lee@example.com          Void lee's open invite",
			"nfltr people remove ana@example.com          Remove ana: every machine of theirs revoked at once",
		},
		Footer: []string{"Run on the machine that holds the organisation's root and its issuer: each change is one root signature, checked and logged by the issuer. The person joins with nfltr join on their own machine. On a relay you run whose admin machine this is, the invite carries the person's relay code too, and nfltr join enrols their machine there first."},
	}
}
