// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// A person act is one change in two places: the issuer's roster (the role,
// the certificates) and the member log (the admin keys, the person), which
// every member replays. ownerAct does both, for nfltr people and for a
// request approved from the dashboard alike (relay
// spec/rootheld/RoleChange.tla): authority taken away starts in the log,
// authority given at the issuer; a run that stops between any two steps is
// finished by the next one, which finds what is done already and does not
// do it twice; and it ends well only on a copy of the log as new as the
// issuer's answer (DoneMeansBoth).

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// question is how a person act is asked of the root: what its prompt says
// ("": the act's own words), and for a dashboard's request notAfter, when the
// act is void, and answerBy, when the relay must hold the result.
type question struct {
	what               string
	notAfter, answerBy time.Time
	groups             []string // an invite's (madeInvite)
}

// changed is what a person act did.
type changed struct {
	orgpki.Removal
	already bool // the roster held the act's end before this run
	logged  int  // the entries this run added to the member log
	// keyless: the person's machines that hold no admin key and get none
	// again (undelegated before), for a promotion.
	keyless []string
}

// errHalfDone: a person act stopped after its first change.
var errHalfDone = errors.New("stopped half way")

// actCommand is the command that does a on the root's machine.
func actCommand(a orgpki.PeopleAct) string {
	switch a.Act {
	case orgpki.PeopleRole:
		return "nfltr people set " + a.Person + " " + a.Role
	case orgpki.PeopleInvite:
		if a.Role == orgpki.RoleAdmin {
			return "nfltr people invite " + a.Person + " --admin"
		}
		return "nfltr people invite " + a.Person
	}
	return "nfltr people remove " + a.Person
}

// peopleAct is ownerAct on the root's machine, else the act of this
// admin's machine (adminPeopleAct).
func peopleAct(e env, a orgpki.PeopleAct, q question) (changed, error) {
	if onRootMachine(e) {
		return ownerAct(e, a, q)
	}
	return adminPeopleAct(e, a)
}

// ownerAct has the root sign a (its prompt says q.what), its entries in the
// member log and, for a removal in a hosted organisation, the hosted
// signer's next version, under one approval, and the issuer (nfltr up or
// nfltr node, here or on the machine it moved to) take them. What the
// member log could not take is refused before the root is asked. An act
// whose two halves were done before is the issuer's refusal
// (orgpki.ErrAlready).
func ownerAct(e env, a orgpki.PeopleAct, q question) (changed, error) {
	var c changed
	v, err := readRoot(e)
	if err != nil {
		return c, err
	}
	b, err := openPeople(e, v)
	if err != nil {
		return c, err
	}
	if err := b.read(0); err != nil {
		return c, fmt.Errorf("%w; nothing was signed; then run %s here", err, actCommand(a))
	}
	if a.Act == orgpki.PeopleRole && a.Role == orgpki.RoleAdmin {
		if c.keyless = b.keyless(a.Person); len(c.keyless) > 0 {
			if err := noAdminKey(b.l.State(), a.Person); err != nil {
				return c, fmt.Errorf("%w; nothing was signed", err)
			}
		}
	}
	if a.Act == orgpki.PeopleRemove && !b.known(a.Person) {
		return c, fmt.Errorf("%s is not in the organisation: nfltr people list shows who is; nothing was signed", a.Person)
	}
	keys, err := rootKeysOf(v.pins.RootKind, e)
	if err != nil {
		return c, err
	}
	root, err := keys.OpenBatch(v.pins.RootLabel, v.pins.Root.PublicKey, q.what+" in organisation "+v.pins.OrgID, b.signatures(a))
	if err != nil {
		return c, err
	}
	defer func() { _ = root.Close() }()
	b.root, b.groups = root, q.groups
	return b.do(a, c)
}

// people is one run of a person act on the root's machine: the member log
// as far as it was read, nil for an organisation that has none.
type people struct {
	e      env
	v      rootView
	mb     orgenrol.Mailbox
	root   crypto.Signer
	l      *orglog.Log
	groups []string // question's
}

func openPeople(e env, v rootView) (*people, error) {
	mb, err := e.mailbox()
	if err != nil {
		return nil, err
	}
	b := &people{e: e, v: v, mb: transportcli.DeclareOrg(mb, mailboxclient.ShareMember)}
	if v.moved { // this machine's copy of the issuer's log ends at the move: the head an act names is the status's
		sr, ok := mb.(statusReader)
		if !ok {
			return nil, errors.New("this relay client reads no organisation status")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		st, err := verifiedStatus(ctx, sr, v.pins)
		if err != nil {
			return nil, err
		}
		b.v.head = st.Head
	}
	return b, nil
}

// read reads the member log until it holds n entries: the issuer's copy
// when this machine holds it, and the one the relay holds, which may be
// behind (RoleChange.tla any-copy).
func (b *people) read(n uint64) error {
	ctx, cancel := context.WithTimeout(context.Background(), orgenrol.AnswerWait)
	defer cancel()
	l, err := readTo(ctx, n, func() (*orglog.Log, error) { return b.readOnce(ctx) })
	if err == nil {
		b.l = l
	}
	return err
}

func (b *people) readOnce(ctx context.Context) (*orglog.Log, error) {
	org, root := b.v.pins.OrgID, b.v.pins.Root.PublicKey
	l, err := orgenrol.ReadLog(ctx, b.mb, org, root, 0)
	if err != nil {
		return nil, fmt.Errorf("the organisation's member log: %w", err)
	}
	none := false
	ownIssuer(b.e.dir, org, func(iss *orgpki.Issuer) {
		switch lines := iss.MemberLog(); {
		case lines == nil:
			none = l == nil // made before the member log, and never given one
		case l == nil:
			l, err = orgpki.PinMemberLog(root, lines)
		default:
			_ = l.Merge(lines...) // as mergeHeld: a line refused is not taken
		}
	})
	if err != nil || none {
		return nil, err
	}
	if l == nil {
		return nil, fmt.Errorf("the relay holds no member log of organisation %s, so this change cannot be written there: start its issuer (nfltr up on the machine that holds it)", org)
	}
	if id, err := orglog.KeyID(root); err != nil || l.State().Root != id {
		return nil, fmt.Errorf("the root on this machine is not organisation %s's root any more (it was rotated), so the member log takes nothing it signs: go to the machine that holds the new root", org)
	}
	return l, nil
}

// readTo reads the member log with read, once a second, until it holds n
// entries or ctx ends.
func readTo(ctx context.Context, n uint64, read func() (*orglog.Log, error)) (*orglog.Log, error) {
	for {
		l, err := read()
		if err != nil || l == nil {
			return l, err
		}
		_, at := l.Head()
		if at >= n {
			return l, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("the relay holds the member log up to entry %d, not yet %d, the issuer's last", at, n)
		case <-time.After(readAgain):
		}
	}
}

// readAgain is the pause between two reads of the member log.
var readAgain = time.Second

// signatures is at most how many a asks of the root: its own, its entries
// in the member log (one for each machine of the person, a removal's or an
// invite's own) and the hosted signer's next version (redelegate).
func (b *people) signatures(a orgpki.PeopleAct) int {
	n := 2
	if b.l != nil && (a.Act == orgpki.PeopleRole || a.Act == orgpki.PeopleRemove) {
		for _, m := range b.l.State().Machines {
			if m.Person == a.Person {
				n++
			}
		}
	}
	if a.Act == orgpki.PeopleRemove && hosted(b.e) {
		n++
	}
	return n
}

// do runs a's steps in their order.
func (b *people) do(a orgpki.PeopleAct, c changed) (changed, error) {
	half := func(err error) error {
		return fmt.Errorf("%w: %w; what is done stays, run %s here to finish it", errHalfDone, err, actCommand(a))
	}
	takes := a.Act == orgpki.PeopleRemove || a.Act == orgpki.PeopleRole && a.Role == orgpki.RoleMember
	if takes { // authority taken away: the log first, so a stop leaves less of it (and the log removes no one who holds an admin key)
		if err := b.log(&c, func() []logOp { return b.keysToTake(a.Person) }); err != nil {
			if c.logged > 0 {
				err = half(err)
			}
			return c, err
		}
	}
	if a.Act == orgpki.PeopleCancel { // the member log first: a cancel that fails half way is run again, and the invite is open on the roster still
		if err := cancelLogged(b.l, a.Person, b.e.now(), func(cc orglog.CodeCancel) error { return b.append(logOp{orglog.OpCodeCancel, cc}) }); err != nil {
			return c, err
		}
	}
	r, n, err := b.send(a)
	c.Removal, c.already = r, errors.Is(err, orgpki.ErrAlready)
	if err != nil && !c.already {
		if c.logged > 0 {
			err = half(err)
		}
		return c, err
	}
	if b.l == nil || a.Act == orgpki.PeopleCancel {
		return c, err
	}
	if a.Act == orgpki.PeopleInvite {
		return c, b.invited(a)
	}
	if rerr := b.read(n); rerr != nil {
		return c, half(rerr)
	}
	if lerr := b.log(&c, func() []logOp {
		switch {
		case a.Act == orgpki.PeopleRemove:
			ops := b.keysToTake(a.Person)
			if _, held := b.l.State().Persons[a.Person]; held { // every machine of the person refused from the log too
				ops = append(ops, logOp{orglog.OpPersonRemove, orglog.PersonRemove{Email: a.Person}})
			}
			return ops
		case takes:
			return b.keysToTake(a.Person)
		case c.already: // finishing a promotion: a machine added since with less stays with less
			return b.keysToGive(a.Person)
		}
		return roleOps(b.l.State(), addedKeys(b.l), a.Person, a.Role)
	}); lerr != nil {
		return c, half(lerr)
	}
	if a.Act == orgpki.PeopleRemove {
		redelegate(b.e, b.root) // hosted: the issuer revoked the person's machines, the relay's hosted signer gets the CRL
	}
	if c.logged > 0 {
		return c, nil
	}
	return c, err // nothing was left to do: the issuer's refusal
}

// log has the root sign what todo names and the issuer append it, one entry
// after the other, until todo names nothing. An entry another run added
// first is refused and no longer named.
func (b *people) log(c *changed, todo func() []logOp) error {
	for b.l != nil {
		ops := todo()
		if len(ops) == 0 {
			break
		}
		if err := b.append(ops[0]); err == nil {
			c.logged++
		} else if slices.Contains(todo(), ops[0]) {
			return fmt.Errorf("the member log: %w", err)
		}
	}
	return nil
}

func (b *people) append(o logOp) error {
	ctx, cancel := context.WithTimeout(context.Background(), orgenrol.AnswerWait+30*time.Second)
	defer cancel()
	return orgenrol.Append(ctx, b.mb, b.v.pins.OrgID, b.l, func(prev string, n uint64) ([]byte, error) {
		return orgpki.SignLogEntry(b.root, orgpki.LogID(b.l), prev, n, o.op, o.body, b.e.now())
	}, orgenrol.AnswerWait)
}

// send has the root sign a and the issuer take it: what a removal filed,
// and how many entries the issuer's member log holds.
func (b *people) send(a orgpki.PeopleAct) (orgpki.Removal, uint64, error) {
	// the head this machine's copy of the issuer's log has: the issuer
	// refuses an act naming one before the roster's last change
	a.OrgID, a.Head = b.v.pins.OrgID, b.v.head
	req, err := orgpki.SignPeople(a, b.root, nil, b.e.now())
	if err != nil {
		return orgpki.Removal{}, 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), orgenrol.AnswerWait+30*time.Second)
	defer cancel()
	return orgenrol.SendPeopleAt(ctx, b.mb, a.OrgID, req, orgenrol.AnswerWait)
}

// invited adds the member log's invite: the one-shot key the device's join
// entry is signed by; the roster's stays the issuer's copy.
func (b *people) invited(a orgpki.PeopleAct) error {
	k, err := orglog.EncodeKey(ed25519.PublicKey(a.InviteKey))
	if err != nil {
		return err
	}
	inv := orglog.Invite{Key: k, Email: a.Person, Expires: b.e.now().Add(orgpki.InviteLife).UTC().Format(time.RFC3339), Groups: b.groups, May: orglog.Powers()} // the person's own machine: what its person may do, it may
	if err := b.append(logOp{orglog.OpInvite, inv}); err != nil {
		return fmt.Errorf("the invite is on the issuer's roster, not in the member log, so no one can join by it (run nfltr people remove %s, then invite them again): %w", a.Person, err)
	}
	return nil
}

// keysToTake are the undelegations of the person's admin keys: every key
// the log names an admin of that person, its machine in the log or not.
func (b *people) keysToTake(person string) []logOp {
	if b.l == nil {
		return nil
	}
	return roleOps(b.l.State(), nil, person, orgpki.RoleMember)
}

// keysToGive are the delegations of the person's machines whose own entry
// names the admin power and that hold no admin key.
func (b *people) keysToGive(person string) []logOp {
	if b.l == nil {
		return nil
	}
	return mayGetKey(b.l.State(), addedKeys(b.l), person)
}

func mayGetKey(st *orglog.State, added map[string]string, person string) []logOp {
	return slices.DeleteFunc(roleOps(st, added, person, orgpki.RoleAdmin), func(o logOp) bool {
		d, _ := o.body.(orglog.Delegate)
		return !slices.ContainsFunc(personsMachines(st, person), func(m orglog.Machine) bool { return m.Machine == d.Machine && m.Can(orglog.MayAdmin) })
	})
}

// known reports whether person is or was in the organisation: the answer
// "removed" to a mistyped address would leave the person meant in. The
// issuer's log here ends at a move, so the member log counts too, and there
// a removed person as well, whose removal may have stopped half way.
func (b *people) known(person string) bool {
	if slices.ContainsFunc(b.v.entries, func(en orgpki.Entry) bool { return en.Act == orgpki.ActIssued && en.Person == person }) {
		return true
	}
	if b.l == nil {
		return b.v.moved // the issuer answers
	}
	st := b.l.State()
	_, in := st.Persons[person]
	return in || st.RemovedPersons[person]
}

// noAdminKey refuses an admin role for person when no machine of theirs can
// hold an admin key.
func noAdminKey(st *orglog.State, person string) error {
	gone := keylessOf(st, person)
	if len(gone) == 0 || len(roleOps(st, nil, person, orgpki.RoleMember)) > 0 || len(mayGetKey(st, nil, person)) > 0 {
		return nil
	}
	return fmt.Errorf("no machine of %s can hold an admin key: %s had one that was taken away, and the member log gives a key none again. On %s, make a code for a new name (nfltr machines add %s-2) and join with it, then run nfltr people set %s admin here", person, strings.Join(gone, ", "), gone[0], gone[0], person)
}

// keyless are the person's machines whose admin key was taken away: the
// log gives a key none again.
func (b *people) keyless(person string) []string {
	if b.l == nil {
		return nil
	}
	return keylessOf(b.l.State(), person)
}

func keylessOf(st *orglog.State, person string) []string {
	var names []string
	for _, m := range personsMachines(st, person) {
		if _, admin := st.Admins[m.Key]; !admin && st.Undelegated[m.Key] {
			names = append(names, m.Machine)
		}
	}
	return names
}

// personsMachines are the machines of person the log admits, by name.
func personsMachines(st *orglog.State, person string) []orglog.Machine {
	var ms []orglog.Machine
	for _, m := range st.Machines {
		if m.Person == person {
			ms = append(ms, m)
		}
	}
	slices.SortFunc(ms, func(a, b orglog.Machine) int { return strings.Compare(a.Machine, b.Machine) })
	return ms
}

// setRole gives person role, and says what it did.
func setRole(e env, person, role string, q question) (changed, error) {
	c, err := ownerAct(e, orgpki.PeopleAct{Act: orgpki.PeopleRole, Person: person, Role: role, NotAfter: q.notAfter}, q)
	if err != nil {
		return c, err
	}
	switch {
	case !c.already:
		fmt.Fprintf(e.stdout, "%s is %s from now\n", person, role)
	case role == orgpki.RoleMember:
		fmt.Fprintf(e.stdout, "%s is member already, and still held an admin key in the member log: it is taken away now (%d)\n", person, c.logged)
	default:
		fmt.Fprintf(e.stdout, "%s is admin already, and a machine of theirs held no admin key in the member log: it has one now (%d)\n", person, c.logged)
	}
	for _, m := range c.keyless {
		fmt.Fprintf(e.stderr, "%s stays without an admin key: its key had one that was taken away, and the member log gives a key none again. For one, on %s make a code for a new name (nfltr machines add %s-2) and join with it, then run nfltr people set %s admin again\n", m, m, m, person)
	}
	return c, nil
}

// removePerson removes person, or voids their invite when they never
// joined, and says what it did. A removal is in effect once it returns;
// rest then says what became of the person's relay machines, which waits.
func removePerson(e env, person string, q question) (rest func(), err error) {
	rest = func() {}
	if done, err := finishPending(e, person, q.answerBy); done { // removed at the issuer and in the log, not yet in effect: the stamp only
		return rest, err
	}
	a := orgpki.PeopleAct{Act: orgpki.PeopleRemove, Person: person, NotAfter: q.notAfter}
	if invitedOnly(e, person) { // an open invite is removed like a member: it is voided
		a.Act = orgpki.PeopleCancel
		if q.what == "" {
			q.what = "void " + person + "'s invite"
		}
		if _, err := peopleAct(e, a, q); err != nil {
			return rest, err
		}
		fmt.Fprintf(e.stdout, "removed %s's open invite: it cannot be redeemed\n", person)
		return rest, nil
	}
	if q.what == "" {
		q.what = "remove " + person + " and revoke every machine of theirs"
	}
	relay := relayMachinesOf(e, person) // before: the relay lists them while they live
	begun, err := beginRemoval(e, person)
	if err != nil {
		return rest, err
	}
	c, err := peopleAct(e, a, q)
	if err != nil && !(begun && errors.Is(err, orgpki.ErrAlready)) { // begun before and all done since: its stamp is left
		if !errors.Is(err, errHalfDone) && !errors.Is(err, orgenrol.ErrNoAnswer) {
			err = errors.Join(err, endRemoval(e, person))
		}
		return rest, err
	}
	if c.already {
		fmt.Fprintf(e.stdout, "%s's removal had stopped half way: finished now\n", person)
	}
	c.Person = person
	printRemoval(e.stdout, c.Removal)
	if err := stampRemoval(e, c.Removal, q.answerBy); err != nil { // hosted: in effect only once stamped (HostedRemove.tla RemoveReturns)
		return rest, err
	}
	return func() {
		relay.wait(e)
		fmt.Fprintf(e.stdout, "Out of reach: addresses others shared with %s, and address keys copied off their machines: rotate the ones that matter (nfltr serve --new-address).\n", person)
	}, nil
}

// roleGaps names each person whose role on the roster and keys in the
// member log disagree, with the command that ends it: problems when the
// log leaves them more than the roster says, warnings when less.
func roleGaps(ps []orgpki.Person, st *orglog.State) (problems, warnings []string) {
	if st == nil {
		return nil, nil
	}
	for _, p := range ps {
		var with []string
		for _, a := range st.Admins {
			if a.Person == p.Email {
				with = append(with, a.Machine)
			}
		}
		slices.Sort(with)
		_, held := st.Persons[p.Email]
		var may []string
		for _, m := range personsMachines(st, p.Email) {
			if m.Can(orglog.MayAdmin) {
				may = append(may, m.Machine)
			}
		}
		switch gone := keylessOf(st, p.Email); {
		case p.Removed && (held || len(with) > 0):
			problems = append(problems, fmt.Sprintf("%s was removed, and the member log still holds them: on the root's machine run nfltr people remove %s to finish it", p.Email, p.Email))
		case p.Removed:
		case p.Role != orgpki.RoleAdmin && len(with) > 0:
			problems = append(problems, fmt.Sprintf("%s is a %s, and %s still holds an admin key in the member log: on the root's machine run nfltr people set %s %s to take it away", p.Email, p.Role, strings.Join(with, ", "), p.Email, p.Role))
		case p.Role == orgpki.RoleAdmin && len(with) == 0 && len(may) > 0 && len(gone) == len(may):
			warnings = append(warnings, fmt.Sprintf("%s is an admin, and no machine of theirs can hold an admin key (it was taken away once): on %s make a code for a new name (nfltr machines add %s-2) and join with it, then on the root's machine run nfltr people set %s admin", p.Email, gone[0], gone[0], p.Email))
		case p.Role == orgpki.RoleAdmin && len(with) == 0 && len(may) > 0:
			warnings = append(warnings, fmt.Sprintf("%s is an admin, and no machine of theirs holds an admin key in the member log, so they can remove no one: on the root's machine run nfltr people set %s admin", p.Email, p.Email))
		}
	}
	return problems, warnings
}
