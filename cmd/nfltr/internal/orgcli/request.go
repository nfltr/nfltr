// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// A change asked for on the dashboard, on the root's machine (nfltr-relay's
// spec/PeopleRequest.tla): a list of changes of people and machines, which
// the relay carries and could have made up. nfltr access approve <id> reads
// the organisation as signed (readNow), makes of the request the plan that
// nfltr org apply makes of a file (planOf), and says that plan: every word is
// this machine's, of what it verified itself, and none the relay's. A request
// that does not fit what it verified is refused, with why and what to run.
// The root is opened once; then the life of the request and the plan are
// checked again, and applyPlan does the plan with a root that signs nothing
// else (shownRoot). The request's id is spent before the prompt, and its
// result is reported to the relay once. A request lives 5 min.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// requestGrace is the relay's wait for a result past a request's life
// (nfltr-relay's orgRequestGrace, PeopleRequest.tla Grace). The root signs
// nothing, and its acts are void at the issuer, half of it after the life, so
// the result reaches the relay before it shows the request expired.
const requestGrace = time.Minute

// requestAhead is how far ahead of this machine's clock the relay's may date a
// request: dated further, it would outlive its 5 min.
const requestAhead = time.Minute

// requestsDir keeps the ids of the requests this machine prompted for or
// declined (PeopleRequest.tla spent), one empty file each, for spentKeep.
const (
	requestsDir = "requests"
	spentKeep   = 24 * time.Hour
)

// maxChanges is how many changes one request may ask.
const maxChanges = 32

// change is one change of a request: what is asked, and what the one who
// asked saw before it (Was, WasGroups).
type change struct {
	Act       string   `json:"act"`                  // invite, role, remove, cancel, move or revoke
	Person    string   `json:"email,omitempty"`      // the first four's
	Role      string   `json:"role,omitempty"`       // an invite's or a role change's: admin or member
	Was       string   `json:"was,omitempty"`        // the person then: admin, member, invited, removed, left; "": not known
	Name      string   `json:"name,omitempty"`       // the last two's machine
	Serial    string   `json:"serial,omitempty"`     // its certificate's
	Groups    []string `json:"groups,omitempty"`     // a move's: all it is in after
	WasGroups []string `json:"was_groups,omitempty"` // a move's: its groups then
}

const (
	actMove   = "move"
	actRevoke = "revoke"
)

const askAgain = "ask again from the dashboard"

// errUnread is a request of a newer dashboard, or none at all: not one word of
// it is acted on.
var errUnread = errors.New("this nfltr cannot read what it asks: run nfltr update, then " + askAgain)

// readChanges is the changes a request carries: all of them read, or none.
func readChanges(raw []byte) ([]change, error) {
	if len(raw) == 0 {
		return nil, errors.New("the relay does not say what it changes, so it is older than this nfltr: run the nfltr people or nfltr machines command for it here")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var cs []change
	if err := d.Decode(&cs); err != nil || len(cs) == 0 || len(cs) > maxChanges {
		return nil, errUnread
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errUnread
	}
	for i, c := range cs {
		person, machine := c.Person != "", c.Name != "" && c.Serial != ""
		role := c.Role == orgpki.RoleAdmin || c.Role == orgpki.RoleMember
		ok := false
		switch c.Act {
		case orgpki.PeopleInvite, orgpki.PeopleRole:
			ok = person && role && c.Name+c.Serial == "" && len(c.Groups)+len(c.WasGroups) == 0
		case orgpki.PeopleRemove, orgpki.PeopleCancel:
			ok = person && c.Role == "" && c.Name+c.Serial == "" && len(c.Groups)+len(c.WasGroups) == 0
		case actMove:
			ok = machine && len(c.Groups) > 0 && c.Person+c.Role+c.Was == ""
		case actRevoke:
			ok = machine && len(c.Groups)+len(c.WasGroups) == 0 && c.Person+c.Role+c.Was == ""
		}
		if !ok {
			return nil, errUnread
		}
		for _, f := range slices.Concat([]string{c.Person, c.Was, c.Name, c.Serial}, c.Groups, c.WasGroups) {
			if termtext.Safe(f) != f { // what a terminal would not show as it is
				return nil, fmt.Errorf("it names %s, which no person, machine or group is written as: the relay made it up", termtext.Quote(f))
			}
		}
		cs[i].Person = strings.ToLower(c.Person)
		if at, dom, _ := strings.Cut(cs[i].Person, "@"); person && (at == "" || dom == "" || strings.ContainsAny(dom, "@") || strings.ContainsAny(c.Person, " \t,;()\"")) {
			return nil, fmt.Errorf("%s is not an email", termtext.Quote(c.Person))
		}
	}
	return cs, nil
}

// sheet is what a request changes: what is shown, and what is done.
type sheet struct {
	plan    orgPlan
	changes []shownChange
	notes   []string // what is easily missed
}

type shownChange struct {
	word    string   // the change, from and to
	effects []string // whose access it gives and takes
}

// standing is who person is in the organisation as signed.
func (v orgNow) standing(person string) string {
	is := ""
	for _, p := range v.st.People {
		switch {
		case p.Email != person:
		case p.Removed:
			is = "removed"
		case !p.LeftAt.IsZero():
			is = "left"
		default:
			return p.Role
		}
	}
	if slices.ContainsFunc(v.invited(), func(i orgpki.StatusInvite) bool { return i.Person == person }) {
		return "invited"
	}
	return is
}

func standingWords(is string) string {
	switch is {
	case "":
		return "not in the organisation"
	case orgpki.RoleAdmin:
		return "an admin"
	case orgpki.RoleMember:
		return "a member"
	case "invited", "removed":
		return is
	case "left":
		return "gone (they left)"
	}
	return termtext.Quote(is)
}

// sheetOf is what the changes cs make of v, or why they do not fit it. groups
// are the ones an invited person's machines join.
func (v orgNow) sheetOf(cs []change, groups []string) (sheet, error) {
	var s sheet
	f := v.file()
	var more orgPlan // what no file says
	named := map[string]bool{}
	for _, c := range cs {
		key := c.Person + "/" + c.Name
		if named[key] {
			return s, fmt.Errorf("it asks for two changes of %s, which contradict each other: %s for one", c.Person+c.Name, askAgain)
		}
		named[key] = true
	}
	for _, c := range cs {
		one := v.file()
		var alone orgPlan
		effects, err := v.edit(&one, &alone, c, groups)
		if err != nil {
			return s, err
		}
		if _, err := v.edit(&f, &more, c, groups); err != nil {
			return s, err
		}
		alone.add(changesOf(one, v, true))
		if len(alone.words) != 1 {
			return s, fmt.Errorf("it changes nothing of %s that this computer can sign: nfltr org status says how the organisation stands", c.Person+c.Name)
		}
		s.changes = append(s.changes, shownChange{alone.words[0], effects})
	}
	for _, c := range cs {
		if i := slices.IndexFunc(v.st.Members, func(m orgpki.StatusMember) bool { return c.Name != "" && m.Name == c.Name }); i >= 0 && v.st.Members[i].Person != "" &&
			slices.ContainsFunc(cs, func(o change) bool { return o.Act == orgpki.PeopleRemove && o.Person == v.st.Members[i].Person }) {
			return s, fmt.Errorf("it removes %s and changes their machine %s too, which contradict each other: %s for one", v.st.Members[i].Person, c.Name, askAgain)
		}
	}
	more.add(changesOf(f, v, true))
	s.plan = more
	if len(s.plan.refuse) > 0 {
		return s, errors.New(s.plan.refuse[0])
	}
	if s.plan.changes() != len(cs) {
		return s, fmt.Errorf("its changes contradict each other: %s for one at a time", askAgain)
	}
	if s.plan.noAdmin {
		s.notes = append(s.notes, "Nobody is an admin after this: it ends the last one")
	}
	if s.plan.self != "" {
		s.notes = append(s.notes, "This computer is a machine of "+s.plan.self+", who is removed")
	}
	return s, nil
}

// add puts what q does into p.
func (p *orgPlan) add(q orgPlan) {
	q.cancel, q.end = append(p.cancel, q.cancel...), append(p.end, q.end...)
	q.invite, q.words, q.refuse = append(p.invite, q.invite...), append(p.words, q.words...), append(p.refuse, q.refuse...)
	*p = q
}

// edit makes change c in the file f, or in p what a file does not say, and is
// whose access it gives and takes; an error when c does not fit v.
func (v orgNow) edit(f *orgFile, p *orgPlan, c change, groups []string) (effects []string, err error) {
	if c.Name != "" {
		return v.editMachine(f, p, c)
	}
	is := v.standing(c.Person)
	if c.Was != is {
		return nil, fmt.Errorf("%s was %s when it was asked, and is %s now: %s if it is still wanted", c.Person, standingWords(c.Was), standingWords(is), askAgain)
	}
	i := slices.IndexFunc(f.People, func(x orgFilePerson) bool { return x.Email == c.Person })
	in := is == orgpki.RoleAdmin || is == orgpki.RoleMember
	switch c.Act {
	case orgpki.PeopleInvite:
		x := orgFilePerson{Email: c.Person, Role: c.Role, Groups: groups}
		switch is {
		case "":
			f.People = append(f.People, x)
		case "removed":
			return nil, fmt.Errorf("%s was removed, and a removed address never joins again: invite another address of theirs, nfltr people invite OTHER-EMAIL", c.Person)
		case "left":
			p.bound(v, c.Person, groups) // a file does not say it: planOf leaves it to nfltr people invite
			p.invite = append(p.invite, x)
			p.words = append(p.words, fmt.Sprintf("invite %s again as %s (they left), their machines in %s", c.Person, standingWords(c.Role), groupWords(groups)))
		default:
			return nil, fmt.Errorf("%s is %s already: nfltr people list shows who is in", c.Person, standingWords(is))
		}
		m := orgpki.StatusMember{Person: c.Person, Groups: groups}
		return onlyIf("their machine may use from the start: ", v.uses(m)), nil
	case orgpki.PeopleRole:
		if !in {
			return nil, fmt.Errorf("%s is %s, so has no role to change: nfltr people list shows who is in", c.Person, standingWords(is))
		}
		if is == c.Role {
			return nil, fmt.Errorf("%s is %s already: nfltr people set %s %s finishes a change that stopped half way", c.Person, standingWords(is), c.Person, c.Role)
		}
		f.People[i].Role = c.Role
		if v.logged == nil {
			return nil, nil
		}
		if c.Role == orgpki.RoleMember {
			var ms []string
			for _, a := range v.logged.Admins {
				if a.Person == c.Person {
					ms = append(ms, a.Machine)
				}
			}
			return onlyIf("lose the admin key: ", ms), nil
		}
		if err := noAdminKey(v.logged, c.Person); err != nil {
			return nil, err
		}
		var ms []string
		for _, o := range roleOps(v.logged, nil, c.Person, c.Role) {
			ms = append(ms, o.body.(orglog.Delegate).Machine)
		}
		return onlyIf("get an admin key: ", ms), nil
	case orgpki.PeopleRemove:
		if !in && is != "invited" {
			return nil, fmt.Errorf("%s is %s: nfltr people list shows who is in, and nfltr people remove %s finishes a removal that stopped half way", c.Person, standingWords(is), c.Person)
		}
		f.People = slices.Delete(f.People, i, i+1)
		return onlyIf("lose all access: ", v.machinesOf(c.Person)), nil
	case orgpki.PeopleCancel:
		if is == "invited" {
			f.People = slices.Delete(f.People, i, i+1)
			return nil, nil
		}
		if !slices.ContainsFunc(v.st.Invites, func(x orgpki.StatusInvite) bool { return x.Person == c.Person }) {
			return nil, fmt.Errorf("%s has no open invite: nfltr people list shows them", c.Person)
		}
		p.cancel = append(p.cancel, c.Person) // of somebody who is in: a removal would remove them
		p.words = append(p.words, "end "+c.Person+"'s open invite; they stay "+standingWords(is))
		return nil, nil
	}
	return nil, errUnread
}

func (v orgNow) editMachine(f *orgFile, p *orgPlan, c change) ([]string, error) {
	i := slices.IndexFunc(v.st.Members, func(m orgpki.StatusMember) bool { return m.Name == c.Name })
	if i < 0 {
		return nil, fmt.Errorf("the organisation has no machine %s: nfltr org export lists the ones it has", c.Name)
	}
	m := v.st.Members[i]
	of := ""
	if m.Person != "" && strings.Contains(m.Person, "@") {
		of = " of " + m.Person
	}
	switch {
	case m.Revoked:
		return nil, fmt.Errorf("%s is revoked already: nfltr machines revoke %s finishes a revoke that stopped half way", m.Name, m.Name)
	case m.Serial != c.Serial:
		return nil, fmt.Errorf("%s has another certificate now than when it was asked: %s if it is still wanted", m.Name, askAgain)
	}
	if c.Act == actRevoke {
		if v.st.Host.Name == m.Name {
			return nil, HoldsIssuer{Name: m.Name}
		}
		p.end = append(p.end, endedName{m.Name, m.Serial})
		p.words = append(p.words, "revoke machine "+m.Name+of)
		return []string{"loses all access: " + m.Name}, nil
	}
	want := slices.Compact(sorted(c.Groups))
	if !sameSet(c.WasGroups, m.Groups) {
		return nil, fmt.Errorf("%s was in %s when it was asked, and is in %s now: %s if it is still wanted", m.Name, groupsOrNone(c.WasGroups), groupsOrNone(m.Groups), askAgain)
	}
	if gaps := v.gaps(); slices.ContainsFunc(gaps, func(g orgpki.LogGap) bool { return g.Machine == m.Name }) {
		return nil, errors.New(gapWords(slices.DeleteFunc(gaps, func(g orgpki.LogGap) bool { return g.Machine != m.Name }))[0])
	}
	if sameSet(want, m.Groups) {
		return nil, fmt.Errorf("%s is in %s already: nfltr access list shows what each group may use", m.Name, groupWords(want))
	}
	f.Machines = append(slices.DeleteFunc(f.Machines, func(x orgFileMachine) bool { return x.Name == m.Name }), orgFileMachine{Name: m.Name, Groups: want})
	after := m
	after.Groups = want
	out := onlyIf(m.Name+" may use no more: ", less(v.uses(m), v.uses(after)))
	out = append(out, onlyIf(m.Name+" may use from now: ", less(v.uses(after), v.uses(m)))...)
	out = append(out, onlyIf("lose access to "+m.Name+": ", less(v.usedBy(m), v.usedBy(after)))...)
	out = append(out, onlyIf("get access to "+m.Name+": ", less(v.usedBy(after), v.usedBy(m)))...)
	if len(out) == 0 {
		out = []string{"no access changes: no rule tells these groups apart"}
	}
	return out, nil
}

func groupsOrNone(gs []string) string {
	if len(gs) == 0 {
		return "no group"
	}
	return groupWords(gs)
}

// onlyIf is head and the list l, nothing for none.
func onlyIf(head string, l []string) []string {
	if len(l) == 0 {
		return nil
	}
	return []string{head + strings.Join(slices.Compact(sorted(l)), ", ")}
}

// less is a without what is in b.
func less(a, b []string) []string {
	return slices.DeleteFunc(slices.Clone(a), func(s string) bool { return slices.Contains(b, s) })
}

// ruleNames reports whether the principal of a rule names m.
func ruleNames(principal string, m orgpki.StatusMember) bool {
	k, n, _ := strings.Cut(principal, ":")
	switch k {
	case orgid.KindGroup:
		return slices.Contains(m.Groups, n)
	case orgid.KindMachine:
		return m.Name == n
	case orgid.KindPerson:
		return m.Person != "" && m.Person == n
	}
	return false
}

// uses is what the rules let m use.
func (v orgNow) uses(m orgpki.StatusMember) (l []string) {
	for _, r := range v.policy.Rules {
		if ruleNames(r.Who, m) {
			l = append(l, plainService(r.Where, everyOr(r.Service)))
		}
	}
	return l
}

func everyOr(service string) string {
	if service == orgid.AnyService {
		return "every service"
	}
	return service
}

// usedBy is each other machine that the rules let use something of m, and what.
func (v orgNow) usedBy(m orgpki.StatusMember) (l []string) {
	for _, r := range v.policy.Rules {
		if !ruleNames(r.Where, m) {
			continue
		}
		what := everyOr(r.Service)
		for _, o := range v.st.Members {
			if !o.Revoked && o.Name != m.Name && ruleNames(r.Who, o) {
				l = append(l, o.Name+" ("+what+")")
			}
		}
	}
	return l
}

func (v orgNow) machinesOf(person string) (l []string) {
	for _, m := range v.st.Members {
		if m.Person == person && !m.Revoked {
			l = append(l, m.Name)
		}
	}
	return l
}

// where names the organisation, with the start of its root's fingerprint.
func (v orgNow) where() string {
	fp := strings.TrimPrefix(orgid.Fingerprint(v.pins.Root), "sha256:")
	return fmt.Sprintf("organisation %s (root %s %s %s)", v.pins.OrgID, fp[:4], fp[4:8], fp[8:12])
}

// lines is the whole of s, as the terminal shows it.
func (s sheet) lines() []string {
	var l []string
	for _, c := range s.changes {
		l = append(l, c.word)
		for _, e := range c.effects {
			l = append(l, "  "+e)
		}
	}
	return append(l, s.notes...)
}

// maxQuestion is the longest text of the approval itself (Touch ID's sheet, the
// passphrase's prompt) that says the changes; longer ones are counted there,
// and stand in the terminal just above.
const maxQuestion = 600

// question is what the root's own approval says of s: the same words.
func (s sheet) question(v orgNow, age string) string {
	var l []string
	for _, c := range s.changes {
		w := c.word
		if len(c.effects) > 0 {
			w += " (" + strings.Join(c.effects, "; ") + ")"
		}
		l = append(l, w)
	}
	where := ", in " + v.where() + ", asked " + age
	if q := strings.Join(append(l, s.notes...), "; ") + where; len(q) <= maxQuestion {
		return q
	}
	return strings.Join(append([]string{fmt.Sprintf("make the %d changes just listed in the terminal", len(s.changes))}, s.notes...), "; ") + where
}

// ageOf is how long ago w was asked, by the relay's clock.
func ageOf(w mailboxclient.OrgWish, now time.Time) string {
	d := max(now.Sub(w.At), 0)
	if d < time.Minute {
		return fmt.Sprintf("%d s ago", int(d.Seconds()))
	}
	return fmt.Sprintf("%d min ago", int(d.Minutes()))
}

// live is nil while w may be signed (PeopleRequest.tla Live).
func live(w mailboxclient.OrgWish, now time.Time) error {
	switch {
	case w.At.After(now.Add(requestAhead)):
		return errors.New("it is dated ahead of this computer's clock: set the clock if it is wrong, then " + askAgain)
	case !now.Before(w.At.Add(mailboxclient.RequestLife)):
		return errors.New("it is older than 5 min: " + askAgain)
	}
	return nil
}

// seen is the newest organisation this machine was given as a member of it:
// the entries of its log, and the number of its rules.
func seen(e env) (logN uint64, rules int64) {
	m, err := orgmachine.Open(memberDir(e))
	if err != nil {
		return 0, 0 // no member: it kept nothing to compare
	}
	return m.Gossip().N, m.Verifier().Newest().Rules
}

// behind is an error when the relay gave no member log, or an organisation
// older than this machine has seen.
func (v orgNow) behind(logN uint64, rules int64) error {
	switch {
	case v.own:
	case v.logged == nil:
		return fmt.Errorf("the relay holds no member log of organisation %s, so this computer cannot check the request: start its issuer (nfltr up on the machine that holds it), then %s", v.pins.OrgID, askAgain)
	case v.logN < logN || v.policy.Number < rules:
		return errors.New("the relay gave an older state of the organisation than this computer has seen: see that nfltr up runs on the issuer's machine (nfltr org status), then " + askAgain)
	}
	return nil
}

// readRequest is the organisation as signed and what w makes of it.
func readRequest(e env, w mailboxclient.OrgWish) (orgNow, sheet, error) {
	cs, err := readChanges(w.Changes)
	if err != nil {
		return orgNow{}, sheet{}, err
	}
	v, err := readNow(e)
	switch {
	case v.st.Truncated:
		err = errors.New("the organisation is too large for its status to list, so this computer cannot check it: run the nfltr people or nfltr machines command for it here")
	case err == nil && !v.root:
		err = errors.New("the organisation's root is not on this computer: run nfltr access approve on the one that holds it")
	case err == nil:
		err = v.behind(seen(e))
	}
	if err != nil {
		return v, sheet{}, err
	}
	var groups []string
	if slices.ContainsFunc(cs, func(c change) bool { return c.Act == orgpki.PeopleInvite }) {
		r, err := signInRule(e, "")
		if err != nil {
			return v, sheet{}, err
		}
		groups = r.Groups
	}
	s, err := v.sheetOf(cs, groups)
	return v, s, err
}

// syncSpent makes a spent mark durable: the file, then its directory (a
// test seam that records the order against the prompt).
var syncSpent = func(f *os.File, dir string) error {
	if err := f.Sync(); err != nil {
		return err
	}
	return atomicfile.SyncDir(dir)
}

// spendRequest records id as handled on this machine, or says it was
// (PeopleRequest.tla Fresh): durably, before any prompt, so two runs of
// approve for one request prompt once, also across a machine crash.
func spendRequest(dir, id string, now time.Time) error {
	if id == "" || len(id) > 64 || strings.ContainsFunc(id, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) {
		return fmt.Errorf("request id %q: not one the relay makes; nothing was signed", id)
	}
	d := filepath.Join(dir, requestsDir)
	if err := os.MkdirAll(d, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		return err
	}
	if old, err := os.ReadDir(d); err == nil {
		for _, f := range old {
			if i, err := f.Info(); err == nil && now.Sub(i.ModTime()) > spentKeep {
				_ = os.Remove(filepath.Join(d, f.Name()))
			}
		}
	}
	f, err := os.OpenFile(filepath.Join(d, id), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- id is checked above
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("request %s was handled on this machine already: nothing was signed", id)
	}
	if err != nil {
		return err
	}
	err = syncSpent(f, d)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return fmt.Errorf("request %s: its handled mark was not saved (%w): nothing was signed; run nfltr access approve %s (or deny %s) again", id, err, id, id)
	}
	return nil
}

// resultText is why fit for the relay's result: one line, at most 512
// bytes.
func resultText(why string) string {
	why = strings.Join(strings.FieldsFunc(why, func(r rune) bool { return r < 0x20 || r == 0x7f }), " ")
	for len(why) > 512 {
		_, n := utf8.DecodeLastRuneInString(why)
		why = why[:len(why)-n]
	}
	return why
}

// approveRequest answers request w: declined, or done as shown; either way its
// result is reported to the relay once.
func approveRequest(ctx context.Context, e env, rr requestRelay, org string, w mailboxclient.OrgWish, decline bool) error {
	report := func(state, why string) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second) // the changes may have taken ctx's time
		defer cancel()
		if err := rr.ReportOrgWish(ctx, org, w.ID, state, resultText(why)); err != nil {
			fmt.Fprintf(e.stderr, "the result of request %s was not reported (%v): the dashboard shows it expired after 5 min\n", w.ID, err)
		}
	}
	if err := spendRequest(e.dir, w.ID, e.now()); err != nil {
		return err
	}
	if decline {
		report(mailboxclient.ResultFailed, "declined on the root's machine")
		fmt.Fprintf(e.stdout, "declined %s: nothing was signed\n", w.ID)
		return nil
	}
	fail := func(err error) error {
		report(mailboxclient.ResultFailed, err.Error())
		return fmt.Errorf("request %s: %w", w.ID, err)
	}
	unsigned := func(err error) error { return fail(fmt.Errorf("%w; nothing was signed", err)) }
	if err := live(w, e.now()); err != nil { // Prompt: Live
		return unsigned(err)
	}
	v, s, err := readRequest(e, w)
	if err != nil {
		return unsigned(err)
	}
	age := ageOf(w, e.now())
	fmt.Fprintf(e.stderr, "Request %s for %s, asked %s:\n", w.ID, v.where(), age)
	for _, l := range s.lines() {
		fmt.Fprintln(e.stderr, "  "+termtext.Long(l))
	}
	until := w.At.Add(mailboxclient.RequestLife + requestGrace/2)
	root, done, err := openApply(e, v, s.plan, s.question(v, age))
	if err != nil {
		return fail(err)
	}
	defer done()
	if err := live(w, e.now()); err != nil { // Sign: Live again, the prompt took its time
		return unsigned(err)
	}
	now, again, err := readRequest(e, w)
	if err == nil && !reflect.DeepEqual(again, s) {
		err = errors.New("the organisation changed while the approval was open: " + askAgain)
	}
	if err != nil {
		return unsigned(err)
	}
	rest, err := applyPlan(e, now, s.plan, root, "", until)
	if err != nil {
		defer rest()
		return fail(fmt.Errorf("%w. What was done before it stands, and this request is spent: nfltr org status names a change that stopped half way, and "+askAgain+" for the rest", err))
	}
	report(mailboxclient.ResultDone, "")
	fmt.Fprintf(e.stderr, "Done: request %s, all of it. Next: nfltr people list shows who is in, nfltr access list what they may use\n", w.ID)
	rest()
	return nil
}

// requestRelay is wishRelay with the request results (mailboxclient.Client).
type requestRelay interface {
	wishRelay
	ReportOrgWish(ctx context.Context, orgID, id, state, why string) error
}
