// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// What a file changes in the organisation (web/docs/guides/organisations.md):
// a pure function of the file and the signed state, in the data nfltr org
// apply acts on and the words nfltr org diff shows. Both come from one plan,
// and apply compares whole plans, so what is applied is what was shown.

import (
	"crypto/x509"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// orgNow is the organisation as signed, and who asks.
type orgNow struct {
	accessView
	root   bool          // on the root's machine
	own    bool          // the status and the log are this machine's issuer's, not the relay's copies
	logN   uint64        // how many entries the relay's copy of the member log has
	me     string        // the person of this machine ("": none)
	logged *orglog.State // the member log, which says a machine's groups; nil: the organisation has none
}

// gaps are the machines the status and the member log disagree on, in the
// status's order: orgpki LogGaps, for a machine that is not the issuer's too.
func (v orgNow) gaps() (gaps []orgpki.LogGap) {
	if v.logged == nil {
		return nil
	}
	for _, m := range v.st.Members {
		if keys, in := loggedAs(v.logged, m.Name); len(keys) > 0 && (m.Revoked || !sameSet(in, m.Groups)) {
			gaps = append(gaps, orgpki.LogGap{Machine: m.Name, Revoked: m.Revoked, Groups: m.Groups, Logged: in})
		}
	}
	return gaps
}

// gapWords is each of gaps in words, with the command that ends it.
func gapWords(gaps []orgpki.LogGap) (words []string) {
	problems, unfinished := logGaps(gaps)
	for _, err := range problems {
		words = append(words, err.Error())
	}
	return append(words, unfinished...)
}

type groupMove struct {
	name   string
	groups []string
}

// orgPlan is what apply does, in this order (authority taken away first), and
// what a person reads.
type orgPlan struct {
	remove    []string // people, and open invites
	demote    []string
	policy    *orgid.Policy    // the rules after it (Number 0: apply takes the next), nil: as they are
	approvers []orgid.Approver // the member log's entries of the changed ones; People nil: nobody
	moves     []groupMove
	promote   []string
	invite    []orgFilePerson
	cancel    []string    // open invites of people who are in, which only a request ends
	end       []endedName // machines, which only a request revokes

	words  []string // each change
	typed  []string // what the person types besides: whom it removes or makes or unmakes an admin
	absent []string // only in the organisation: kept without --prune
	yours  []string // a difference apply does not end, with the command that does
	wait   []string // not joined yet: no difference
	refuse []string // why apply refuses the file

	noAdmin bool   // it ends the last admin
	self    string // it removes the person of this machine
}

type endedName struct{ name, serial string }

func (p orgPlan) changes() int { return len(p.words) }

func (p orgPlan) same() bool {
	return len(p.words)+len(p.absent)+len(p.yours)+len(p.refuse) == 0
}

// groupsOf is the groups most of person's machines are in, nil for no machine.
func (v orgNow) groupsOf(person string) []string {
	n := map[string]int{}
	best := ""
	for _, m := range v.st.Members {
		if m.Revoked || m.Person != person || len(m.Groups) == 0 {
			continue
		}
		k := strings.Join(sorted(m.Groups), " ") // no group's name holds a space
		if n[k]++; best == "" || n[k] > n[best] || n[k] == n[best] && k < best {
			best = k
		}
	}
	return strings.Fields(best)
}

func sorted(s []string) []string { return slices.Sorted(slices.Values(s)) }

// roster is who is in the organisation: joined, not removed, not left.
func (v orgNow) roster() []orgpki.Person {
	return slices.DeleteFunc(slices.Clone(v.st.People), func(p orgpki.Person) bool { return p.Removed || !p.LeftAt.IsZero() })
}

// invited are the open invites of people who are not in the roster.
func (v orgNow) invited() []orgpki.StatusInvite {
	return slices.DeleteFunc(slices.Clone(v.st.Invites), func(i orgpki.StatusInvite) bool {
		return slices.ContainsFunc(v.st.People, func(p orgpki.Person) bool { return p.Email == i.Person && !p.Removed })
	})
}

// file is the organisation as its file, each list in an order that only a
// change of the organisation changes.
func (v orgNow) file() orgFile {
	f := orgFile{Kind: orgFileKind, Organisation: v.pins.OrgID, Limit: v.policy.Machines,
		People: []orgFilePerson{}, Machines: []orgFileMachine{}, Rules: []orgFileRule{}, Approvers: []orgFileApprover{}}
	for _, p := range v.roster() {
		f.People = append(f.People, orgFilePerson{Email: p.Email, Role: p.Role, Groups: v.groupsOf(p.Email)})
	}
	for _, i := range v.invited() {
		f.People = append(f.People, orgFilePerson{Email: i.Person, Role: i.Role})
	}
	for _, m := range v.st.Members {
		i := slices.IndexFunc(f.People, func(p orgFilePerson) bool { return p.Email == m.Person })
		if !m.Revoked && len(m.Groups) > 0 && (i < 0 || !sameSet(f.People[i].Groups, m.Groups)) {
			f.Machines = append(f.Machines, orgFileMachine{Name: m.Name, Groups: sorted(m.Groups)})
		}
	}
	for _, r := range v.policy.Rules {
		f.Rules = append(f.Rules, orgFileRule{Who: r.Who, Use: r.Where + "/" + r.Service, PassOn: r.Pass, Outside: r.Outside})
	}
	for _, a := range v.policy.Approvers {
		f.Approvers = append(f.Approvers, orgFileApprover{Use: a.Where + "/" + a.Service, People: sorted(a.People)})
	}
	slices.SortFunc(f.People, func(a, b orgFilePerson) int { return strings.Compare(a.Email, b.Email) })
	slices.SortFunc(f.Machines, func(a, b orgFileMachine) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(f.Rules, func(a, b orgFileRule) int { return strings.Compare(a.Who+" "+a.Use, b.Who+" "+b.Use) })
	slices.SortFunc(f.Approvers, func(a, b orgFileApprover) int { return strings.Compare(a.Use, b.Use) })
	return f
}

// planOf is what file f changes in v; prune: what only the organisation has
// goes too.
func planOf(f orgFile, v orgNow, prune bool) orgPlan {
	p := changesOf(f, v, prune)
	if p.self != "" {
		p.refuse = append(p.refuse, fmt.Sprintf("the file leaves out %s, whose machine this is: put them under people, or have another admin remove them", p.self))
	}
	if p.noAdmin {
		p.refuse = append(p.refuse, "the file leaves the organisation without an admin: keep one who has joined as admin under people")
	}
	return p
}

// changesOf is planOf without the refusals that are a file's only: a request
// of the dashboard says them.
func changesOf(f orgFile, v orgNow, prune bool) orgPlan {
	var p orgPlan
	p.people(f, v, prune)
	p.groups(f, v)
	p.rules(f, v, prune)
	return p
}

func (p *orgPlan) people(f orgFile, v orgNow, prune bool) {
	roster, invited := v.roster(), v.invited()
	admins, left := 0, 0 // before, and of those after
	for _, now := range roster {
		if now.Role == orgpki.RoleAdmin {
			admins++
		}
		i := slices.IndexFunc(f.People, func(x orgFilePerson) bool { return x.Email == now.Email })
		switch {
		case i < 0:
			has := "no machine"
			if ms := v.machinesOf(now.Email); len(ms) > 0 {
				has = strings.Join(sorted(ms), ", ")
			}
			if !prune {
				p.absent = append(p.absent, fmt.Sprintf("%s, %s (%s)", now.Email, now.Role, has))
				if now.Role == orgpki.RoleAdmin {
					left++
				}
				continue
			}
			if now.Email == v.me {
				p.self = now.Email
			}
			p.remove = append(p.remove, now.Email)
			p.words = append(p.words, fmt.Sprintf("remove %s, %s, and revoke every machine of theirs (%s)", now.Email, now.Role, has))
			p.typed = append(p.typed, "remove "+now.Email)
		case f.People[i].Role == now.Role:
			if now.Role == orgpki.RoleAdmin {
				left++
			}
		case now.Role == orgpki.RoleAdmin:
			p.demote = append(p.demote, now.Email)
			p.words = append(p.words, "make "+now.Email+" a member (an admin now)")
			p.typed = append(p.typed, "member "+now.Email)
		default:
			left++
			p.promote = append(p.promote, now.Email)
			p.words = append(p.words, "make "+now.Email+" an admin (a member now)")
			p.typed = append(p.typed, "admin "+now.Email)
		}
	}
	p.noAdmin = admins > 0 && left == 0
	for _, i := range invited {
		if slices.ContainsFunc(f.People, func(x orgFilePerson) bool { return x.Email == i.Person }) {
			continue
		}
		if !prune {
			p.absent = append(p.absent, fmt.Sprintf("%s's open invite, as %s", i.Person, i.Role))
			continue
		}
		p.remove = append(p.remove, i.Person)
		p.words = append(p.words, "end "+i.Person+"'s open invite")
		p.typed = append(p.typed, "remove "+i.Person)
	}
	for _, x := range f.People {
		if slices.ContainsFunc(roster, func(now orgpki.Person) bool { return now.Email == x.Email }) {
			continue
		}
		if i := slices.IndexFunc(invited, func(i orgpki.StatusInvite) bool { return i.Person == x.Email }); i >= 0 {
			if invited[i].Role != x.Role {
				p.refuse = append(p.refuse, fmt.Sprintf("%s holds an open invite as %s, the file says %s: end it first with nfltr people remove %s", x.Email, invited[i].Role, x.Role, x.Email))
				continue
			}
			p.wait = append(p.wait, fmt.Sprintf("%s is invited as %s until %s", x.Email, x.Role, invited[i].Expires.UTC().Format(time.RFC3339)))
			continue
		}
		if i := slices.IndexFunc(v.st.People, func(now orgpki.Person) bool { return now.Email == x.Email }); i >= 0 {
			if v.st.People[i].Removed {
				p.refuse = append(p.refuse, fmt.Sprintf("%s was removed%s, and a removed address never joins again: use another address of theirs, or take it out of the file", x.Email, onDay(v.st.People[i].RemovedAt)))
				continue
			}
			p.yours = append(p.yours, fmt.Sprintf("%s left%s: nfltr people invite %s brings them back, or take them out of the file", x.Email, onDay(v.st.People[i].LeftAt), x.Email))
			continue
		}
		word := "invite " + x.Email + " as a member"
		if x.Role == orgpki.RoleAdmin {
			word = "invite " + x.Email + " as an admin"
			p.typed = append(p.typed, "admin "+x.Email)
		}
		if x.Groups != nil {
			word += ", their machines in " + groupWords(x.Groups)
			p.bound(v, x.Email, x.Groups)
		}
		p.invite = append(p.invite, x)
		p.words = append(p.words, word)
	}
}

func groupWords(gs []string) string {
	if len(gs) == 1 {
		return "group " + gs[0]
	}
	return "groups " + strings.Join(sorted(gs), ", ")
}

// bound refuses groups that the issuer may not issue.
func (p *orgPlan) bound(v orgNow, who string, groups []string) {
	c, err := x509.ParseCertificate(v.st.Issuer)
	if err != nil {
		p.refuse = append(p.refuse, "the issuer's certificate is not read: "+err.Error())
		return
	}
	if more := slices.DeleteFunc(sorted(groups), func(g string) bool { return slices.Contains(c.Subject.OrganizationalUnit, g) }); len(more) > 0 {
		p.refuse = append(p.refuse, fmt.Sprintf("%s: the issuer has no %s. To add it, on the issuer's machine: nfltr org issuer renew --groups %s", who, groupWords(more), strings.Join(append(slices.Clone(c.Subject.OrganizationalUnit), more...), ",")))
	}
}

func (p *orgPlan) groups(f orgFile, v orgNow) {
	// Which side of a gap is right the file does not say: export writes the
	// issuer's records. So no move is planned for such a machine.
	gaps := v.gaps()
	for _, m := range v.st.Members {
		if slices.Contains(p.remove, m.Person) {
			continue
		}
		if i := slices.IndexFunc(gaps, func(g orgpki.LogGap) bool { return g.Machine == m.Name }); i >= 0 {
			p.yours = append(p.yours, gapWords(gaps[i:i+1])...)
			continue
		}
		if m.Revoked {
			continue
		}
		want, said := []string(nil), false
		if i := slices.IndexFunc(f.Machines, func(x orgFileMachine) bool { return x.Name == m.Name }); i >= 0 {
			want, said = f.Machines[i].Groups, true
		} else if i := slices.IndexFunc(f.People, func(x orgFilePerson) bool { return x.Email == m.Person }); i >= 0 {
			want, said = f.People[i].Groups, true
		} else if slices.ContainsFunc(v.roster(), func(x orgpki.Person) bool { return x.Email == m.Person }) {
			said = true // told with its person
		}
		switch {
		case !said:
			p.yours = append(p.yours, fmt.Sprintf("machine %s (%s) is not in the file: put it under machines, or end it with nfltr machines revoke %s", m.Name, groupWords(m.Groups), m.Name))
		case want != nil && !sameSet(want, m.Groups):
			p.bound(v, m.Name, want)
			p.moves = append(p.moves, groupMove{m.Name, sorted(want)})
			p.words = append(p.words, fmt.Sprintf("put %s in %s (now %s)", m.Name, groupWords(want), groupWords(m.Groups)))
		}
	}
	for _, x := range f.Machines {
		i := slices.IndexFunc(v.st.Members, func(m orgpki.StatusMember) bool { return m.Name == x.Name })
		switch {
		case i < 0:
			p.wait = append(p.wait, fmt.Sprintf("machine %s: nfltr machines add %s --group %s prints the code it joins with", x.Name, x.Name, strings.Join(x.Groups, ",")))
		case v.st.Members[i].Revoked:
			p.yours = append(p.yours, fmt.Sprintf("machine %s was revoked, and its name never joins again: take it out of the file, and add the machine under a new name", x.Name))
		}
	}
}

func (p *orgPlan) rules(f orgFile, v orgNow, prune bool) {
	next := v.policy
	next.Number = 0
	next.Rules, next.Approvers = nil, nil
	pruned := 0
	if f.Limit != v.policy.Machines {
		next.Machines = f.Limit
		p.words = append(p.words, fmt.Sprintf("%s (now: %s)", limitWords(f.Limit), limitWords(v.policy.Machines)))
	}
	for _, now := range v.policy.Rules {
		i := slices.IndexFunc(f.Rules, func(x orgFileRule) bool { return x.rule().Access() == now.Access() })
		what := plainWho(now.Who) + " may use " + plainService(now.Where, now.Service)
		switch {
		case i >= 0 && f.Rules[i].rule() != now:
			next.Rules = append(next.Rules, f.Rules[i].rule())
			p.words = append(p.words, fmt.Sprintf("%s%s (now%s)", what, passOr(f.Rules[i].rule()), passOr(now)))
		case i >= 0:
			next.Rules = append(next.Rules, now)
		case prune:
			pruned++
			p.words = append(p.words, "remove the rule that "+what+passWords(now))
			if isEveryRule(now) {
				p.words[len(p.words)-1] += "; after it only what another rule names is allowed"
			}
		default:
			next.Rules = append(next.Rules, now)
			p.absent = append(p.absent, "the rule that "+what+passWords(now))
		}
	}
	for _, x := range f.Rules {
		if r := x.rule(); !slices.ContainsFunc(v.policy.Rules, func(now orgid.Rule) bool { return now.Access() == r.Access() }) {
			next.Rules = append(next.Rules, r)
			p.words = append(p.words, "let "+plainWho(r.Who)+" use "+plainService(r.Where, r.Service)+passWords(r))
		}
	}
	for _, now := range v.policy.Approvers {
		i := slices.IndexFunc(f.Approvers, func(x orgFileApprover) bool { return x.Use == now.Where+"/"+now.Service })
		what := "requests for " + plainService(now.Where, now.Service)
		switch {
		case i >= 0 && !sameSet(f.Approvers[i].People, now.People):
			next.Approvers = append(next.Approvers, f.Approvers[i].approver())
			p.approvers = append(p.approvers, f.Approvers[i].approver())
			p.words = append(p.words, fmt.Sprintf("%s are approved by %s (now %s)", what, orNobody(f.Approvers[i].People), orNobody(now.People)))
		case i >= 0:
			next.Approvers = append(next.Approvers, now)
		case prune:
			pruned++
			p.approvers = append(p.approvers, orgid.Approver{Where: now.Where, Service: now.Service})
			p.words = append(p.words, fmt.Sprintf("%s are approved by nobody (now %s)", what, orNobody(now.People)))
		default:
			next.Approvers = append(next.Approvers, now)
			p.absent = append(p.absent, what+" are approved by "+orNobody(now.People))
		}
	}
	for _, x := range f.Approvers {
		if !slices.ContainsFunc(v.policy.Approvers, func(now orgid.Approver) bool { return x.Use == now.Where+"/"+now.Service }) {
			a := x.approver()
			next.Approvers = append(next.Approvers, a)
			p.approvers = append(p.approvers, a)
			p.words = append(p.words, fmt.Sprintf("requests for %s are approved by %s", plainService(a.Where, a.Service), orNobody(a.People)))
		}
	}
	if pruned > 0 {
		rules := "rules"
		if pruned == 1 {
			rules = "rule"
		}
		p.typed = append(p.typed, fmt.Sprintf("remove %d %s", pruned, rules))
	}
	now := v.policy
	now.Number = 0
	if !samePolicy(next, now) {
		p.policy = &next
	}
}

func passOr(r orgid.Rule) string {
	if r.Pass == 0 {
		return " and not pass it on"
	}
	return passWords(r)
}

// asAdmin refuses what an admin's machine may not do today: all but the
// removal of members and their invites (adminPeopleAct).
func (p *orgPlan) asAdmin(v orgNow) {
	if len(p.words) == 0 {
		return
	}
	admin := func(email string) bool {
		return slices.ContainsFunc(v.st.People, func(x orgpki.Person) bool {
			return x.Email == email && x.Role == orgpki.RoleAdmin && !x.Removed
		})
	}
	switch {
	case !admin(v.me):
		p.refuse = append(p.refuse, "this machine is no admin's: run nfltr org apply on the owner's machine, the one that holds the organisation's root")
	case p.changes() > len(p.remove) || slices.ContainsFunc(p.remove, admin):
		p.refuse = append(p.refuse, "an admin's machine applies the removal of members only: run nfltr org apply on the owner's machine, the one that holds the organisation's root")
	}
}

// show writes the plan as diff and apply both say it.
func (p orgPlan) show(w io.Writer) {
	list := func(head string, lines []string) {
		if len(lines) == 0 {
			return
		}
		fmt.Fprintln(w, head)
		for _, l := range lines {
			fmt.Fprintln(w, "  "+termtext.Long(l))
		}
	}
	list("To apply:", p.words)
	list("In the organisation, not in the file (nfltr org apply keeps them, --prune removes them):", p.absent)
	list("Different, and not nfltr org apply's to change:", p.yours)
	list("Not joined yet (no difference):", p.wait)
	list("nfltr org apply refuses this file:", p.refuse)
}
