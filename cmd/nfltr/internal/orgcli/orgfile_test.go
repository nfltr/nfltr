// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// guideOrgFile is a worked example: an organisation as export writes it.
func guideOrgFile(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/organisation.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func readsAs(t *testing.T, s string) orgFile {
	t.Helper()
	f, err := readOrgFile([]byte(s))
	if err != nil {
		t.Fatalf("%v in\n%s", err, s)
	}
	return f
}

// The example is what export would write of the organisation it describes.
func TestOrgFileExampleIsAsExported(t *testing.T) {
	t.Parallel()
	s := guideOrgFile(t)
	b, err := readsAs(t, s).yaml()
	if err != nil || string(b) != s {
		t.Fatalf("%v; written again:\n%s\nwant\n%s", err, b, s)
	}
}

// What the reader does not know is refused, with its line, and never passed
// over; a list that is empty where that could read as "all" is refused.
func TestOrgFileRefusals(t *testing.T) {
	t.Parallel()
	good := guideOrgFile(t)
	for _, c := range []struct{ name, old, new, want string }{
		{"newer kind", "kind: nfltr-organisation-v1", "kind: nfltr-organisation-v2", "line 1: kind nfltr-organisation-v2 is newer than this nfltr reads"},
		{"another kind", "kind: nfltr-organisation-v1", "kind: Deployment", `line 1: kind "Deployment" is not`},
		{"no kind", "kind: nfltr-organisation-v1\n", "", "line 1: no kind"},
		{"unknown field", "machines_per_member: 3", "machines_per_member: 3\nexpires: 2027-01-01", `line 4: unknown field "expires" in the file`},
		{"unknown field of a person", "    role: admin", "    role: admin\n    until: friday", `line 7: unknown field "until" in a person`},
		{"unknown field of a rule", "    pass_on: 1", "    only_from: office", `line 20: unknown field "only_from" in a rule`},
		{"unknown field of a machine", "  - name: db-1", "  - name: db-1\n    may: admin", `line 15: unknown field "may" in a machine`},
		{"unknown field of approvers", "  - use: machine:db-1/pg", "  - use: machine:db-1/pg\n    max: 4h", `line 25: unknown field "max" in an approvers entry`},
		{"twice", "    role: admin", "    role: admin\n    role: member", "line 7: role is there twice"},
		{"the same person", "ben@example.com\n    role: member", "ANA@example.com\n    role: member", "line 9: ana@example.com is there twice under people"},
		{"the same rule", "who: person:ben@example.com\n    use: machine:db-1/reports", "who: group:ops\n    use: group:db/pg", "line 21: the rule for group:ops and group:db/pg is there twice"},
		{"no section", "approvers:\n  - use: machine:db-1/pg\n    people:\n      - ana@example.com\n", "", "approvers is missing"},
		{"a section of nothing", "machines_per_member: 3", "machines_per_member:", "line 3: machines_per_member wants a number"},
		{"empty approvers", "    people:\n      - ana@example.com\n", "    people: []\n", "line 25: people is an empty list"},
		{"empty groups", "    groups:\n      - ops\n", "    groups: []\n", "line 7: groups is an empty list"},
		{"one is a list too", "    groups:\n      - ops\n", "    groups: ops\n", "line 7: groups is a list, for one too"},
		{"no who", "  - who: group:ops\n    use", "  - use", "line 18: a rule has no who"},
		{"empty who", "who: group:ops", "who:", "line 18: who takes one value"},
		{"who is a list", "who: group:ops", "who: []", "line 18: who takes one value"},
		{"no kind of principal", "who: group:ops", "who: ops", "line 18: "},
		{"too many steps", "pass_on: 1", "pass_on: 9", "line 18: "},
		{"outside alone", "pass_on: 1", "outside: true", "line 18: "},
		{"owner", "role: admin", "role: owner", `line 6: role "owner": want admin or member`},
		{"no address", "email: ana@example.com", "email: ana", `line 5: email "ana" is no address`},
		{"an anchor", "who: group:ops", "who: *ops", "unknown anchor"},
		{"a second document", "approvers:\n  - use: machine:db-1/pg\n    people:\n      - ana@example.com\n", "approvers: []\n---\nkind: x\n", "a second document"},
		{"not YAML", "people:", "people", "yaml: "},
	} {
		s := strings.Replace(good, c.old, c.new, 1)
		if s == good {
			t.Errorf("%s: %q is not in the example", c.name, c.old)
			continue
		}
		if _, err := readOrgFile([]byte(s)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	for _, s := range []string{"", "# nothing\n", "- a\n", "services: {}\n"} {
		if _, err := readOrgFile([]byte(s)); err == nil {
			t.Errorf("%q is read", s)
		}
	}
}

// planState is the example's organisation as signed.
func planState(t *testing.T) orgNow {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{OrganizationalUnit: []string{"ops", "staff", "db"}}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	org := "o-3f9c2a71d5e80b46"
	v := orgNow{root: true}
	v.pins.OrgID = org
	v.st = orgpki.Status{OrgID: org, Issuer: der,
		People: []orgpki.Person{{Email: "ana@example.com", Role: "admin"}, {Email: "ben@example.com", Role: "member"}},
		Members: []orgpki.StatusMember{
			{Name: "ana-mac", Person: "ana@example.com", Groups: []string{"ops"}},
			{Name: "ben-pc", Person: "ben@example.com", Groups: []string{"staff"}},
			{Name: "db-1", Groups: []string{"db"}},
			{Name: "old", Groups: []string{"db"}, Revoked: true},
		}}
	v.policy = orgid.Policy{OrgID: org, Number: 7, Machines: 3,
		Rules:     []orgid.Rule{{Who: "person:ben@example.com", Where: "machine:db-1", Service: "reports"}, {Who: "group:ops", Where: "group:db", Service: "pg", Pass: 1}},
		Approvers: []orgid.Approver{{Where: "machine:db-1", Service: "pg", People: []string{"ana@example.com"}}}}
	return v
}

func TestOrgFileOfTheOrganisationIsTheExample(t *testing.T) {
	t.Parallel()
	v := planState(t)
	b, err := v.file().yaml()
	if err != nil || string(b) != guideOrgFile(t) {
		t.Fatalf("%v; exported:\n%s", err, b)
	}
	if p := planOf(readsAs(t, string(b)), v, true); !p.same() {
		t.Fatalf("its own export changes the organisation: %+v", p)
	}
}

// One row a kind of difference: what diff says, and what apply would do.
func TestOrgFilePlan(t *testing.T) {
	t.Parallel()
	good := guideOrgFile(t)
	const ana = "  - email: ana@example.com\n    role: admin\n    groups:\n      - ops\n"
	const ben = "  - email: ben@example.com\n    role: member\n    groups:\n      - staff\n"
	const rule1 = "  - who: group:ops\n    use: group:db/pg\n    pass_on: 1\n"
	const approvers = "approvers:\n  - use: machine:db-1/pg\n    people:\n      - ana@example.com\n"
	for _, c := range []struct {
		name, old, new string
		prune          bool
		state          func(*orgNow)
		words          []string // to apply
		typed          string
		absent, yours  string
		wait, refuse   string
	}{
		{name: "a new person", old: ben, new: ben + "  - email: cy@example.com\n    role: member\n    groups: [db, ops]\n",
			words: []string{"invite cy@example.com as a member, their machines in groups db, ops"}},
		{name: "a new admin", old: ben, new: ben + "  - email: cy@example.com\n    role: admin\n",
			words: []string{"invite cy@example.com as an admin"}, typed: "admin cy@example.com"},
		{name: "invited", old: ben, new: ben + "  - email: cy@example.com\n    role: member\n",
			state: func(v *orgNow) {
				v.st.Invites = []orgpki.StatusInvite{{Person: "cy@example.com", Role: "member"}}
			}, wait: "cy@example.com is invited as member"},
		{name: "invited as another", old: ben, new: ben + "  - email: cy@example.com\n    role: admin\n",
			state: func(v *orgNow) {
				v.st.Invites = []orgpki.StatusInvite{{Person: "cy@example.com", Role: "member"}}
			}, refuse: "nfltr people remove cy@example.com"},
		{name: "invited, not in the file", state: func(v *orgNow) {
			v.st.Invites = []orgpki.StatusInvite{{Person: "cy@example.com", Role: "member"}}
		}, absent: "cy@example.com's open invite"},
		{name: "removed before", old: ben, new: ben + "  - email: cy@example.com\n    role: member\n",
			state: func(v *orgNow) {
				v.st.People = append(v.st.People, orgpki.Person{Email: "cy@example.com", Removed: true})
			},
			refuse: "never joins again"},
		{name: "left", old: ben, new: ben + "  - email: cy@example.com\n    role: member\n",
			state: func(v *orgNow) {
				v.st.People = append(v.st.People, orgpki.Person{Email: "cy@example.com", Role: "member", LeftAt: time.Unix(1, 0)})
			}, yours: "nfltr people invite cy@example.com"},
		{name: "promoted", old: "role: member", new: "role: admin",
			words: []string{"make ben@example.com an admin (a member now)"}, typed: "admin ben@example.com"},
		{name: "demoted", old: "role: admin", new: "role: member",
			state: func(v *orgNow) {
				v.st.People = append(v.st.People, orgpki.Person{Email: "cy@example.com", Role: "admin"})
			},
			words: []string{"make ana@example.com a member (an admin now)"}, typed: "member ana@example.com", absent: "cy@example.com, admin"},
		{name: "the last admin demoted", old: "role: admin", new: "role: member",
			words: []string{"make ana@example.com a member (an admin now)"}, typed: "member ana@example.com", refuse: "without an admin"},
		{name: "a person left out", old: ben, absent: "ben@example.com, member (ben-pc)"},
		{name: "a person pruned", old: ben, prune: true,
			words: []string{"remove ben@example.com, member, and revoke every machine of theirs (ben-pc)"}, typed: "remove ben@example.com"},
		{name: "the last admin pruned", old: ana, prune: true,
			words: []string{"remove ana@example.com, admin, and revoke every machine of theirs (ana-mac)"}, typed: "remove ana@example.com", refuse: "without an admin"},
		{name: "who applies pruned", old: ben, prune: true, state: func(v *orgNow) { v.me = "ben@example.com" },
			words: []string{"remove ben@example.com, member, and revoke every machine of theirs (ben-pc)"}, typed: "remove ben@example.com", refuse: "whose machine this is"},
		{name: "a person's groups", old: "      - staff", new: "      - staff\n      - db",
			words: []string{"put ben-pc in groups db, staff (now group staff)"}},
		{name: "a person's groups not said", old: "    groups:\n      - staff\n"},
		{name: "a machine's groups", old: "  - name: db-1\n    groups:\n      - db", new: "  - name: db-1\n    groups:\n      - ops",
			words: []string{"put db-1 in group ops (now group db)"}},
		{name: "a group the issuer has not", old: "  - name: db-1\n    groups:\n      - db", new: "  - name: db-1\n    groups:\n      - gpu",
			words: []string{"put db-1 in group gpu (now group db)"}, refuse: "nfltr org issuer renew --groups db,ops,staff,gpu"},
		{name: "a machine to come", old: "machines:\n", new: "machines:\n  - name: db-2\n    groups: [db]\n", wait: "nfltr machines add db-2 --group db"},
		{name: "a revoked machine", old: "machines:\n", new: "machines:\n  - name: old\n    groups: [db]\n", yours: "machine old was revoked"},
		{name: "a machine left out, prune or not", old: "machines:\n  - name: db-1\n    groups:\n      - db\n", new: "machines: []\n", prune: true, yours: "nfltr machines revoke db-1"},
		{name: "a new rule", old: "rules:\n", new: "rules:\n  - who: machine:db-1\n    use: machine:ben-pc/*\n",
			words: []string{"let machine db-1 use ben-pc/*"}},
		{name: "a rule passed on no more", old: "    pass_on: 1\n",
			words: []string{"group ops may use pg on every machine of group db and not pass it on (now and pass it on once)"}},
		{name: "a rule left out", old: rule1, absent: "the rule that group ops may use pg"},
		{name: "a rule pruned", old: rule1, prune: true, words: []string{"remove the rule that group ops may use pg on every machine of group db and pass it on once"}, typed: "remove 1 rule"},
		{name: "approvers changed", old: "people:\n      - ana@example.com\n", new: "people:\n      - ben@example.com\n      - ana@example.com\n",
			words: []string{"requests for db-1/pg are approved by ben@example.com, ana@example.com (now ana@example.com)"}},
		{name: "approvers left out", old: approvers, new: "approvers: []\n", absent: "requests for db-1/pg are approved by ana@example.com"},
		{name: "approvers pruned", old: approvers, new: "approvers: []\n", prune: true,
			words: []string{"requests for db-1/pg are approved by nobody (now ana@example.com)"}, typed: "remove 1 rule"},
		{name: "the limit", old: "machines_per_member: 3", new: "machines_per_member: 0",
			words: []string{"a member may have as many machines as they like (now: a member may have up to 3 machines)"}},
	} {
		v := planState(t)
		if c.state != nil {
			c.state(&v)
		}
		p := planOf(readsAs(t, strings.Replace(good, c.old, c.new, 1)), v, c.prune)
		if !slices.Equal(p.words, c.words) || strings.Join(p.typed, ", ") != c.typed {
			t.Errorf("%s: to apply %q, typed %q; want %q, %q", c.name, p.words, p.typed, c.words, c.typed)
		}
		for what, x := range map[string][2]string{"absent": {strings.Join(p.absent, "\n"), c.absent}, "yours": {strings.Join(p.yours, "\n"), c.yours},
			"wait": {strings.Join(p.wait, "\n"), c.wait}, "refuse": {strings.Join(p.refuse, "\n"), c.refuse}} {
			if !strings.Contains(x[0], x[1]) || (x[0] == "") != (x[1] == "") {
				t.Errorf("%s: %s %q, want %q", c.name, what, x[0], x[1])
			}
		}
		if same := len(c.words) == 0 && c.absent+c.yours+c.refuse == ""; p.same() != same {
			t.Errorf("%s: the same %v, want %v", c.name, p.same(), same)
		}
		// Without prune the rules after it hold every rule of before.
		if !c.prune && p.policy != nil {
			for _, r := range v.policy.Rules {
				if !slices.ContainsFunc(p.policy.Rules, func(x orgid.Rule) bool { return x.Access() == r.Access() }) {
					t.Errorf("%s: the rule %+v is gone", c.name, r)
				}
			}
		}
	}
}

// orgFile runs nfltr org with a file holding s, the terminal answering answer
// for each question in turn; asked is every question.
func (h *harness) orgFile(s string, answer func(prompt string) string, args ...string) (code int, out, errs string, asked []string) {
	h.t.Helper()
	path := filepath.Join(h.t.TempDir(), "org.yaml")
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		h.t.Fatal(err)
	}
	var o, eb bytes.Buffer
	e := h.env
	e.stdout, e.stderr = &o, &eb
	if answer != nil {
		e.ask = func(prompt string) (string, error) {
			asked = append(asked, prompt)
			return answer(prompt), nil
		}
	}
	code = run(append(args, path), e)
	return code, o.String(), eb.String(), asked
}

// asTyped answers what a prompt asks for.
func asTyped(prompt string) string {
	if _, words, ok := strings.Cut(prompt, "type: "); ok {
		return strings.TrimSuffix(words, "\n> ")
	}
	return "y"
}

// The file's whole way on the owner's machine: export and diff agree, a
// change is applied under one approval and signs what it showed, a person
// joins by the invite it printed, and what the file leaves out goes only with
// --prune and the words typed.
func TestOrgFileExportDiffApply(t *testing.T) {
	t.Parallel()
	h, relay, _, _ := approveOnGroups(t, newHarness(t), "web,db")
	idpRule(t, h, "ana@example.com")
	file := h.ok("export")
	if code, out, errs, _ := h.orgFile(file, nil, "diff"); code != 0 || !strings.Contains(out, "are the same") {
		t.Fatalf("diff of the export: %d %s %s", code, out, errs)
	}
	if h.ok("export") != file {
		t.Fatal("two exports differ")
	}
	want := strings.NewReplacer(
		"people: []", "people:\n  - email: ana@example.com\n    role: member\n    groups: [db]",
		"name: web-1\n    groups:\n      - web", "name: web-1\n    groups: [db]",
		"rules: []", "rules:\n  - who: person:ana@example.com\n    use: machine:web-1/pg\n    pass_on: 1",
		"approvers: []", "approvers:\n  - use: machine:web-1/pg\n    people: [ana@example.com]",
		"machines_per_member: 0", "machines_per_member: 2").Replace(file)

	// diff signs nothing and says it all; --check needs no organisation.
	signed := h.logLine()
	code, words, errs, _ := h.orgFile(want, nil, "diff")
	if code != 1 || h.logLine() != signed || len(relay.policyOf(t).Rules) != 0 {
		t.Fatalf("diff: %d %s %s", code, words, errs)
	}
	for _, w := range []string{"invite ana@example.com as a member, their machines in group db", "put web-1 in group db (now group web)", "let ana@example.com use web-1/pg and pass it on once", "requests for web-1/pg are approved by ana@example.com", "a member may have up to 2 machines"} {
		if !strings.Contains(words, w) {
			t.Fatalf("diff does not say %q:\n%s", w, words)
		}
	}
	other := newHarness(t)
	if code, out, errs, _ := other.orgFile(want, nil, "diff", "--check"); code != 0 || !strings.Contains(out, "people: 1") {
		t.Fatalf("diff --check with no organisation: %d %s %s", code, out, errs)
	}
	if code, _, errs, _ := other.orgFile(want+"x: 1\n", nil, "diff", "--check"); code != 2 || !strings.Contains(errs, `unknown field "x"`) {
		t.Fatalf("diff --check of an unknown field: %d %s", code, errs)
	}
	if code, _, errs, _ := h.orgFile(strings.Replace(want, "organisation: o-", "organisation: o-0", 1), asTyped, "apply"); code != 1 || !strings.Contains(errs, "this machine is in") {
		t.Fatalf("another organisation's file: %d %s", code, errs)
	}

	// apply: no terminal, or a no, signs nothing.
	if code, _, errs, _ := h.orgFile(want, nil, "apply"); code != 1 || !strings.Contains(errs, "none is attached; nothing was signed") {
		t.Fatalf("apply with no terminal: %d %s", code, errs)
	}
	if code, _, errs, _ := h.orgFile(want, func(string) string { return "" }, "apply"); code != 1 || !strings.Contains(errs, "nothing was signed") || h.logLine() != signed {
		t.Fatalf("apply not answered: %d %s", code, errs)
	}
	opened := len(h.keys.summaries)
	code, out, errs, asked := h.orgFile(want, asTyped, "apply")
	if code != 0 || len(asked) != 1 || len(h.keys.summaries) != opened+1 {
		t.Fatalf("apply: %d, asked %q, the root opened %q\n%s%s", code, asked, h.keys.summaries[opened:], out, errs)
	}
	shown, _, _ := strings.Cut(words, "Next: ")
	if !strings.HasPrefix(out, shown) {
		t.Fatalf("apply shows\n%s\nand diff showed\n%s", out, shown)
	}
	p := relay.policyOf(t)
	if len(p.Rules) != 1 || p.Rules[0].Pass != 1 || len(p.Approvers) != 1 || p.Machines != 2 {
		t.Fatalf("the rules signed: %+v", p)
	}
	if code, out, errs, _ := h.orgFile(want, nil, "diff"); code != 0 || !strings.Contains(out, "ana@example.com is invited as member") {
		t.Fatalf("diff after apply: %d %s %s", code, out, errs)
	}
	if code, out, _, asked := h.orgFile(want, asTyped, "apply"); code != 0 || len(asked) != 0 || !strings.Contains(out, "nothing was signed") {
		t.Fatalf("the same apply again: %d %q %s", code, asked, out)
	}

	// The invite works, and the machine is in the groups the file says.
	i := strings.Index(out, "invite nfltr-org-invite-v1.")
	if i < 0 {
		t.Fatalf("no invite in\n%s", out)
	}
	invite, _, _ := strings.Cut(out[i:], "Applied ")
	if code, out, errs := join(h.device(t), invite, "--code-file", "-"); code != 0 {
		t.Fatalf("ana joins: %d %s %s", code, out, errs)
	}
	if code, out, errs, _ := h.orgFile(want, nil, "diff"); code != 0 || strings.Contains(out, "invited") {
		t.Fatalf("diff once ana joined: %d %s %s", code, out, errs)
	}

	// The empty file: everything stays without --prune; with it the words
	// are typed, and only those do.
	if code, out, _, asked := h.orgFile(file, asTyped, "apply"); !strings.Contains(out, "In the organisation, not in the file") || strings.Contains(out, "remove ana") || code != 0 {
		t.Fatalf("apply without --prune: %d %q %s", code, asked, out)
	}
	if n := len(relay.policyOf(t).Rules); n != 1 {
		t.Fatalf("%d rules after an apply without --prune, want 1", n)
	}
	for _, a := range []string{"y", "yes", "remove ben@example.com, remove 2 rules", "remove ana@example.com"} {
		if code, _, errs, _ := h.orgFile(file, func(string) string { return a }, "apply", "--prune"); code != 1 || !strings.Contains(errs, "nothing was signed") {
			t.Fatalf("--prune answered %q: %d %s", a, code, errs)
		}
	}
	code, out, errs, asked = h.orgFile(file, asTyped, "apply", "--prune")
	if code != 0 || len(asked) != 1 || !strings.Contains(asked[0], "type: remove ana@example.com, remove 2 rules") {
		t.Fatalf("--prune: %d %q %s%s", code, asked, out, errs)
	}
	if p := relay.policyOf(t); len(p.Rules)+len(p.Approvers) != 0 {
		t.Fatalf("the rules after --prune: %+v", p)
	}
	if _, out, _ := h.people("list"); !strings.Contains(out, "removed") {
		t.Fatalf("people list after --prune: %s", out)
	}
	if code, out, errs, _ := h.orgFile(file, nil, "diff"); code != 0 {
		t.Fatalf("diff after --prune: %d %s %s", code, out, errs)
	}
}

// What is applied is what was shown: a rule somebody else had signed while the
// question, or the approval, was open is shown first, and asked again.
func TestOrgFileApplyAsksAgainWhenTheOrganisationMoved(t *testing.T) {
	t.Parallel()
	h, relay, _, _ := approveSetup(t)
	want := strings.Replace(h.ok("export"), "rules: []", "rules:\n  - who: group:web\n    use: machine:web-1/pg", 1)
	answers, opened := 0, len(h.keys.summaries)
	code, out, errs, asked := h.orgFile(want, func(string) string {
		switch answers++; answers {
		case 1: // while the question is open
			h.accessOK("allow", "web", "web-1/mail")
		case 2: // while the approval is
			h.keys.onOpen = func() {
				h.keys.onOpen = nil
				h.accessOK("allow", "web", "web-1/files")
			}
		}
		return "y"
	}, "apply")
	if code != 0 || len(asked) != 3 || strings.Count(out, "The organisation changed since this was shown; nothing was signed") != 2 {
		t.Fatalf("apply: %d, asked %d times\n%s%s", code, len(asked), out, errs)
	}
	if n := len(h.keys.summaries) - opened; n != 4 { // the two rules of somebody else, and apply's: never for a list that moved while it asked
		t.Fatalf("the root was opened %d times, want 4: %q", n, h.keys.summaries[opened:])
	}
	var got []string
	for _, r := range relay.policyOf(t).Rules {
		got = append(got, r.Service)
	}
	if !reflect.DeepEqual(got, []string{"mail", "files", "pg"}) {
		t.Fatalf("the rules after it: %q", got)
	}
}

// webAndDB is grantSetup with an issuer of the groups web and db.
func webAndDB(t *testing.T) (*harness, *approveRelay) {
	t.Helper()
	relay := &approveRelay{moveRelay: &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}}
	h, _ := issuerOn(t, t.Context(), relay, "web,db")
	waitFor(t, "the issuer publishes its CRL", relay.holdsCRL)
	return h, relay
}

// An older nfltr left web-1 in db in the issuer's records and in web in the
// member log. export warns, diff and apply name it with nfltr machines move
// and never call the two the same, whichever side the file has; apply does the
// rest and leaves the groups; and the command they name ends it.
func TestOrgFileNamesADifferenceOfRecordsAndLog(t *testing.T) {
	t.Parallel()
	h, relay := webAndDB(t)
	m := h.joinPerson(t, relay, "bob-pc", "bob@example.com")
	was, _ := relay.member(t, "web-1")
	h.regroupedByOrder(t, "web-1", was.Serial, "db")
	waitFor(t, "the status shows the issuer's records", func() bool { m, _ := relay.member(t, "web-1"); return slices.Equal(m.Groups, []string{"db"}) })
	const says = "web-1 is in groups db in the issuer's records and in groups web in the member log"
	named := func(what, s string) {
		t.Helper()
		if !strings.Contains(s, says) || !strings.Contains(s, "nfltr machines move web-1 --group") || strings.Contains(s, "are the same") {
			t.Errorf("%s does not name the difference:\n%s", what, s)
		}
	}
	code, file, errs := h.run("", "export")
	if code != 0 {
		t.Fatalf("export: %d %s", code, errs)
	}
	named("export", errs)
	opened := len(h.keys.summaries)
	for _, side := range []string{"db", "web"} {
		f := strings.Replace(file, "name: web-1\n    groups:\n      - db", "name: web-1\n    groups:\n      - "+side, 1)
		code, out, _, _ := h.orgFile(f, nil, "diff")
		if named("diff", out); code != 1 {
			t.Errorf("diff with web-1 in %s: exit %d", side, code)
		}
		_, out, _, asked := h.orgFile(f, asTyped, "apply")
		if named("apply", out); len(asked) != 0 || len(h.keys.summaries) != opened {
			t.Errorf("apply with web-1 in %s asked %q", side, asked)
		}
	}
	code, out, errs, _ := m.orgFile(file, nil, "diff") // from the relay, not the issuer
	if named("a member's diff", out); code != 1 {
		t.Errorf("a member's diff: exit %d %s", code, errs)
	}
	ruled := strings.Replace(file, "rules: []", "rules:\n  - who: group:web\n    use: machine:web-1/pg", 1)
	code, out, errs, _ = h.orgFile(ruled, asTyped, "apply")
	if named("apply of a rule", out); code != 0 || len(relay.policyOf(t).Rules) != 1 {
		t.Fatalf("apply of a rule: %d %s%s", code, out, errs)
	}
	if _, in := h.logged("web-1"); !slices.Equal(in, []string{"web"}) {
		t.Fatalf("apply moved web-1 to %v in the member log", in)
	}
	if code, _, errs := h.machinesMove("web-1", "--group", "db"); code != 0 {
		t.Fatalf("machines move: %d %s", code, errs)
	}
	if code, out, errs, _ := h.orgFile(ruled, nil, "diff"); code != 0 {
		t.Fatalf("diff after machines move: %d %s%s", code, out, errs)
	}
}

// After a move and a revoke approved from the dashboard the file, the member
// log and the issuer's records say the same, on the owner's machine and on a
// member's whose relay still held the log from before; and the file from
// before moves the machine back by the log, so its renewal follows.
func TestOrgFileAfterADashboardMoveAndRevoke(t *testing.T) {
	t.Parallel()
	h, relay := webAndDB(t)
	bob := h.joinPerson(t, relay, "bob-pc", "bob@example.com")
	api := h.movable("api-1", "web")
	var sm orgpki.StatusMember
	waitFor(t, "the status names api-1", func() (ok bool) { sm, ok = relay.member(t, "api-1"); return ok })
	self, err := readSelf(bob.env)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the relay's member log names api-1", func() bool { // published after the status
		l, err := orgenrol.ReadLog(t.Context(), relay, self.pins.OrgID, self.pins.Root.PublicKey, 0)
		if err != nil || l == nil {
			return false
		}
		_, in := loggedAs(l.State(), "api-1")
		return slices.Equal(in, []string{"web"})
	})
	before := h.ok("export")
	behind := &behindRelay{approveRelay: relay, box: orgpki.MemberLogMailbox(self.pins.OrgID)}
	if behind.old, _, err = relay.Pull(t.Context(), behind.box, 0, 0, 0); err != nil || len(behind.old) == 0 {
		t.Fatalf("the member log before the move: %d messages, %v", len(behind.old), err)
	}
	agree := func(groups ...string) {
		t.Helper()
		waitFor(t, "the status shows api-1's groups", func() bool { m, _ := relay.member(t, "api-1"); return slices.Equal(m.Groups, groups) })
		file := h.ok("export")
		if !strings.Contains(file, "name: api-1\n    groups:\n      - "+groups[0]+"\n") {
			t.Errorf("the export has api-1 not in %v:\n%s", groups, file)
		}
		if _, in := h.logged("api-1"); !slices.Equal(in, groups) {
			t.Errorf("the member log has api-1 in %v, want %v", in, groups)
		}
		for who, x := range map[string]*harness{"the owner": h, "a member": bob} {
			if code, out, errs, _ := x.orgFile(file, nil, "diff"); code != 0 || !strings.Contains(out, "are the same") {
				t.Errorf("diff by %s: %d %s%s", who, code, out, errs)
			}
		}
	}

	h.ask(relay, dashAsk{ID: "w-1", Act: "move", Name: "api-1", Serial: sm.Serial, Groups: []string{"db"}})
	h.accessOK("approve", "w-1")
	waitFor(t, "the relay has the move in both", func() bool { m, _ := relay.member(t, "api-1"); return slices.Equal(m.Groups, []string{"db"}) })
	bob.env.mailbox = func() (orgenrol.Mailbox, error) { return behind, nil }
	behind.reads.Store(2) // its own log's catch-up, and the first look for a difference
	agree("db")
	if behind.reads.Load() >= 0 {
		t.Error("the log from before was not read twice: the test shows nothing")
	}

	opened := len(h.keys.summaries)
	code, out, errs, _ := h.orgFile(before, asTyped, "apply")
	if code != 0 || !strings.Contains(out, "put api-1 in group web (now group db)") || len(h.keys.summaries) != opened+1 {
		t.Fatalf("apply of the file from before: %d, the root opened %q\n%s%s", code, h.keys.summaries[opened:], out, errs)
	}
	agree("web")
	c, err := h.renew(api)
	if err != nil || !slices.Equal(c.Subject.OrganizationalUnit, []string{"web"}) {
		t.Fatalf("the renewal after apply: %v", err)
	}

	waitFor(t, "the status shows the renewal", func() (ok bool) {
		now, _ := relay.member(t, "api-1")
		ok = now.Serial != sm.Serial
		sm = now
		return ok
	})
	h.ask(relay, dashAsk{ID: "w-2", Act: "revoke", Name: "api-1", Serial: sm.Serial})
	h.accessOK("approve", "w-2")
	waitFor(t, "the status shows the revoke", func() bool { m, _ := relay.member(t, "api-1"); return m.Revoked })
	if keys, _ := h.logged("api-1"); len(keys) != 0 {
		t.Error("the member log still holds the revoked machine's key")
	}
	after := h.ok("export")
	if strings.Contains(after, "api-1") {
		t.Errorf("the export has the revoked machine:\n%s", after)
	}
	for who, x := range map[string]*harness{"the owner": h, "a member": bob} {
		if code, out, errs, _ := x.orgFile(after, nil, "diff"); code != 0 {
			t.Errorf("diff by %s after the revoke: %d %s%s", who, code, out, errs)
		}
	}
	opened = len(h.keys.summaries)
	code, out, errs, asked := h.orgFile(before, asTyped, "apply")
	if code != 0 || len(asked) != 0 || len(h.keys.summaries) != opened || !strings.Contains(out, "machine api-1 was revoked, and its name never joins again") {
		t.Fatalf("apply of a file with the revoked machine: %d %q %s%s", code, asked, out, errs)
	}
}

// A member's machine reads the organisation, and applies nothing.
func TestOrgFileOnAMembersMachine(t *testing.T) {
	t.Parallel()
	h, relay := grantSetup(t)
	m := h.joinPerson(t, relay, "bob-pc", "bob@example.com")
	file := h.ok("export")
	if got := m.ok("export"); got != file {
		t.Fatalf("a member's export:\n%s\nthe owner's:\n%s", got, file)
	}
	code, _, errs, asked := m.orgFile(strings.Replace(file, "rules: []", "rules:\n  - who: group:web\n    use: machine:web-1/pg", 1), asTyped, "apply")
	if code != 1 || len(asked) != 0 || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("apply on a member's machine: %d %q %s", code, asked, errs)
	}
}

// An admin's machine: the removal of members, no more.
func TestOrgFileAsAdmin(t *testing.T) {
	t.Parallel()
	good := guideOrgFile(t)
	v := planState(t)
	v.root, v.me = false, "ana@example.com"
	for _, c := range []struct{ old, new, refuse string }{
		{"  - email: ben@example.com\n    role: member\n    groups:\n      - staff\n", "", ""},
		{"role: member", "role: admin", "removal of members only"},
		{"pass_on: 1", "pass_on: 2", "removal of members only"},
	} {
		p := planOf(readsAs(t, strings.Replace(good, c.old, c.new, 1)), v, true)
		p.asAdmin(v)
		if got := strings.Join(p.refuse, "\n"); !strings.Contains(got, c.refuse) || (got == "") != (c.refuse == "") {
			t.Errorf("%q for %q: refused %q, want %q", c.new, c.old, got, c.refuse)
		}
	}
}

// One approval for the root, and no other root by it.
func TestOpenedRootIsOneRoot(t *testing.T) {
	t.Parallel()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r := openedRoot{shownRoot{batchSigner: &countedBatch{Signer: k, left: 1}, v: orgNow{accessView: accessView{pins: orgpki.Pins{OrgID: "o"}}}, p: orgPlan{policy: &orgid.Policy{OrgID: "o"}}, now: time.Now}}
	if _, err := r.OpenBatch("", other.Public(), "", 1); err == nil {
		t.Fatal("another root is opened")
	}
	s, err := r.OpenBatch("", k.Public(), "", 1)
	if err != nil || s.Close() != nil {
		t.Fatal(err)
	}
	if _, err := orgpki.SignPolicy(s, orgid.Policy{OrgID: "o", Number: 1}); err != nil {
		t.Fatalf("closed by who it was lent to: %v", err)
	}
	if _, err := orgpki.SignPolicy(s, orgid.Policy{OrgID: "o", Number: 2}); err == nil {
		t.Fatal("signs more than was opened for")
	}
	if _, err := r.Create("", ""); err == nil || errors.Is(err, orglog.ErrEntry) {
		t.Fatal("makes a root")
	}
}
