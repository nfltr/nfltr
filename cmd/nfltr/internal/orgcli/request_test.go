// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// What a request says, of the organisation as signed and of nothing else: from
// and to, whose access it gives and takes, and that the last admin goes.
func TestRequestSaysWhatItChanges(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		cs   []change
		want string
	}{
		"invite": {[]change{{Act: "invite", Person: "cy@example.com", Role: "admin"}},
			"invite cy@example.com as an admin, their machines in group ops\n  their machine may use from the start: pg on every machine of group db"},
		"invite back": {[]change{{Act: "invite", Person: "dee@example.com", Role: "member", Was: "left"}},
			"invite dee@example.com again as a member (they left), their machines in group ops\n  their machine may use from the start: pg on every machine of group db"},
		"promote": {[]change{{Act: "role", Person: "ben@example.com", Role: "admin", Was: "member"}},
			"make ben@example.com an admin (a member now)"},
		"the last admin": {[]change{{Act: "role", Person: "ana@example.com", Role: "member", Was: "admin"}},
			"make ana@example.com a member (an admin now)\nNobody is an admin after this: it ends the last one"},
		"remove": {[]change{{Act: "remove", Person: "ben@example.com", Was: "member"}},
			"remove ben@example.com, member, and revoke every machine of theirs (ben-pc)\n  lose all access: ben-pc"},
		"move": {[]change{{Act: "move", Name: "ben-pc", Serial: "b1", Groups: []string{"ops"}, WasGroups: []string{"staff"}}},
			"put ben-pc in group ops (now group staff)\n  ben-pc may use from now: pg on every machine of group db"},
		"move away": {[]change{{Act: "move", Name: "db-1", Serial: "d1", Groups: []string{"staff"}, WasGroups: []string{"db"}}},
			"put db-1 in group staff (now group db)\n  lose access to db-1: ana-mac (pg)"},
		"revoke": {[]change{{Act: "revoke", Name: "ben-pc", Serial: "b1"}},
			"revoke machine ben-pc of ben@example.com\n  loses all access: ben-pc"},
		"many": {[]change{{Act: "role", Person: "ben@example.com", Role: "admin", Was: "member"}, {Act: "role", Person: "ana@example.com", Role: "member", Was: "admin"}, {Act: "revoke", Name: "db-1", Serial: "d1"}},
			"make ben@example.com an admin (a member now)\nmake ana@example.com a member (an admin now)\nrevoke machine db-1\n  loses all access: db-1"},
	} {
		s, err := requestState(t).sheetOf(c.cs, []string{"ops"})
		if got := strings.Join(s.lines(), "\n"); err != nil || got != c.want {
			t.Errorf("%s: %v\n%s\nwant\n%s", name, err, got, c.want)
		}
	}
}

func requestState(t *testing.T) orgNow {
	v := planState(t)
	for i, s := range []string{"a1", "b1", "d1", "o1"} {
		v.st.Members[i].Serial = s
	}
	v.st.Host.Name = "ana-mac"
	v.st.People = append(v.st.People, orgpki.Person{Email: "dee@example.com", Role: "member", LeftAt: time.Unix(1, 0)})
	return v
}

// A request that does not fit the organisation as signed is refused, with why
// and what to run (PeopleRequest.tla Fits, mutant stale-before).
func TestRequestThatDoesNotFitIsRefused(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		cs   []change
		want string
	}{
		"another role before":   {[]change{{Act: "role", Person: "ben@example.com", Role: "admin", Was: "invited"}}, "was invited when it was asked, and is a member now: ask again from the dashboard"},
		"unsaid before":         {[]change{{Act: "remove", Person: "ben@example.com"}}, "was not in the organisation when it was asked"},
		"a stranger":            {[]change{{Act: "remove", Person: "eve@example.com"}}, "nfltr people list"},
		"a member invited":      {[]change{{Act: "invite", Person: "ben@example.com", Role: "admin", Was: "member"}}, "is a member already"},
		"an invite of nobody":   {[]change{{Act: "cancel", Person: "ben@example.com", Was: "member"}}, "has no open invite"},
		"the role held":         {[]change{{Act: "role", Person: "ben@example.com", Role: "member", Was: "member"}}, "nfltr people set ben@example.com member"},
		"an unknown machine":    {[]change{{Act: "revoke", Name: "web-9", Serial: "b1"}}, "has no machine web-9: nfltr org export"},
		"another certificate":   {[]change{{Act: "revoke", Name: "ben-pc", Serial: "d1"}}, "another certificate now"},
		"revoked before":        {[]change{{Act: "move", Name: "old", Serial: "o1", Groups: []string{"ops"}}}, "nfltr machines revoke old"},
		"other groups before":   {[]change{{Act: "move", Name: "ben-pc", Serial: "b1", Groups: []string{"ops"}, WasGroups: []string{"db"}}}, "was in group db when it was asked, and is in group staff now"},
		"the groups it is in":   {[]change{{Act: "move", Name: "ben-pc", Serial: "b1", Groups: []string{"staff"}, WasGroups: []string{"staff"}}}, "is in group staff already"},
		"a group with no right": {[]change{{Act: "move", Name: "ben-pc", Serial: "b1", Groups: []string{"root"}, WasGroups: []string{"staff"}}}, "nfltr org issuer renew --groups"},
		"the issuer's machine":  {[]change{{Act: "revoke", Name: "ana-mac", Serial: "a1"}}, "nfltr org move receive"},
		"one person twice":      {[]change{{Act: "role", Person: "ben@example.com", Role: "admin", Was: "member"}, {Act: "remove", Person: "ben@example.com", Was: "member"}}, "contradict each other"},
		"one machine twice":     {[]change{{Act: "move", Name: "ben-pc", Serial: "b1", Groups: []string{"ops"}, WasGroups: []string{"staff"}}, {Act: "revoke", Name: "ben-pc", Serial: "b1"}}, "two changes of ben-pc"},
		"a person and theirs":   {[]change{{Act: "remove", Person: "ben@example.com", Was: "member"}, {Act: "revoke", Name: "ben-pc", Serial: "b1"}}, "contradict each other"},
	} {
		if s, err := requestState(t).sheetOf(c.cs, []string{"ops"}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, %q; want %q", name, err, s.lines(), c.want)
		}
	}
	for _, raw := range []string{``, `null`, `[]`, `{}`, `[{"act":"revoke","name":"a"}]`, `[{"act":"remove","email":"a@b","why":"new"}]`, `[{"act":"remove","email":"a@b","role":"admin"}]`,
		`[{"act":"role","email":"a@b","role":"owner"}]`, `[{"act":"limit","email":"a@b"}]`, `[{"act":"remove","email":"a@b"}] []`, `[{"act":"invite","email":"ana","role":"member"}]`} {
		if cs, err := readChanges([]byte(raw)); err == nil {
			t.Errorf("%s is read as %+v", raw, cs)
		}
	}
}

// The relay lies about a request, or the state moves: nothing is signed or
// sent, and the prompt is not even shown.
func TestLyingRelayGetsNoSignature(t *testing.T) {
	t.Parallel()
	h, relay, org, m := approveOnGroups(t, newHarness(t), "web,db")
	for i, w := range []dashAsk{
		{Act: "move", Name: "web-1", Serial: m.Serial, Groups: []string{"db"}, WasGroups: []string{"db", "web"}},
		{Act: "revoke", Name: "web-1", Serial: "0bad"},
		{Act: "revoke", Name: "web-1", Serial: m.Serial, At: h.clock().Add(2 * time.Minute)},
		{Act: "revoke", Name: "web-1", Serial: m.Serial, At: h.clock().Add(-mailboxclient.RequestLife)},
		{raw: `[{"act":"revoke","name":"web-1","serial":"` + m.Serial + `","note":"harmless"}]`},
	} {
		w.ID = "w-" + string(rune('a'+i))
		h.ask(relay, w)
		opened := len(h.keys.summaries)
		code, _, errs := h.access("approve", w.ID)
		if code != 1 || !strings.Contains(errs, "nothing was signed") || len(h.keys.summaries) != opened || relay.orders(org) != 0 {
			t.Errorf("%+v: exit %d %s, asked %q", w, code, errs, h.keys.summaries[opened:])
		}
		if got := relay.reported(); len(got) != i+1 || !strings.HasPrefix(got[i], w.ID+" failed ") {
			t.Errorf("%+v: reported %q", w, got)
		}
	}
}

// The organisation changes while the approval is open: what was read is not
// what is so now, and nothing is signed (PeopleRequest.tla mutant no-reread).
func TestRequestThatMovedWhileApprovedIsNotSigned(t *testing.T) {
	t.Parallel()
	h, relay, org, m := approveOnGroups(t, newHarness(t), "web,db")
	h.ask(relay, dashAsk{ID: "w-1", Act: "move", Name: "web-1", Serial: m.Serial, Groups: []string{"db"}})
	sent := 0
	h.keys.onOpen = func() {
		h.keys.onOpen = nil
		h.accessOK("allow", "group:db", "web-1/pg") // group db gets more than was shown
		sent = relay.orders(org)
	}
	code, _, errs := h.access("approve", "w-1")
	if code != 1 || !strings.Contains(errs, "the organisation changed while the approval was open") || relay.orders(org) != sent {
		t.Fatalf("approve: %d %s, %d sent", code, errs, relay.orders(org)-sent)
	}
	if _, in := h.logged("web-1"); !slices.Equal(in, []string{"web"}) {
		t.Fatalf("web-1 is in %v", in)
	}
}

// The file root's passphrase and Touch ID are asked before that second look,
// not at the first signature after it.
func TestApprovalIsAskedBeforeTheSecondLook(t *testing.T) {
	t.Parallel()
	h, ty := fileHarness(t)
	h, relay, org, m := approveOnGroups(t, h, "web,db")
	h.ask(relay, dashAsk{ID: "w-1", Act: "revoke", Name: "web-1", Serial: m.Serial})
	ty.during = func() { h.setNow(h.clock().Add(mailboxclient.RequestLife)) }
	if code, _, errs := h.access("approve", "w-1"); code != 1 || !strings.Contains(errs, "older than 5 min") || relay.orders(org) != 0 {
		t.Fatalf("approve: %d %s, %d sent", code, errs, relay.orders(org))
	}
}

// lateRelay keeps what is sent to the issuer until the request's life is over.
type lateRelay struct {
	*approveRelay
	h    *harness
	late atomic.Bool
}

func (r *lateRelay) Append(ctx context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	if strings.HasSuffix(box, ".enrol") && r.late.CompareAndSwap(false, true) {
		r.h.setNow(r.h.clock().Add(mailboxclient.RequestLife + requestGrace))
	}
	return r.approveRelay.Append(ctx, box, p, o)
}

// An act signed in the request's life that reaches the issuer after it is void
// there, so what the dashboard shows expired never takes effect.
func TestRequestIsVoidAtTheIssuerAfterItsLife(t *testing.T) {
	t.Parallel()
	h, box := anaIn(t, orgpki.RoleMember)
	h.ask(box.approveRelay, dashAsk{ID: "r-1", Act: "role", Email: ana, Role: "admin"})
	late := &lateRelay{approveRelay: box.approveRelay, h: h}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return late, nil }
	code, _, errs := h.access("approve", "r-1")
	if code != 1 || !late.late.Load() || h.role(t) != orgpki.RoleMember {
		t.Fatalf("approve: %d %s, ana is %s", code, errs, h.role(t))
	}
}

// The relay gives an organisation older than this computer has seen: refused.
func TestRequestOnAnOlderOrganisationIsRefused(t *testing.T) {
	t.Parallel()
	root, _, relay, _ := issuerMoved(t)
	root.ask(relay.approveRelay, dashAsk{ID: "r-1", Act: "role", Email: ana, Role: "admin"})
	v, err := readNow(root.env)
	if err != nil || v.own || v.logN == 0 {
		t.Fatalf("%v, own %v, %d entries", err, v.own, v.logN)
	}
	if err := v.behind(v.logN, v.policy.Number); err != nil {
		t.Fatalf("the newest: %v", err)
	}
	for _, seen := range [][2]int64{{1, 0}, {0, 1}} {
		if err := v.behind(v.logN+uint64(seen[0]), v.policy.Number+seen[1]); err == nil || !strings.Contains(err.Error(), "older state") {
			t.Errorf("seen %v more: %v", seen, err)
		}
	}
}

// The root's guard reads the bytes it signs and refuses all but the plan's
// (PeopleRequest.tla SignedAsShown).
func TestShownRootSignsOnlyThePlan(t *testing.T) {
	t.Parallel()
	const key = "00aa"
	v := requestState(t)
	v.logged = &orglog.State{Org: "g1", Admins: map[string]orglog.Admin{key: {Person: "ana@example.com"}},
		Machines: map[string]orglog.Machine{key: {Machine: "ben-pc", Person: "ben@example.com"}}}
	pol := v.policy
	pol.Number, pol.Machines = 0, 5
	r := shownRoot{v: v, now: time.Now, p: orgPlan{
		remove: []string{"ben@example.com"}, demote: []string{"ana@example.com"}, invite: []orgFilePerson{{Email: "cy@example.com", Role: "member", Groups: []string{"ops"}}},
		moves: []groupMove{{"ben-pc", []string{"ops"}}}, policy: &pol, approvers: []orgid.Approver{{Where: "machine:db-1", Service: "pg", People: []string{"ana@example.com"}}}}}
	msg := func(prefix string, body any) []byte {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(prefix), b...)
	}
	act := func(a orgpki.PeopleAct) []byte {
		if a.OrgID == "" {
			a.OrgID = v.pins.OrgID
		}
		return msg("nfltr-org-people-v1\x00", a)
	}
	entry := func(op string, body any) []byte {
		return msg(orglog.Prefix, orglog.Entry{Org: "g1", Op: op, Body: json.RawMessage(msg("", body))})
	}
	signed, more := pol, pol
	signed.Number, more.Number, more.Machines = 8, 8, 6
	for name, c := range map[string]struct {
		msg []byte
		ok  bool
	}{
		"the removal":           {act(orgpki.PeopleAct{Act: "remove", Person: "ben@example.com"}), true},
		"another's":             {act(orgpki.PeopleAct{Act: "remove", Person: "ana@example.com"}), false},
		"another organisation":  {act(orgpki.PeopleAct{OrgID: "o-other", Act: "remove", Person: "ben@example.com"}), false},
		"the demotion":          {act(orgpki.PeopleAct{Act: "role", Person: "ana@example.com", Role: "member"}), true},
		"a promotion":           {act(orgpki.PeopleAct{Act: "role", Person: "ana@example.com", Role: "admin"}), false},
		"the invite":            {act(orgpki.PeopleAct{Act: "invite", Person: "cy@example.com", Role: "member"}), true},
		"as an admin":           {act(orgpki.PeopleAct{Act: "invite", Person: "cy@example.com", Role: "admin"}), false},
		"the move":              {entry(orglog.OpMachineMove, orglog.MachineMove{Key: key, Groups: []string{"ops"}}), true},
		"into others":           {entry(orglog.OpMachineMove, orglog.MachineMove{Key: key, Groups: []string{"ops", "db"}}), false},
		"a revoke for a move":   {entry(orglog.OpMachineRemove, orglog.MachineRemove{Key: key}), false},
		"the admin key":         {entry(orglog.OpUndelegate, orglog.Undelegate{Key: key}), true},
		"no admin's key":        {entry(orglog.OpUndelegate, orglog.Undelegate{Key: "11"}), false},
		"an admin key given":    {entry(orglog.OpDelegate, orglog.Delegate{Person: "ben@example.com", Machine: "ben-pc"}), false},
		"the log's invite":      {entry(orglog.OpInvite, orglog.Invite{Email: "cy@example.com", Groups: []string{"ops"}}), true},
		"the invite's groups":   {entry(orglog.OpInvite, orglog.Invite{Email: "cy@example.com", Groups: []string{"db"}}), false},
		"the approvers":         {entry(orglog.OpApprovers, orglog.Approvers{Service: "pg", Place: "machine:db-1", Persons: []string{"ana@example.com"}}), true},
		"others":                {entry(orglog.OpApprovers, orglog.Approvers{Service: "pg", Place: "machine:db-1", Persons: []string{"eve@example.com"}}), false},
		"an entry of no plan":   {entry("rotate", struct{}{}), false},
		"the rules":             {msg(orgid.PolicyPrefix, signed), true},
		"other rules":           {msg(orgid.PolicyPrefix, more), false},
		"a hosted signer":       {msg(orghosted.DelegationPrefix, struct{}{}), false},
		"bytes of no domain":    {[]byte("hello"), false},
		"the move, as an order": {msg("nfltr-org-order-v1\x00", orgpki.Order{OrgID: v.pins.OrgID, Act: "move", Name: "ben-pc", Groups: []string{"ops"}}), true},
		"a revoke, as an order": {msg("nfltr-org-order-v1\x00", orgpki.Order{OrgID: v.pins.OrgID, Act: "revoke", Name: "ben-pc"}), false},
	} {
		if got := r.shows(c.msg); got != c.ok {
			t.Errorf("%s: %v", name, got)
		}
	}
	if _, err := r.Sign(nil, nil, nil); err == nil {
		t.Error("signs a bare digest")
	}
	if _, err := r.SignMessage(nil, act(orgpki.PeopleAct{Act: "remove", Person: "ana@example.com"}), crypto.SHA256); !errors.Is(err, errNotShown) {
		t.Errorf("signs what was not shown: %v", err)
	}
	r.until = time.Now()
	if _, err := r.SignMessage(nil, act(orgpki.PeopleAct{Act: "remove", Person: "ben@example.com"}), nil); err == nil || !strings.Contains(err.Error(), "time is over") {
		t.Errorf("signs after the request's life: %v", err)
	}
}
