// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

const ana = "ana@example.com"

// stopBox is the relay of a run that stops at one of its posts to the
// issuer: at the post numbered stop (from 1), before it is stored, or with
// late after the issuer answered it and before the run hears so. None after
// it gets through (an admin's machine posts an entry again).
type stopBox struct {
	*approveRelay
	mu    sync.Mutex
	posts int
	stop  int
	late  bool
}

var errStopped = errors.New("the run stopped here")

func (b *stopBox) Append(ctx context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	if !strings.HasSuffix(box, ".enrol") {
		return b.approveRelay.Append(ctx, box, p, o)
	}
	b.mu.Lock()
	b.posts++
	stop := b.posts == b.stop
	dead := b.stop > 0 && b.posts > b.stop
	b.mu.Unlock()
	if dead || stop && !b.late {
		return mailboxclient.Appended{}, errStopped
	}
	answers := strings.TrimSuffix(box, ".enrol") + ".answers"
	before := b.count(answers)
	a, err := b.approveRelay.Append(ctx, box, p, o)
	if stop && err == nil {
		for b.count(answers) == before && ctx.Err() == nil {
			time.Sleep(time.Millisecond) //realclock: the issuer serves in this process on the wall clock
		}
		return mailboxclient.Appended{}, errStopped
	}
	return a, err
}

func (b *stopBox) count(box string) int {
	b.approveRelay.moveRelay.mu.Lock()
	defer b.approveRelay.moveRelay.mu.Unlock()
	return len(b.approveRelay.boxes[box])
}

// from makes the run started now stop at its post n (0: at none).
func (b *stopBox) from(n int, late bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.posts, b.stop, b.late = 0, n, late
}

func (b *stopBox) stopped() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.stop > 0 && b.posts >= b.stop
}

// anaIn is an organisation whose person ana joined with two machines, an
// admin of both when role is, and its relay; served again by the caller's
// posts through the stopBox.
func anaIn(t *testing.T, role string) (*harness, *stopBox) {
	t.Helper()
	h, relay, _, _ := approveSetup(t)
	idp := idptest.New(ana)
	t.Cleanup(idp.Close)
	idp.Now = func() time.Time { return h.clock() }
	h.ok("sso", "add", "--id", "idp", "--issuer", idp.URL, "--client-id", "nfltr-cli", "--groups", "web")
	box := &stopBox{approveRelay: relay}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	_, invite, _ := h.people("invite", ana)
	d := h.device(t)
	if code, out, errs := join(d, invite, "--invite-file", "-"); code != 0 {
		t.Fatalf("join: %d %q %s", code, out, errs)
	}
	code, _ := scopedCode(t, d, CodeAsk{Name: "ana-2", Groups: "web", May: orglog.Powers()}, h.clock())
	if _, out, err := joinCLI(t, h, code, "ana-2", ""); err != nil {
		t.Fatalf("join ana-2: %v\n%s", err, out)
	}
	if role == orgpki.RoleAdmin {
		h.set(t, orgpki.RoleAdmin)
	}
	h.keys.onePerOpen = true // the file root's: one approval, one signature
	return h, box
}

func (h *harness) set(t *testing.T, role string) {
	t.Helper()
	if code, out, errs := h.people("set", ana, role); code != 0 {
		t.Fatalf("set %s: %d %q %s", role, code, out, errs)
	}
}

// admins are ana's machines with an admin key in the issuer's member log.
func (h *harness) admins(t *testing.T) []string {
	t.Helper()
	var ms []string
	for _, a := range h.memberState(t).Admins {
		if a.Person == ana {
			ms = append(ms, a.Machine)
		}
	}
	slices.Sort(ms)
	return ms
}

// role is ana's on the issuer's roster, "gone" once removed.
func (h *harness) role(t *testing.T) string {
	t.Helper()
	v, err := readRoot(h.env)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range rosterOf(v.entries, h.clock()).People {
		if p.Email == ana && p.Removed {
			return "gone"
		} else if p.Email == ana {
			return p.Role
		}
	}
	return ""
}

// holds fails unless both places hold what act w asks: the roster and the
// member log (RoleChange.tla DoneMeansBoth), each change once.
func (h *harness) holds(t *testing.T, w dashAsk) {
	t.Helper()
	st := h.memberState(t)
	want, keys := w.Role, 0
	switch {
	case w.Act == orgpki.PeopleRemove:
		want = "gone"
		if _, held := st.Persons[ana]; held || !st.RemovedPersons[ana] {
			t.Fatal("the member log still holds ana")
		}
	case w.Role == orgpki.RoleAdmin:
		keys = 2
	}
	if got := h.role(t); got != want {
		t.Fatalf("ana on the roster: %q, want %q", got, want)
	}
	if got := h.admins(t); len(got) != keys {
		t.Fatalf("ana's admin keys in the member log: %v, want %d", got, keys)
	}
	seen := map[string]int{}
	for _, line := range h.memberLines(t) {
		if e, err := orglog.Parse(line); err == nil && (e.Op == orglog.OpDelegate || e.Op == orglog.OpUndelegate || e.Op == orglog.OpPersonRemove) {
			if k := e.Op + string(e.Body); seen[k] > 0 {
				t.Fatalf("%s written twice", k)
			} else {
				seen[k]++
			}
		}
	}
}

// A role change or a removal of an admin approved from the dashboard ends
// in the member log as nfltr people set and remove do, under one approval,
// and only then is reported done.
func TestRequestReachesTheMemberLog(t *testing.T) {
	t.Parallel()
	for _, w := range []dashAsk{
		{Act: "role", Role: "member"}, {Act: "role", Role: "admin"}, {Act: "remove"},
	} {
		t.Run(w.Act+w.Role, func(t *testing.T) {
			t.Parallel()
			was := orgpki.RoleAdmin
			if w.Role == was {
				was = orgpki.RoleMember
			}
			h, box := anaIn(t, was)
			w.ID, w.Email = "r-1", ana
			h.ask(box.approveRelay, w)
			asked := len(h.keys.summaries)
			h.accessOK("approve", "r-1")
			h.holds(t, w)
			if n := len(h.keys.summaries) - asked; n != 1 {
				t.Fatalf("the root was asked %d times", n)
			}
			if got := box.reported(); len(got) != 1 || got[0] != "r-1 done" {
				t.Fatalf("reported %q", got)
			}
		})
	}
}

// A run that stops at any of its posts, before the issuer took it or after,
// is never reported done; the next run of the same act, asked from the
// dashboard again or typed, finishes it, and nothing is written twice
// (RoleChange.tla RetryFinishes).
func TestStoppedPersonActIsFinishedByTheNextRun(t *testing.T) {
	t.Parallel()
	for _, w := range []dashAsk{
		{Act: "role", Role: "member"}, {Act: "role", Role: "admin"}, {Act: "remove"},
	} {
		posts := 3 // two keys and the issuer's act
		if w.Act == "remove" {
			posts = 4 // and the person's own removal
		}
		for stop := 1; stop <= posts+1; stop++ {
			for _, late := range []bool{false, true} {
				for _, typed := range []bool{false, true} {
					if stop > posts && (late || typed) {
						continue
					}
					t.Run(fmt.Sprintf("%s%s/stop=%d,late=%v,typed=%v", w.Act, w.Role, stop, late, typed), func(t *testing.T) {
						t.Parallel()
						w := w // each run asks under ids of its own
						was := orgpki.RoleAdmin
						if w.Role == was {
							was = orgpki.RoleMember
						}
						h, box := anaIn(t, was)
						w.ID, w.Email = "r-1", ana
						h.ask(box.approveRelay, w)
						box.from(stop, late)
						code, _, errs := h.access("approve", "r-1")
						if stop > posts {
							if code != 0 || box.stopped() {
								t.Fatalf("a run of more than %d posts: %d %s", posts, code, errs)
							}
							return
						}
						if got := box.reported(); code != 1 || !box.stopped() || len(got) != 1 || !strings.HasPrefix(got[0], "r-1 failed ") {
							t.Fatalf("stopped at post %d: exit %d, reported %q: %s", stop, code, got, errs)
						}
						box.from(0, false)
						if typed {
							args := []string{"remove", ana}
							if w.Act == "role" {
								args = []string{"set", ana, w.Role}
							}
							code, _, errs = h.people(args...)
							whole := stop == posts && late
							if code != 0 && !(whole && w.Act == "role" && strings.Contains(errs, "already")) {
								t.Fatalf("%v after it: %d %s", args, code, errs)
							}
						} else {
							w.ID, w.At = "r-2", time.Time{}
							h.ask(box.approveRelay, w)
							// The roster holds it already: the request does not fit any
							// more, and names the command that does the rest.
							args := []string{"remove", ana}
							if w.Act == "role" {
								args = []string{"set", ana, w.Role}
							}
							code, _, errs = h.access("approve", "r-2")
							if got := box.reported(); len(got) != 2 || code == 0 && got[1] != "r-2 done" || code != 0 && !strings.Contains(got[1], "nfltr people "+strings.Join(args, " ")+" finishes") {
								t.Fatalf("approve %d, reported %q: %s", code, got, errs)
							}
							if code != 0 {
								if code, _, errs = h.people(args...); code != 0 && !strings.Contains(errs, "already") {
									t.Fatalf("%v after it: %d %s", args, code, errs)
								}
							}
						}
						h.holds(t, w)
					})
				}
			}
		}
	}
}

// rosterOnly gives ana role on the issuer's roster and leaves the member
// log as it is: what an approval from the dashboard did before.
func (h *harness) rosterOnly(t *testing.T, role string) {
	t.Helper()
	b := h.opened(t)
	if _, _, err := b.send(orgpki.PeopleAct{Act: orgpki.PeopleRole, Person: ana, Role: role}); err != nil {
		t.Fatal(err)
	}
}

// opened is a person act's run on the root's machine, the root open.
func (h *harness) opened(t *testing.T) *people {
	t.Helper()
	v, err := readRoot(h.env)
	if err != nil {
		t.Fatal(err)
	}
	b, err := openPeople(h.env, v)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.read(0); err != nil {
		t.Fatal(err)
	}
	b.root = h.keys.keys[v.pins.RootLabel]
	return b
}

// A member who still holds admin keys, or an admin with none, is named by
// nfltr org status with the command that ends it; that command says what it
// did, also when the roster held the role already, and the status is clean
// after it.
func TestStatusNamesARoleAndKeyThatDisagree(t *testing.T) {
	t.Parallel()
	h, _ := anaIn(t, orgpki.RoleAdmin)
	h.rosterOnly(t, orgpki.RoleMember)
	want := "ana@example.com is a member, and ana-2, nfltr-1 still holds an admin key in the member log: on the root's machine run nfltr people set ana@example.com member to take it away"
	if code, _, errs := h.run("", "status"); code != 1 || !strings.Contains(errs, want) {
		t.Fatalf("status with a leftover key: %d %s", code, errs)
	}
	if code, out, errs := h.people("set", ana, "member"); code != 0 || !strings.Contains(out, "is member already, and still held an admin key in the member log: it is taken away now (2)") {
		t.Fatalf("set member: %d %q %s", code, out, errs)
	}
	h.holds(t, dashAsk{Act: "role", Role: "member"})
	if _, _, errs := h.run("", "status"); strings.Contains(errs, ana) {
		t.Fatalf("status after it: %s", errs)
	}
	if code, _, errs := h.people("set", ana, "member"); code != 1 || !strings.Contains(errs, "is member already") {
		t.Fatalf("set member with nothing left: %d %s", code, errs)
	}
}

func TestStatusNamesAnAdminWithNoKey(t *testing.T) {
	t.Parallel()
	h, _ := anaIn(t, orgpki.RoleMember)
	h.rosterOnly(t, orgpki.RoleAdmin)
	want := "ana@example.com is an admin, and no machine of theirs holds an admin key in the member log, so they can remove no one: on the root's machine run nfltr people set ana@example.com admin"
	if _, _, errs := h.run("", "status"); !strings.Contains(errs, "Warning: "+want) {
		t.Fatalf("status: %s", errs)
	}
	if code, out, errs := h.people("set", ana, "admin"); code != 0 || !strings.Contains(out, "is admin already, and a machine of theirs held no admin key") {
		t.Fatalf("set admin: %d %q %s", code, out, errs)
	}
	h.holds(t, dashAsk{Act: "role", Role: "admin"})
}

// Each kind of disagreement and what status says of it; a person whose
// role and keys agree, and the owner, are not named.
func TestRoleGaps(t *testing.T) {
	t.Parallel()
	all := orglog.Powers()
	m := func(k, p string, may []string) orglog.Machine {
		return orglog.Machine{Key: k, Machine: k, Person: p, May: may}
	}
	st := &orglog.State{
		Persons:     map[string]orglog.Person{"gone": {}, "ok": {}, "spent": {}, "ci": {}, "owner": {}},
		Machines:    map[string]orglog.Machine{"k-ok": m("k-ok", "ok", all), "k-spent": m("k-spent", "spent", all), "k-ci": m("k-ci", "ci", nil), "k-gone": m("k-gone", "gone", all)},
		Admins:      map[string]orglog.Admin{"k-ok": {Key: "k-ok", Person: "ok", Machine: "k-ok"}, "k-own": {Key: "k-own", Person: "owner", Machine: "k-own"}},
		Undelegated: map[string]bool{"k-spent": true},
	}
	ps := []orgpki.Person{{Email: "gone", Role: "member", Removed: true}, {Email: "past", Role: "admin", Removed: true}, {Email: "ok", Role: "admin"}, {Email: "spent", Role: "admin"}, {Email: "ci", Role: "admin"}}
	problems, warnings := roleGaps(ps, st)
	if len(problems) != 1 || !strings.Contains(problems[0], "nfltr people remove gone") {
		t.Fatalf("problems %q", problems)
	}
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "spent is an admin") || !strings.Contains(warnings[0], "nfltr machines add k-spent-2") {
		t.Fatalf("warnings %q", warnings)
	}
}

// The member log gives a key no second admin key, so a promotion no machine
// of the person can hold is refused before the root is asked, and says what
// to do.
func TestPromotionNoMachineCanHoldIsRefusedFirst(t *testing.T) {
	t.Parallel()
	h, box := anaIn(t, orgpki.RoleAdmin)
	h.set(t, orgpki.RoleMember)
	asked := len(h.keys.summaries)
	h.ask(box.approveRelay, dashAsk{ID: "r-1", Act: "role", Email: ana, Role: "admin"})
	code, _, errs := h.access("approve", "r-1")
	if code != 1 || !strings.Contains(errs, "nothing was signed") || !strings.Contains(errs, "nfltr machines add ana-2-2") || !strings.Contains(errs, "then run nfltr people set ana@example.com admin here") {
		t.Fatalf("approve: %d %s", code, errs)
	}
	if len(h.keys.summaries) != asked || h.role(t) != orgpki.RoleMember {
		t.Fatal("the refused promotion asked the root or changed the roster")
	}
}

// oldLog is a relay whose copy of the member log is an older one for its
// next reads (left), or none at all (gone).
type oldLog struct {
	*approveRelay
	mu   sync.Mutex
	old  []mailboxmsg.Envelope
	left int
	gone bool
}

func (r *oldLog) Pull(ctx context.Context, box string, after uint64, n int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if strings.HasSuffix(box, ".log") {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.gone {
			return nil, "owner", nil
		}
		if r.left > 0 {
			r.left--
			return r.old, "owner", nil
		}
	}
	return r.approveRelay.Pull(ctx, box, after, n, wait)
}

// issuerMoved is an organisation whose root's machine is root and whose issuer
// moved to far, which serves it; ana joined it, a member.
func issuerMoved(t *testing.T) (root, far *harness, relay *oldLog, logBox string) {
	t.Helper()
	root, far = newHarness(t), newHarness(t)
	relay = &oldLog{approveRelay: &approveRelay{moveRelay: &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}}}
	for _, h := range []*harness{root, far} {
		h.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	}
	idp := idptest.New(ana)
	t.Cleanup(idp.Close)
	idp.Now = func() time.Time { return root.clock() }
	fp := root.initRoot("--groups", "web", "--recovery-out", root.tmp+"/rec.key")
	root.ok("sso", "add", "--id", "idp", "--issuer", idp.URL, "--client-id", "nfltr-cli", "--groups", "web")
	_, out, _ := far.run("", "move", "receive", "--root", fp, "--wait", "10ms")
	root.ok("move", "send", "--to", strings.Fields(out)[2])
	far.ok("move", "receive", "--root", fp)
	serveIssuer(t, far, relay, far.env.dir)
	v, err := readRoot(root.env)
	if err != nil || !v.moved {
		t.Fatalf("the root's machine: moved %v, %v", v.moved, err)
	}
	logBox = orgpki.MemberLogMailbox(v.pins.OrgID)
	waitFor(t, "the moved issuer serves", func() bool {
		st, _ := relay.OrgStatus(t.Context(), v.pins.OrgID)
		return st != nil && len(root.published(t, relay, logBox)) > 0
	})
	code, invite, errs := root.people("invite", ana)
	if code != 0 {
		t.Fatalf("invite: %s", errs)
	}
	if code, out, errs := join(root.device(t), invite, "--invite-file", "-"); code != 0 {
		t.Fatalf("join: %d %q %s", code, out, errs)
	}
	return root, far, relay, logBox
}

func (h *harness) published(t *testing.T, r *oldLog, box string) []mailboxmsg.Envelope {
	t.Helper()
	envs, _, err := r.approveRelay.Pull(t.Context(), box, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return envs
}

// With the issuer on another machine the root reads the member log from the
// relay: a copy from before the promotion shows no key to take, and the
// demotion says done only once a newer one showed it and it was taken
// (RoleChange.tla any-copy). A second change of the roster works there too.
func TestDemotionWaitsForTheIssuersLog(t *testing.T) {
	t.Parallel()
	root, far, relay, logBox := issuerMoved(t)
	old := root.published(t, relay, logBox)
	waitFor(t, "the promotion", func() bool { code, _, _ := root.people("set", ana, "admin"); return code == 0 })
	if got := far.admins(t); len(got) != 1 {
		t.Fatalf("ana's admin keys: %v", got)
	}
	relay.mu.Lock()
	relay.old, relay.left = old, 2
	relay.mu.Unlock()
	waitFor(t, "the demotion", func() bool { code, _, _ := root.people("set", ana, "member"); return code == 0 })
	if got := far.admins(t); len(got) != 0 || far.role(t) != orgpki.RoleMember {
		t.Fatalf("done, and ana's admin keys are %v, their role %s", got, far.role(t))
	}
}

// The issuer's log on the root's machine ends at the move: a person who
// joined since, or holds an invite made since, is removed there as before,
// and one who was never in is still refused by name.
func TestRemovalOfAPersonWhoJoinedAfterTheMove(t *testing.T) {
	t.Parallel()
	root, far, _, _ := issuerMoved(t)
	remove := func(person string) (int, string) {
		code, out, errs := root.people("remove", person)
		return code, out + errs
	}
	if code, said := remove("anna@example.com"); code != 1 || !strings.Contains(said, "anna@example.com is not in the organisation: nfltr people list") {
		t.Fatalf("a stranger: %d %s", code, said)
	}
	if code, _, errs := root.people("invite", "lee@example.com"); code != 0 {
		t.Fatalf("invite: %s", errs)
	}
	if code, said := remove("lee@example.com"); code != 0 || !strings.Contains(said, "removed lee@example.com's open invite") {
		t.Fatalf("an invited person: %d %s", code, said)
	}
	if code, said := remove(ana); code != 0 || !strings.Contains(said, "removed "+ana) {
		t.Fatalf("a member: %d %s", code, said)
	}
	if st := far.memberState(t); !st.RemovedPersons[ana] || st.RemovedPersons["anna@example.com"] || far.role(t) != "gone" {
		t.Fatalf("the member log removed %v, ana's role is %s", st.RemovedPersons, far.role(t))
	}
	if code, said := remove(ana); code != 1 || !strings.Contains(said, "removed already") {
		t.Fatalf("a removed member: %d %s", code, said)
	}
}

// A dashboard request to remove an address that was never in is refused as
// nfltr people remove refuses it: before the root is asked, and by name in
// the result the dashboard shows.
func TestRequestToRemoveAStrangerIsRefused(t *testing.T) {
	t.Parallel()
	h, box := anaIn(t, orgpki.RoleMember)
	asked := len(h.keys.summaries)
	h.ask(box.approveRelay, dashAsk{ID: "r-1", Act: "remove", Email: "anna@example.com"})
	code, _, errs := h.access("approve", "r-1")
	got := box.reported()
	if code != 1 || !strings.Contains(errs, "nothing was signed") || len(got) != 1 || !strings.HasPrefix(got[0], "r-1 failed ") || !strings.Contains(got[0], "anna@example.com is not in the organisation") {
		t.Fatalf("approve: %d %s, reported %q", code, errs, got)
	}
	if n := len(h.keys.summaries) - asked; n != 0 || h.memberState(t).RemovedPersons["anna@example.com"] || len(readPending(h.env)) != 0 {
		t.Fatalf("the root was asked %d times; pending %v", n, readPending(h.env))
	}
}

// Where the member log cannot be read, nothing is asked of the root and
// nothing changes; the result says what to run.
func TestPersonActWithNoLogChangesNothing(t *testing.T) {
	t.Parallel()
	root, far, relay, _ := issuerMoved(t)
	relay.mu.Lock()
	relay.gone = true
	relay.mu.Unlock()
	asked := len(root.keys.summaries)
	for id, w := range map[string]dashAsk{
		"role":   {ID: "r-1", Act: "role", Role: "admin"},
		"remove": {ID: "r-2", Act: "remove"},
		"invite": {ID: "r-3", Act: "invite", Role: "admin", Email: "lee@example.com"},
	} {
		if w.Email == "" {
			w.Email = ana
		}
		root.ask(relay.approveRelay, w)
		code, _, errs := root.access("approve", w.ID)
		if code != 1 || !strings.Contains(errs, "start its issuer (nfltr up on the machine that holds it), then ask again from the dashboard; nothing was signed") {
			t.Fatalf("%s: %d %s", id, code, errs)
		}
	}
	for typed, w := range map[string][]string{
		"nfltr people set ana@example.com admin here": {"set", ana, "admin"},
		"nfltr people remove ana@example.com here":    {"remove", ana},
	} {
		if code, _, errs := root.people(w...); code != 1 || !strings.Contains(errs, "start its issuer (nfltr up on the machine that holds it); nothing was signed; then run "+typed) {
			t.Fatalf("%v: %d %s", w, code, errs)
		}
	}
	if len(root.keys.summaries) != asked || far.role(t) != orgpki.RoleMember {
		t.Fatal("a refused act asked the root or changed the roster")
	}
}

// A root the member log no longer names signs nothing into it: refused
// before it is asked.
func TestPersonActByAnOldRootIsRefused(t *testing.T) {
	t.Parallel()
	h, _ := anaIn(t, orgpki.RoleMember)
	b := h.opened(t)
	h.keys.onePerOpen = false
	h.ok("rotate", "--recovery-key-file", h.tmp+"/rec.key")
	if err := b.read(0); err == nil || !strings.Contains(err.Error(), "it was rotated") {
		t.Fatalf("the old root reads the log: %v", err)
	}
}

// A removal in a hosted organisation that stopped after the member log's
// entry and before the relay's stamp is finished by the next run: it
// succeeds only with the stamp.
func TestStoppedHostedRemovalAsksForTheStamp(t *testing.T) {
	//serial: removeSetup sets the stamp's waits
	h, b := removeSetup(t, []byte(`{}`))
	if _, err := beginRemoval(h.env, ana); err != nil {
		t.Fatal(err)
	}
	e := h.env
	e.stdout, e.stderr = io.Discard, io.Discard
	if _, err := ownerAct(e, orgpki.PeopleAct{Act: orgpki.PeopleRemove, Person: ana}, question{}); err != nil {
		t.Fatal(err)
	}
	b.refuse = true
	if code, _, errs := h.people("remove", ana); code != 1 || !strings.Contains(errs, "NOT YET IN EFFECT") {
		t.Fatalf("finished with no stamp: %d %s", code, errs)
	}
	b.refuse = false
	if code, out, errs := h.people("remove", ana); code != 0 || !strings.Contains(out, "in effect:") {
		t.Fatalf("the next run: %d %q %s", code, out, errs)
	}
	if len(readPending(h.env)) != 0 {
		t.Fatal("the removal is still kept as pending")
	}
}

// An admin's own machine finishes a removal the issuer took and the member
// log did not.
func TestAdminsMachineFinishesARemoval(t *testing.T) {
	t.Parallel()
	h, relay, _, _ := approveSetup(t)
	idp := idptest.New(ana)
	t.Cleanup(idp.Close)
	idp.Now = func() time.Time { return h.clock() }
	h.ok("sso", "add", "--id", "idp", "--issuer", idp.URL, "--client-id", "nfltr-cli", "--groups", "web")
	box := &stopBox{approveRelay: relay}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	var devs []env
	for _, who := range []string{ana, "bob@example.com"} {
		idp.Email = who
		_, invite, _ := h.people("invite", who)
		d := h.device(t)
		if code, _, errs := join(d, invite, "--invite-file", "-"); code != 0 {
			t.Fatalf("join: %d %s", code, errs)
		}
		devs = append(devs, d)
	}
	h.set(t, orgpki.RoleAdmin)
	box.from(2, false)
	if code, _, errs := peopleOn(devs[0], "remove", "bob@example.com"); code != 1 || !strings.Contains(errs, "run nfltr people remove bob@example.com again to finish it") {
		t.Fatalf("a removal that stopped: %d %s", code, errs)
	}
	box.from(0, false)
	if code, out, errs := peopleOn(devs[0], "remove", "bob@example.com"); code != 0 || !strings.Contains(out, "finished now") || !strings.Contains(out, "organisation certificate revoked") {
		t.Fatalf("the next run: %d %q %s", code, out, errs)
	}
	if !h.memberState(t).RemovedPersons["bob@example.com"] {
		t.Fatal("the member log still holds bob")
	}
}

// An invite the member log did not take says how to make it again, and
// that works.
func TestStoppedInviteIsMadeAgain(t *testing.T) {
	t.Parallel()
	h, box := anaIn(t, orgpki.RoleMember)
	box.from(2, false)
	if code, _, errs := h.people("invite", "lee@example.com"); code != 1 || !strings.Contains(errs, "run nfltr people remove lee@example.com, then invite them again") {
		t.Fatalf("an invite that stopped: %d %s", code, errs)
	}
	box.from(0, false)
	for _, args := range [][]string{{"remove", "lee@example.com"}, {"invite", "lee@example.com"}} {
		if code, _, errs := h.people(args...); code != 0 {
			t.Fatalf("%v: %d %s", args, code, errs)
		}
	}
}

// A person asked to be removed from the dashboard who never joined has
// their invite voided, as nfltr people remove does: they can be invited
// again.
func TestRequestRemovesAnInvitedPerson(t *testing.T) {
	t.Parallel()
	h, box := anaIn(t, orgpki.RoleMember)
	h.people("invite", "lee@example.com")
	h.ask(box.approveRelay, dashAsk{ID: "r-1", Act: "remove", Email: "lee@example.com"})
	if out := h.accessOK("approve", "r-1"); !strings.Contains(out, "removed lee@example.com's open invite") {
		t.Fatalf("approve: %q", out)
	}
	if code, _, errs := h.people("invite", "lee@example.com"); code != 0 {
		t.Fatalf("invited again: %d %s", code, errs)
	}
}

// A demotion that stops after its first change leaves the person less, never
// more: the admin keys go before the role.
func TestDemotionTakesTheKeyFirst(t *testing.T) {
	t.Parallel()
	h, box := anaIn(t, orgpki.RoleAdmin)
	box.from(2, false)
	if code, _, errs := h.people("set", ana, "member"); code != 1 || !strings.Contains(errs, "stopped half way") || !strings.Contains(errs, "run nfltr people set ana@example.com member here to finish it") {
		t.Fatalf("a demotion that stopped: %d %s", code, errs)
	}
	if got := h.admins(t); len(got) != 1 || h.role(t) != orgpki.RoleAdmin {
		t.Fatalf("after one post: admin keys %v, role %s; want one key gone and the role still admin", got, h.role(t))
	}
}
