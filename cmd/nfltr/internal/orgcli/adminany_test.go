// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// adminElsewhere is an organisation whose owner's machine (an admin of
// the member log, nfltr org init) no longer holds the issuer: the issuer's
// directory is far, served there over the relay box, as after nfltr org
// move or on a VM. serve false: the issuer is off.
func adminElsewhere(t *testing.T, serve bool) (*harness, string) {
	t.Helper()
	return adminElsewhereIn(t, serve, "all")
}

// adminElsewhereIn is adminElsewhere with an organisation of groups (nfltr
// org init --groups, as every organisation made before 2026-11-28 was).
func adminElsewhereIn(t *testing.T, serve bool, groups string) (*harness, string) {
	t.Helper()
	h, _ := fileHarness(t)
	h.setNow(time.Now())
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "home-server", nil }
	h.env.daemon = func(io.Writer) error { return nil }
	t.Chdir(h.tmp)
	h.ok("init", "--groups", groups)
	h.enrol(strings.TrimSpace(h.ok("token", "--name", "web-1", "--group", strings.Split(groups, ",")[0])), "web-1")
	far := filepath.Join(t.TempDir(), "org")
	if err := os.Rename(h.env.dir, far); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.env.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(far, "machine"), filepath.Join(h.env.dir, "machine")); err != nil {
		t.Fatal(err)
	}
	if serve {
		serveIssuer(t, h, box, far)
	}
	return h, far
}

// serveIssuer runs the issuer of dir far over mb until the test ends.
func serveIssuer(t *testing.T, h *harness, mb orgenrol.Mailbox, far string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = orgenrol.Service{Mailbox: mb, Dir: far, Logger: slog.New(slog.DiscardHandler),
			Now: func() time.Time { return h.clock() }, Wait: 20 * time.Millisecond}.Run(t.Context())
	}()
	t.Cleanup(func() { <-done })
}

// nfltr machines add on an admin's machine works wherever the issuer
// runs: the machine signs the code into the member log and the issuer,
// reached through the relay, appends it. Before: "this
// machine holds no organisation", or after a move "the organisation's
// issuer moved to another machine".
func TestMachinesAddOnAnAdminWhereTheIssuerIsNot(t *testing.T) {
	h, far := adminElsewhere(t, true)
	bundle, ok, err := mintLoginBundle(h.env, "web-2", "all", h.clock())
	if err != nil || !ok {
		t.Fatalf("mint on the admin's machine: ok %v, %v", ok, err)
	}
	_, _, tok, err := ParseJoinBundle([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, name, isCode, err := parseCode(tok); !isCode || err != nil || name != "web-2" {
		t.Fatalf("the bundle's token is no code for web-2: %q %v", tok, err)
	}
	s, err := orgissuer.Lock(far)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	ch := iss.MemberLog()
	last, err := orglog.Parse(ch[len(ch)-1])
	if err != nil || last.Op != orglog.OpCode {
		t.Fatalf("the issuer's log does not end in the code: %v %v", last, err)
	}
}

// An organisation whose issuer issues no group all (made with --groups,
// as the owner's was): machines add with no --group makes a code in this
// machine's own groups, which the new machine joins with; a group the
// issuer does not issue is refused when the code is made, the log
// unchanged, naming the command that makes one it takes. Before, the
// default all was signed into the log and the issuer refused the new
// machine's join (found on a Windows laptop 2026-12-13: "groups [all] are outside the
// issuer's policy").
func TestMachinesAddGroupsTheIssuerIssues(t *testing.T) {
	h, far := adminElsewhereIn(t, true, "ops,db")
	bundle, made, ok, err := mintScoped(h.env, CodeAsk{Name: "web-2"}, h.clock())
	if err != nil || !ok {
		t.Fatalf("machines add, no --group: ok %v, %v", ok, err)
	}
	if strings.Join(made.Groups, ",") != "db,ops" {
		t.Fatalf("the code's groups %v, want this machine's (db,ops)", made.Groups)
	}
	_, _, tok, err := ParseJoinBundle([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := redeemCodeAt(h, far, tok, "web-2")
	if err != nil {
		t.Fatalf("the new machine's join: %v", err)
	}
	if gs := slices.Sorted(slices.Values(cert.Subject.OrganizationalUnit)); !slices.Equal(gs, []string{"db", "ops"}) {
		t.Fatalf("the new machine's groups %v, want db,ops", gs)
	}
	if _, _, err := mintLoginBundle(h.env, "web-1", "", h.clock()); err == nil || !strings.Contains(err.Error(), "in the organisation already: a machine joins again under a new name, nfltr machines add web-1-2") {
		t.Fatalf("a code for a member's name: %v", err)
	}
	lines := func() int {
		s, err := orgissuer.Lock(far)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Unlock()
		iss, err := s.Open()
		if err != nil {
			t.Fatal(err)
		}
		return len(iss.MemberLog())
	}
	before := lines()
	for _, g := range []string{"all", "default", "ops,all"} {
		_, ok, err := mintLoginBundle(h.env, "win-laptop", g, h.clock())
		if ok || err == nil || !strings.Contains(err.Error(), "outside the issuer's groups [db ops]") ||
			!strings.Contains(err.Error(), "nfltr machines add win-laptop --group db,ops") || !strings.Contains(err.Error(), "nothing was made") {
			t.Fatalf("--group %s: ok %v, %v", g, ok, err)
		}
	}
	if n := lines(); n != before {
		t.Fatalf("a refused code changed the log: %d lines, were %d", n, before)
	}
}

// With the issuer off, the command says it is unreachable, never that it
// moved.
func TestMachinesAddIssuerUnreachable(t *testing.T) {
	h, _ := adminElsewhere(t, false)
	h.env.issuerWait = 50 * time.Millisecond
	_, _, err := mintLoginBundle(h.env, "web-2", "all", h.clock())
	if err == nil || !strings.Contains(err.Error(), "the organisation's issuer is unreachable") {
		t.Fatalf("issuer off: %v", err)
	}
	for _, w := range []string{"moved", "fenced", "receive key"} {
		if strings.Contains(err.Error(), w) {
			t.Fatalf("issuer off names %q: %v", w, err)
		}
	}
}

// nfltr machines revoke on an admin's machine ends the machine wherever
// the issuer runs: the log's removal, which the issuer appends and
// revokes the certificate by.
func TestMachinesRevokeOnAnAdminWhereTheIssuerIsNot(t *testing.T) {
	h, far := adminElsewhere(t, true)
	// the revoke reads the log the issuer publishes: wait for its copy with web-1
	m, err := orgmachine.Open(filepath.Join(h.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := m.Root()
	if err != nil {
		t.Fatal(err)
	}
	box, _ := h.env.mailbox()
	waitFor(t, "the issuer publishes web-1", func() bool {
		l, err := orgenrol.ReadLog(t.Context(), box, m.OrgID(), root.PublicKey, 0)
		return err == nil && l != nil && hasMachine(l.State(), "web-1")
	})
	revoked, held, err := revokeMachine(h.env, "", "web-1", h.clock())
	if err != nil || !held || revoked != "web-1" {
		t.Fatalf("revoke: %q %v %v", revoked, held, err)
	}
	s, err := orgissuer.Lock(far)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	if hasMachine(iss.MemberLogState(), "web-1") {
		t.Fatal("web-1 is still in the member log")
	}
	lines, err := s.Lines()
	if err != nil {
		t.Fatal(err)
	}
	entries, _, err := orgpki.VerifyLog(lines)
	if err != nil || !slices.ContainsFunc(entries, func(en orgpki.Entry) bool { return en.Act == orgpki.ActRevoked && en.Name == "web-1" }) {
		t.Fatalf("web-1's certificate is not revoked: %v", err)
	}
}

// nfltr people set EMAIL admin delegates each of the person's machines in
// the member log, and member undelegates them, so a machine signs as an
// admin exactly while its person is one (before, the role
// changed at the issuer only and no admin's machine could sign).
func TestRoleFollowsInTheLog(t *testing.T) {
	st := &orglog.State{
		Machines:    map[string]orglog.Machine{"k1": {Key: "k1", Machine: "ana-1", Person: "ana@example.com", Entry: "e1"}, "k2": {Key: "k2", Machine: "ana-2", Person: "ana@example.com"}, "k3": {Key: "k3", Machine: "bo-1", Person: "bo@example.com"}, "k4": {Key: "k4", Machine: "ana-3", Person: "ana@example.com"}},
		Admins:      map[string]orglog.Admin{"k2": {Key: "k2", Person: "ana@example.com"}},
		Undelegated: map[string]bool{"k4": true},
	}
	added := map[string]string{"e1": "spki-1"}
	got := roleOps(st, added, "ana@example.com", orgpki.RoleAdmin)
	if len(got) != 1 || got[0].op != orglog.OpDelegate || got[0].body != (orglog.Delegate{Key: "spki-1", Person: "ana@example.com", Machine: "ana-1"}) {
		t.Fatalf("admin: %+v", got)
	}
	got = roleOps(st, added, "ana@example.com", orgpki.RoleMember)
	if len(got) != 1 || got[0].op != orglog.OpUndelegate || got[0].body != (orglog.Undelegate{Key: "k2"}) {
		t.Fatalf("member: %+v", got)
	}
}

// waitPublished waits until the member log the issuer publishes holds
// machine name (in) or no longer does.
func waitPublished(t *testing.T, h *harness, name string, in bool) {
	t.Helper()
	m, err := orgmachine.Open(filepath.Join(h.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := m.Root()
	if err != nil {
		t.Fatal(err)
	}
	box, _ := h.env.mailbox()
	waitFor(t, "the issuer publishes "+name, func() bool {
		l, err := orgenrol.ReadLog(t.Context(), box, m.OrgID(), root.PublicKey, 0)
		return err == nil && l != nil && hasMachine(l.State(), name) == in
	})
}

// A machine revoked already, run again where the issuer is not: it says
// so, with the CRL that lists it, as nothing to do (before: "no machine
// in this account; the organisation: ... moved").
func TestMachinesRevokeAlreadyRevoked(t *testing.T) {
	h, _ := adminElsewhere(t, true)
	waitPublished(t, h, "web-1", true)
	if held, err := revokeOrgName(h.env, "web-1", h.clock()); !held || err != nil {
		t.Fatalf("first revoke: %v %v", held, err)
	}
	waitPublished(t, h, "web-1", false)
	held, err := revokeOrgName(h.env, "web-1", h.clock())
	var already AlreadyRevoked
	if !held || !errors.As(err, &already) || !regexp.MustCompile(`^web-1 is already revoked in the organisation \(CRL #[1-9][0-9]*\); nothing to do$`).MatchString(err.Error()) {
		t.Fatalf("again: held %v, %v", held, err)
	}
}

// On the machine the issuer moved away from (its fenced copy here), a
// revoke goes to the issuer where it runs now, through its mailbox, not
// "the organisation's issuer moved to another machine".
func TestMachinesRevokeWhereTheIssuerMovedAway(t *testing.T) {
	h, far := adminElsewhere(t, false)
	if err := os.CopyFS(h.env.dir, os.DirFS(far)); err != nil {
		t.Fatal(err)
	}
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	if err == nil {
		err = iss.Fence("sha256:elsewhere", h.clock())
	}
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	box, _ := h.env.mailbox()
	serveIssuer(t, h, box, far)
	waitPublished(t, h, "web-1", true)
	if held, err := revokeOrgName(h.env, "web-1", h.clock()); !held || err != nil {
		t.Fatalf("revoke: held %v, %v", held, err)
	}
	waitPublished(t, h, "web-1", false)
}

// lostAnswers is a relay that loses every answer of the issuer: who waits
// for one gives up once acted returns, not after a time.
type lostAnswers struct {
	*memBox
	acted func()
}

func (b lostAnswers) Append(ctx context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	if strings.HasSuffix(box, ".answers") {
		return mailboxclient.Appended{}, nil
	}
	return b.memBox.Append(ctx, box, p, o)
}

func (b lostAnswers) Pull(ctx context.Context, box string, after uint64, n int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if strings.HasSuffix(box, ".answers") {
		b.acted()
		return nil, "", orgenrol.ErrNoAnswer
	}
	return b.memBox.Pull(ctx, box, after, n, wait)
}

// The issuer appends the removal and its answer never comes: the revoke
// takes the removal from the log the issuer publishes, not "the
// organisation's issuer is unreachable".
func TestMachinesRevokeAnswerLost(t *testing.T) {
	h, far := adminElsewhere(t, false)
	h.env.issuerWait = time.Hour // nothing here waits for it
	box, _ := h.env.mailbox()
	lost := lostAnswers{box.(*memBox), func() { waitPublished(t, h, "web-1", false) }}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return lost, nil }
	serveIssuer(t, h, lost, far)
	waitPublished(t, h, "web-1", true)
	revoked, held, err := revokeMachine(h.env, "", "web-1", h.clock())
	if err != nil || !held || revoked != "web-1" {
		t.Fatalf("revoke: %q %v %v", revoked, held, err)
	}
}

// A machine the relay calls ana-laptop and the organisation nfltr-1: its
// relay name (or its id there) finds the organisation's name and, from the
// member log, its person. A name that fits two machines is refused with each
// one's id, and a machine with one name, one
// linked to no name of the log, and a relay that lists nothing to this
// machine have no second name.
func TestNamesOfAMachineTheRelayCallsOtherwise(t *testing.T) {
	//serial: adminElsewhere names the config directory with t.Setenv
	h, _ := adminElsewhere(t, true)
	m, err := orgmachine.Open(filepath.Join(h.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	owner := orgpki.OwnerPerson(m.OrgID())
	root, err := m.Root()
	if err != nil {
		t.Fatal(err)
	}
	box, _ := h.env.mailbox()
	waitFor(t, "the issuer publishes web-1", func() bool {
		l, err := orgenrol.ReadLog(t.Context(), box, m.OrgID(), root.PublicKey, 0)
		return err == nil && l != nil && hasMachine(l.State(), "web-1")
	})
	row := func(id, name, org string) personMachine {
		return personMachine{ID: id, Name: name, Person: "the-relay-says@example.com", OrgName: org}
	}
	for name, c := range map[string]struct {
		rows []personMachine
		arg  string
		want TwoNames
		ok   bool
		bad  string
	}{
		"by the relay's name":                     {rows: []personMachine{row("m-1", "ana-laptop", "web-1")}, arg: "ana-laptop", want: TwoNames{ID: "m-1", Relay: "ana-laptop", Org: "web-1", Person: owner}, ok: true},
		"by the relay's id":                       {rows: []personMachine{row("m-1", "ana-laptop", "web-1")}, arg: "m-1", want: TwoNames{ID: "m-1", Relay: "ana-laptop", Org: "web-1", Person: owner}, ok: true},
		"another machine's":                       {rows: []personMachine{row("m-1", "home-server", "web-1")}, arg: "home-server", bad: "m-1: home-server at the relay, web-1 in the organisation: nfltr machines revoke m-1\n  no id at the relay: home-server in the organisation: give the other one another name first (nfltr machines rename m-1 NEW-NAME)"},
		"one name":                                {rows: []personMachine{row("m-1", "web-1", "web-1")}, arg: "web-1"},
		"the organisation's":                      {rows: []personMachine{row("m-1", "ana-laptop", "web-1")}, arg: "web-1", want: TwoNames{ID: "m-1", Relay: "ana-laptop", Org: "web-1", Person: owner, ByOrg: true}, ok: true},
		"the organisation's, and the relay's too": {rows: []personMachine{row("m-1", "ana-laptop", "web-1"), row("m-2", "web-1", "web-1")}, arg: "web-1"},
		"the organisation's, not in the log":      {rows: []personMachine{row("m-1", "ana-laptop", "mallory-1")}, arg: "mallory-1", want: TwoNames{ID: "m-1", Relay: "ana-laptop", Org: "mallory-1", ByOrg: true}},
		"no name of the log":                      {rows: []personMachine{row("m-1", "ana-laptop", "mallory-1")}, arg: "ana-laptop"},
		"two names in the log":                    {rows: []personMachine{row("m-1", "ana-laptop", "web-1"), row("m-1", "ana-laptop", "home-server")}, arg: "ana-laptop", bad: "nfltr machines revoke web-1\n  m-1: ana-laptop at the relay, home-server in the organisation: nfltr machines revoke home-server"},
		"the relay's and the organisation's":      {rows: []personMachine{row("m-1", "ana-laptop", "web-1"), row("m-2", "web-1", "home-server")}, arg: "web-1", bad: "web-1 fits 2 machines; revoke the one you mean:\n  m-1: ana-laptop at the relay, web-1 in the organisation: nfltr machines revoke m-1\n  m-2: web-1 at the relay, home-server in the organisation: nfltr machines revoke m-2"},
		"by an id, whose name fits another":       {rows: []personMachine{row("m-1", "ana-laptop", "web-1"), row("m-2", "web-1", "home-server")}, arg: "m-1", want: TwoNames{ID: "m-1", Relay: "ana-laptop", Org: "web-1", Person: owner}, ok: true},
		"nothing listed":                          {arg: "ana-laptop"},
	} {
		t.Run(name, func(t *testing.T) {
			e := h.env
			e.relay = func() (relayAPI, error) { return &fakeRelay{machines: c.rows}, nil }
			got, ok, err := namesOf(e, c.arg)
			if c.bad != "" {
				if err == nil || !strings.Contains(err.Error(), c.bad) {
					t.Fatalf("%v, want %q", err, c.bad)
				}
				return
			}
			if err != nil || ok != c.ok || got != c.want {
				t.Fatalf("%+v %v %v, want %+v %v", got, ok, err, c.want, c.ok)
			}
		})
	}
	e := h.env
	hostile := []personMachine{row("m-1", "ana\r\x1b[2K\nnfltr:\u202e", "web-1")}
	e.relay = func() (relayAPI, error) { return &fakeRelay{machines: hostile}, nil }
	for _, arg := range []string{"m-1", "web-1"} { // the question, and the line that names both
		if got, ok, err := namesOf(e, arg); !ok || err != nil || rawTerminal(got.Relay) {
			t.Errorf("by %s, the relay's name for web-1 is %q %v %v", arg, got.Relay, ok, err)
		}
	}
	e.relay = func() (relayAPI, error) { return refusingRelay{http.StatusForbidden}, nil }
	if _, ok, err := namesOf(e, "ana-laptop"); ok || err != nil {
		t.Fatalf("a relay that lists nothing to this machine: %v %v", ok, err)
	}
	e.relay = func() (relayAPI, error) { return refusingRelay{http.StatusBadGateway}, nil }
	if _, _, err := namesOf(e, "ana-laptop"); err == nil {
		t.Fatal("a relay that could not say: no error")
	}
}

// refusingRelay answers every call with its status.
type refusingRelay struct{ status int }

func (refusingRelay) RelayName() (string, error) { return "relay.example.com", nil }

func (r refusingRelay) Do(string, string, any, any) error {
	return fleetapi.NewStatusError(r.status, errors.New("no"))
}

// A code with no groups named has group all only from a machine that may hand
// it on: an admin's, or a member's that is in it. Another member's has the
// groups of its maker's machine that the issuer issues.
func TestCodeGroupsAMemberHandsOn(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		issuing, mine []string
		admin         bool
		want          string
	}{
		{[]string{"all", "dev"}, []string{"dev"}, false, "dev"},
		{[]string{"all", "dev"}, []string{"ops", "dev"}, false, "dev"},
		{nil, []string{"ops", "dev"}, false, "dev,ops"},
		{[]string{"all", "dev"}, []string{"all", "dev"}, false, "all"},
		{[]string{"all", "dev"}, []string{"dev"}, true, "all"},
	} {
		if got, err := codeGroups("box", nil, c.issuing, c.mine, c.admin); err != nil || strings.Join(got, ",") != c.want {
			t.Errorf("issuer %v, machine %v, admin %v: %v, %v, want %s", c.issuing, c.mine, c.admin, got, err, c.want)
		}
	}
}
