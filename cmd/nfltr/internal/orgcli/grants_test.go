// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// joinPerson enrols a member machine of person on its own harness, which
// talks to the root harness h's relay.
func (h *harness) joinPerson(t *testing.T, relay *approveRelay, name, person string) *harness {
	t.Helper()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	var tok string
	if err == nil { // the root's code for the person's machine, the person added first
		tok, err = h.rootCode(iss, name, person, []string{"web"})
	}
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	m := newHarness(t)
	m.setNow(h.clock())
	m.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	tf := filepath.Join(m.tmp, "token")
	if err := os.WriteFile(tf, []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	st := h.ok("status")
	out := m.ok("join", "--root", field(t, st, "root"), "--recovery", field(t, st, "recovery"), "--token-file", tf)
	checkPlainWords(t, "nfltr join", out) // what nfltr join prints after a code
	return m
}

// grantSetup is approveSetup with the issuer's clock running from the
// harness's (each status it signs is newer than the last, as in
// production: a member takes only a newer status).
func grantSetup(t *testing.T) (*harness, *approveRelay) {
	t.Helper()
	return grantSetupIn(t, t.Context())
}

// grantSetupIn is grantSetup with its issuer service running while ctx
// lasts.
func grantSetupIn(t *testing.T, ctx context.Context) (*harness, *approveRelay) {
	t.Helper()
	h, relay, _ := grantSetupDone(t, ctx)
	return h, relay
}

// grantSetupDone is grantSetupIn with a channel closed once its issuer
// service has returned.
func grantSetupDone(t *testing.T, ctx context.Context) (*harness, *approveRelay, <-chan struct{}) {
	t.Helper()
	relay := &approveRelay{moveRelay: &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}}
	h, done := issuerOn(t, ctx, relay, "web")
	// The service puts its status before its CRL, and a join reads both.
	waitFor(t, "the issuer publishes its CRL", relay.holdsCRL)
	return h, relay, done
}

// issuerOn makes an organisation of groups with the machine web-1 in web and runs its
// issuer service on relay while ctx lasts; it returns once the service put
// its status, and the channel is closed once the service has returned.
func issuerOn(t *testing.T, ctx context.Context, relay *approveRelay, groups string) (*harness, <-chan struct{}) {
	t.Helper()
	h := newHarness(t)
	h.setNow(time.Now().UTC().Truncate(time.Second)) // a session picks its grant by the wall clock (orgid Identity.ClientCertificate)
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	h.ok("init", "--groups", groups, "--recovery-out", filepath.Join(h.tmp, "rec.key"))
	h.enrol(strings.TrimSpace(h.ok("token", "--name", "web-1", "--group", "web")), "web-1")
	start, began := h.clock(), time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = orgenrol.Service{Mailbox: relay, Dir: h.env.dir, Logger: slog.New(slog.DiscardHandler),
			Now: func() time.Time { return start.Add(time.Since(began)) }, Wait: 20 * time.Millisecond}.Run(ctx)
	}()
	// joined before TempDir's cleanup removes the issuer's directory: a
	// round still writing there failed it (r97 TestAccessLogShowsAGrantSession)
	t.Cleanup(func() { <-done })
	waitFor(t, "the issuer puts its status", func() bool { _, ok := relay.member(t, "web-1"); return ok })
	return h, done
}

// grantSetup's issuer service has stopped once its test's cleanups ran:
// unjoined, a round still writing in the issuer's directory failed
// TempDir's RemoveAll ("directory not empty", TestAccessLogShowsAGrantSession
// on nfltr 713603c1, 2d638b80 and 5be8930d's CI runs).
func TestGrantSetupStopsItsIssuer(t *testing.T) {
	t.Run("setup", func(t *testing.T) { grantSetup(t) })
	buf := make([]byte, 1<<20)
	if n := runtime.Stack(buf, true); bytes.Contains(buf[:n], []byte("orgenrol.Service.Run(")) {
		t.Fatalf("the issuer service outlived its test:\n%s", buf[:n])
	}
}

var requestID = regexp.MustCompile(`request (r-[A-Za-z0-9_-]+)`)
var grantSerial = regexp.MustCompile(`grant ([0-9a-f]{32})`)

// nfltr access approvers, request, grants, approve, deny and revoke:
// the root
// names alice an approver of web-1/web; bob asks; bob cannot approve; alice
// approves; the grant rides the status to bob's machine, whose sessions to
// web-1/web present it; a replayed approval and an approval after a deny
// are refused; alice's revoke takes it out of the status.
func TestAccessGrantRequestApproveRevoke(t *testing.T) {
	h, relay := grantSetup(t)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	if code, out, errs := h.access("approvers", "web-1/web", "alice@example.com"); code != 0 || !strings.Contains(out, "approved by alice@example.com") {
		t.Fatalf("approvers: %d %q %s", code, out, errs)
	}
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })

	code, out, errs := bob.access("request", "web-1/web", "--for", "4h", "--reason", "INC-1")
	if code != 0 {
		t.Fatalf("request: %d %s", code, errs)
	}
	id := requestID.FindStringSubmatch(out)[1]
	waitFor(t, "the status lists the request", func() bool { _, out, _ := alice.access("grants"); return strings.Contains(out, id) })
	if _, out, _ := alice.access("grants"); !strings.Contains(out, "person:bob@example.com asks for machine:web-1/web for 4h0m0s (INC-1)") || !strings.Contains(out, "; an approver answers with nfltr access approve "+id+" or nfltr access deny "+id+"\n") {
		t.Fatalf("grants on alice's machine: %q, want the request and the commands that answer it", out)
	}
	if code, _, errs := bob.access("approve", "--yes", id); code != 1 || !strings.Contains(errs, "not an approver") {
		t.Fatalf("bob approves his own request: %d %s", code, errs)
	}
	// approve asks on the terminal: no "y" signs nothing, and
	// with no terminal it asks for --yes; the request stays open.
	var asked string
	alice.env.confirm = func(prompt string) (bool, error) { asked = prompt; return false, nil }
	code, _, errs = alice.access("approve", id)
	if code != 1 || !strings.Contains(errs, "nothing was signed") || !strings.Contains(errs, "person:bob@example.com uses machine:web-1/web for 4h0m0s (INC-1)") || !strings.Contains(asked, "Approve? [y/N]") {
		t.Fatalf("approve answered no: %d %s (asked %q)", code, errs, asked)
	}
	alice.env.confirm = nil
	if code, _, errs = alice.access("approve", id); code != 1 || !strings.Contains(errs, "--yes") {
		t.Fatalf("approve with no terminal: %d %s", code, errs)
	}
	if _, out, _ := alice.access("grants"); !strings.Contains(out, "request "+id) {
		t.Fatalf("the request was answered without a yes: %q", out)
	}
	alice.env.confirm = func(string) (bool, error) { return true, nil }
	code, out, errs = alice.access("approve", id)
	alice.env.confirm = nil
	if code != 0 || !strings.Contains(out, "approved: grant ") {
		t.Fatalf("approve: %d %q %s", code, out, errs)
	}
	serial := grantSerial.FindStringSubmatch(out)[1]
	// Done: the copy lists the grant, or still lists the request and the
	// issuer says it answered it (TestAccessApproveAgainBeforeStatusListsIt).
	if code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id); code != 0 || !strings.Contains(out, "approved already") {
		t.Fatalf("approve again: %d %q %s", code, out, errs)
	}
	// Once the copy carries the grant, approve again (its first run
	// interrupted after the issuer took it) says it is done; deny names the
	// revoke that ends it.
	waitFor(t, "alice's status carries the grant", func() bool { _, out, _ := alice.access("grants"); return strings.Contains(out, "grant "+serial) })
	if _, out, _ := alice.access("grants"); !strings.Contains(out, "(request "+id+"); an approver ends it with nfltr access revoke "+serial+"\n") {
		t.Fatalf("grants on alice's machine: %q, want the command that ends the grant", out)
	}
	if code, out, errs := alice.access("approve", "--yes", id); code != 0 || !strings.Contains(out, "request "+id+" is approved already: grant "+serial) {
		t.Fatalf("approve again once approved: %d %q %s", code, out, errs)
	}
	if code, _, errs := alice.access("deny", id); code != 1 || !strings.Contains(errs, "nfltr access revoke "+serial) {
		t.Fatalf("deny once approved: %d %s", code, errs)
	}
	waitFor(t, "bob's machine holds the grant", func() bool { _, out, _ := bob.access("grants"); return strings.Contains(out, "grant "+serial) })
	m, err := orgid.Load(filepath.Join(bob.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.ClientCertificate("web", "machine:web-1")(nil)
	if err != nil || len(c.Certificate) != 3 {
		t.Fatalf("bob's session to web-1/web presents %d certificates (%v), want his, his issuer's and the grant", len(c.Certificate), err)
	}
	if c, _ := m.ClientCertificate("ssh", "machine:web-1")(nil); len(c.Certificate) != 2 {
		t.Errorf("a session to another service presents the grant")
	}

	_, out, _ = bob.access("request", "web-1/web", "--for", "1h")
	denied := requestID.FindStringSubmatch(out)[1]
	waitFor(t, "the status lists the second request", func() bool { _, out, _ := alice.access("grants"); return strings.Contains(out, denied) })
	if code, out, errs := alice.access("deny", denied); code != 0 || !strings.Contains(out, "denied") {
		t.Fatalf("deny: %d %q %s", code, out, errs)
	}
	waitFor(t, "the denied request leaves the status", func() bool { _, out, _ := alice.access("grants"); return !strings.Contains(out, denied) })

	if code, out, errs := alice.access("revoke", serial); code != 0 || !strings.Contains(out, "revoked") || !strings.Contains(out, "request "+id) {
		t.Fatalf("revoke: %d %q %s", code, out, errs)
	}
	// The revoke alice's machine signs names the request, as serving
	// machines key a direct grant (relay client/orgid checkDirect), not the
	// serial the issuer printed (spec/crossgrant revoke-undelivered).
	if revokes, err := os.ReadFile(filepath.Join(alice.env.dir, "machine", orgid.RevokesFile)); err != nil || revokedIDs(t, revokes) != id {
		t.Fatalf("alice's machine keeps a revoke of %q (%v), want request %s", revokedIDs(t, revokes), err, id)
	}
	// revoke again (its first run interrupted after the issuer took it): done.
	if code, out, errs := alice.access("revoke", serial); code != 0 || !strings.Contains(out, serial+" is revoked already") {
		t.Fatalf("revoke again: %d %q %s", code, out, errs)
	}
	waitFor(t, "the revoked grant leaves the status", func() bool { _, out, _ := bob.access("grants"); return !strings.Contains(out, serial) })
	if c, _ := m.ClientCertificate("web", "machine:web-1")(nil); len(c.Certificate) != 2 {
		t.Error("bob's machine still presents a revoked grant")
	}
	for _, args := range [][]string{{"request", "web-1"}, {"request", "nobody/web"}, {"approve"}, {"revoke"}} {
		if code, _, _ := bob.access(args...); code != 2 {
			t.Errorf("%q: exit %d, want a usage refusal", args, code)
		}
	}
}

// approve run again after its first run's answer reached the issuer and
// before the relay's status lists the grant (TestJourney/interrupts on
// nfltr 03be62e6a's make ci: exit 1 "was answered already (granted)", no
// next step): the re-run is done, exit 0. While the status still lists the
// request open it says so and names nfltr access grants; once the status
// lists the grant within --wait it names the grant. deny run again is done
// too; approve of a denied request and deny of an approved one name the
// next command.
func TestAccessApproveAgainBeforeStatusListsIt(t *testing.T) {
	h, relay := grantSetup(t)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	if code, _, errs := h.access("approvers", "web-1/web", "alice@example.com"); code != 0 {
		t.Fatalf("approvers: %d %s", code, errs)
	}
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })
	request := func() string {
		_, out, _ := bob.access("request", "web-1/web", "--for", "1h")
		id := requestID.FindStringSubmatch(out)[1]
		waitFor(t, "the status lists the request", func() bool { _, out, _ := alice.access("grants"); return strings.Contains(out, id) })
		return id
	}
	// alice reads the status as it was at freeze while the issuer goes on
	// putting it: the relay behind on listing the grant.
	stale := &staleStatus{approveRelay: relay}
	alice.env.mailbox = func() (orgenrol.Mailbox, error) { return stale, nil }
	freeze := func() {
		raw, _ := relay.OrgStatus(t.Context(), "")
		stale.mu.Lock()
		stale.held = raw
		stale.mu.Unlock()
	}
	thaw := func() { stale.mu.Lock(); stale.held = nil; stale.mu.Unlock() }

	id := request()
	freeze() // the relay's status lists the request open after the issuer granted it
	code, out, errs := alice.access("approve", "--yes", id)
	if code != 0 || !strings.Contains(out, "approved: grant ") {
		t.Fatalf("approve: %d %q %s", code, out, errs)
	}
	serial := grantSerial.FindStringSubmatch(out)[1]
	if code, out, errs := alice.access("approve", "--yes", "--wait", "1s", id); code != 0 || !strings.Contains(out, "request "+id+" is approved already") || !strings.Contains(out, "nfltr access grants") {
		t.Fatalf("approve again before the status lists the grant: %d %q %s", code, out, errs)
	}
	if code, _, errs := alice.access("deny", "--wait", "1s", id); code != 1 || !strings.Contains(errs, "is approved already") || !strings.Contains(errs, "nfltr access revoke") {
		t.Fatalf("deny once approved, before the status lists the grant: %d %s", code, errs)
	}
	time.AfterFunc(300*time.Millisecond, thaw) // the status lists the grant while the re-run waits
	if code, out, errs := alice.access("approve", "--yes", id); code != 0 || !strings.Contains(out, "request "+id+" is approved already: grant "+serial) {
		t.Fatalf("approve again as the status lists the grant: %d %q %s", code, out, errs)
	}

	denied := request()
	freeze()
	if code, out, errs := alice.access("deny", denied); code != 0 || !strings.Contains(out, "denied") {
		t.Fatalf("deny: %d %q %s", code, out, errs)
	}
	if code, out, errs := alice.access("deny", denied); code != 0 || !strings.Contains(out, "request "+denied+" is denied already") {
		t.Fatalf("deny again: %d %q %s", code, out, errs)
	}
	if code, _, errs := alice.access("approve", "--yes", denied); code != 1 || !strings.Contains(errs, "is denied already") || !strings.Contains(errs, "nfltr access request web-1/web") {
		t.Fatalf("approve once denied: %d %s", code, errs)
	}
	thaw()
}

// approve on the root's machine (its issuer and an approver, as
// TestJourney/interrupts' laptop) of a request the issuer answered its
// requester for and the relay's status does not list yet: the issuer puts
// the status in its next round (orgenrol Service.Run), so for a moment
// the request is in neither the status nor the request box. It is not a
// dashboard wish (nfltr ce92c5ecd's journey: exit 1 "no pending
// wish r-..."): approve waits, bounded, for the status to list it and
// approves it; still not listed, it names the command to run again.
func TestAccessApproveOnTheRootsMachineBeforeStatusListsTheRequest(t *testing.T) {
	h, relay := grantSetup(t)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	if code, _, errs := h.access("approvers", "web-1/web", "alice@example.com"); code != 0 {
		t.Fatalf("approvers: %d %s", code, errs)
	}
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })
	// The root's machine is alice's: the issuer and an approver.
	if err := os.Rename(filepath.Join(alice.env.dir, "machine"), filepath.Join(h.env.dir, "machine")); err != nil {
		t.Fatal(err)
	}
	stale := &staleStatus{approveRelay: relay}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return stale, nil }
	freeze := func() {
		raw, _ := relay.OrgStatus(t.Context(), "")
		stale.mu.Lock()
		stale.held = raw
		stale.mu.Unlock()
	}
	thaw := func() { stale.mu.Lock(); stale.held = nil; stale.mu.Unlock() }
	request := func() string {
		_, out, errs := bob.access("request", "web-1/web", "--for", "1h")
		m := requestID.FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("request: %q %s", out, errs)
		}
		return m[1]
	}

	freeze() // the relay's status from before the request
	id := request()
	time.AfterFunc(300*time.Millisecond, thaw) // the issuer's next round puts it
	if code, out, errs := h.access("approve", "--yes", id); code != 0 || !strings.Contains(out, "request "+id+" approved: grant ") {
		t.Fatalf("approve before the status lists the request: %d %q %s", code, out, errs)
	}

	freeze()
	id = request()
	code, _, errs := h.access("approve", "--yes", "--wait", "1s", id)
	if code != 1 || strings.Contains(errs, "no pending wish") || !strings.Contains(errs, "not in the organisation's status") || !strings.Contains(errs, "nfltr access approve "+id) || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("approve while the status never lists the request: %d %s", code, errs)
	}
	thaw()
	if code, out, errs := h.access("approve", "--yes", id); code != 0 || !strings.Contains(out, "request "+id+" approved: grant ") {
		t.Fatalf("approve run again once the status lists it: %d %q %s", code, out, errs)
	}
}

// staleStatus serves the status held, if any, in place of the relay's.
type staleStatus struct {
	*approveRelay
	mu   sync.Mutex
	held []byte
}

func (s *staleStatus) OrgStatus(ctx context.Context, org string) ([]byte, error) {
	s.mu.Lock()
	held := s.held
	s.mu.Unlock()
	if held != nil {
		return held, nil
	}
	return s.approveRelay.OrgStatus(ctx, org)
}

// confirmOn, approve's question on the terminal: only y or yes approve;
// an empty line, no, anything else or the terminal's end do not.
func TestConfirmOnTerminal(t *testing.T) {
	for in, want := range map[string]bool{"y\n": true, " YES \n": true, "y": true, "\n": false, "n\n": false, "yy\n": false, "": false} {
		var shown bytes.Buffer
		got, _ := confirmOn(struct {
			io.Reader
			io.Writer
		}{strings.NewReader(in), &shown}, "Approve? [y/N] ")
		if got != want || shown.String() != "Approve? [y/N] " {
			t.Errorf("answer %q: %v (prompt %q), want %v", in, got, shown.String(), want)
		}
	}
}

// rootCode is a code the root signs for person's machine name in groups
// (none: the owner's), the person added to the member log first. A
// person's own machine gets every power; a machine filed under the owner
// (a server) gets none, as a code that names none gives.
func (h *harness) rootCode(iss *orgpki.Issuer, name, person string, groups []string) (string, error) {
	h.t.Helper()
	root := h.keys.keys[iss.RootLabel()]
	if person == "" {
		person = ownerPerson(iss.OrgID())
	}
	may := orglog.Powers()
	if person == ownerPerson(iss.OrgID()) {
		may = nil
	}
	if _, ok := iss.MemberLogState().Persons[person]; !ok {
		org, prev, n, err := head(iss.MemberLog())
		if err != nil {
			return "", err
		}
		line, err := orgpki.SignLogEntry(root, org, prev, n, orglog.OpPersonAdd, orglog.PersonAdd{Email: person}, h.clock())
		if err != nil {
			return "", err
		}
		if _, err := iss.AppendLog(line, h.clock()); err != nil {
			return "", err
		}
	}
	line, code, err := codeEntry(root, iss.MemberLog(), orglog.Code{Person: person, Names: []string{name}, Groups: groups, May: may}, h.clock().Add(time.Hour), h.clock())
	if err != nil {
		return "", err
	}
	if _, err := iss.AppendLog(line, h.clock()); err != nil {
		return "", err
	}
	return formatCode(iss.OrgID(), code, name), nil
}

// revokedIDs are the ids the revokes (RevokesFile lines) name, joined by spaces.
func revokedIDs(t *testing.T, revokes []byte) string {
	t.Helper()
	var ids []string
	for _, l := range strings.Split(strings.TrimSpace(string(revokes)), "\n") {
		var sa orgid.SignedAct
		var a orgid.GrantAct
		if json.Unmarshal([]byte(l), &sa) == nil && json.Unmarshal(sa.Body, &a) == nil {
			ids = append(ids, a.ID)
		}
	}
	return strings.Join(ids, " ")
}

// A machine whose organisation certificate the issuer no longer takes
// (revoked, or expired) is told the way back, not only the issuer's
// reason (found by a misuse audit).
func TestRevokedSignerNamesTheWayBack(t *testing.T) {
	h, relay := grantSetup(t)
	h.joinPerson(t, relay, "db-1", "")
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	if err := h.revoke("bob-mac"); err != nil {
		t.Fatal(err)
	}
	code, out, errs := bob.access("request", "db-1/web", "--for", "1h")
	if code != 1 || !strings.Contains(errs, "the signer's certificate is expired, revoked or retired") ||
		!strings.Contains(errs, "; if this machine was revoked or its certificate expired, it joins again: nfltr people invite bob@example.com on the organisation's machine (whoever invited you runs it), then nfltr login --join - here with that invite\n") {
		t.Fatalf("access request from a revoked machine: exit %d, want 1 naming the way back\n%s%s", code, out, errs)
	}
}
