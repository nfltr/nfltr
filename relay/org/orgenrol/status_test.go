// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

func (r copyRelay) PutOrgStatus(_ context.Context, orgID string, msg []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.statuses == nil {
		r.statuses = map[string][]byte{}
	}
	r.statuses[orgID] = slices.Clone(msg)
	return nil
}

// status is the relay's copy of the organisation's status, verified under
// its root as `nfltr org status --relay` reads it (nil: none yet).
func (f *fleet) status(t *testing.T) *orgpki.Status {
	t.Helper()
	f.relay.mu.Lock()
	data := f.relay.statuses[f.org.id]
	f.relay.mu.Unlock()
	if data == nil {
		return nil
	}
	var s orgpki.SignedStatus
	check(t, json.Unmarshal(data, &s))
	st, _, err := orgpki.VerifyStatus(s, f.org.root(t))
	check(t, err)
	return &st
}

// The issuer service puts its signed status on the relay's copy and puts
// it again when it changes: a revoke shows (OrgDash.tla Publish).
func TestServicePutsItsStatus(t *testing.T) {
	f := newFleetWith(t, func(f *fleet) { f.copy = true })
	member := func(st *orgpki.Status) *orgpki.StatusMember {
		if st == nil {
			return nil
		}
		for i := range st.Members {
			if st.Members[i].Name == "web-1" {
				return &st.Members[i]
			}
		}
		return nil
	}
	waitFor := func(what string, ok func(*orgpki.StatusMember) bool) {
		t.Helper()
		deadline := stalltest.NewDeadline(hang)
		for !ok(member(f.status(t))) {
			if deadline.Passed() {
				t.Fatalf("the relay's status copy never showed %s", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitFor("web-1 enrolled", func(m *orgpki.StatusMember) bool { return m != nil && !m.Revoked })
	if _, err := orgissuer.RevokeMachines(f.org.dir, []string{"m-web-1"}, f.clk.Now()); err != nil {
		t.Fatal(err)
	}
	waitFor("web-1 revoked", func(m *orgpki.StatusMember) bool { return m != nil && m.Revoked })
}

// The root's order to revoke a member, posted on the enrol drop box as the
// root's machine does (nfltr org approve), is applied and answered; the
// status shows the member revoked; the same order again revokes nothing
// (OrgDash.tla Apply; orgdash.pv 3).
func TestServiceAppliesTheRootsOrder(t *testing.T) {
	f := newFleetWith(t, func(f *fleet) { f.copy = true })
	var pins orgpki.Pins
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		pins = orgpki.Pins{OrgID: iss.OrgID(), Root: iss.Root(), Issuer: iss.Cert()}
	})
	serial := hex.EncodeToString(f.joined.Cert.SerialNumber.Bytes())
	o, err := orgpki.RevokeOrder(pins, f.org.rootKey, "web-1", serial, f.clk.Now())
	check(t, err)
	if name, err := SendOrder(f.ctx, f.relay, f.org.id, o, hang); err != nil || name != "web-1" {
		t.Fatalf("the order: %q, %v", name, err)
	}
	if name, err := SendOrder(f.ctx, f.relay, f.org.id, o, hang); !errors.Is(err, ErrIssuerRefused) || name != "" {
		t.Fatalf("the same order again: %q, %v, want refused", name, err)
	}
	deadline := stalltest.NewDeadline(hang)
	for st := f.status(t); st == nil || len(st.Members) == 0 || !st.Members[0].Revoked; st = f.status(t) {
		if deadline.Passed() {
			t.Fatal("the status never showed web-1 revoked")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The root's renewal answer (nfltr org approve of a renew wish), posted on
// the enrol drop box, is installed: the issuer's certificate moves on and
// the status shows the new NotAfter; the same answer again is refused, an
// old answer (OrgDash.tla Apply, mutant install-old; InstallRenewal).
func TestServiceInstallsTheRootsRenewal(t *testing.T) {
	f := newFleetWith(t, func(f *fleet) { f.copy = true })
	var pins orgpki.Pins
	var req orgpki.IssuerRenewalRequest
	var was time.Time
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		pins = orgpki.Pins{OrgID: iss.OrgID(), Root: iss.Root(), Issuer: iss.Cert()}
		was = iss.Cert().NotAfter
		var err error
		req, err = iss.RenewalRequest(iss.Groups())
		check(t, err)
	})
	f.clk.Add(time.Hour)
	ans, err := orgpki.SignIssuerRenewal(pins, f.org.rootKey, req, false, f.clk.Now())
	check(t, err)
	until, err := SendRenewal(f.ctx, f.relay, f.org.id, ans, hang)
	if err != nil || !until.After(was) {
		t.Fatalf("the renewal: until %v (was %v), %v", until, was, err)
	}
	if _, err := SendRenewal(f.ctx, f.relay, f.org.id, ans, hang); !errors.Is(err, ErrIssuerRefused) {
		t.Fatalf("the same answer again: %v, want refused", err)
	}
	deadline := stalltest.NewDeadline(hang)
	for st := f.status(t); st == nil || !issuerNotAfter(t, st).Equal(until); st = f.status(t) {
		if deadline.Passed() {
			t.Fatal("the status never showed the renewed issuer")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func issuerNotAfter(t *testing.T, st *orgpki.Status) time.Time {
	t.Helper()
	c, err := x509.ParseCertificate(st.Issuer)
	check(t, err)
	return c.NotAfter
}

func (r copyRelay) OrgStatus(_ context.Context, orgID string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.statuses[orgID]), nil
}

// The root's access policy reaches a kept machine: the issuer takes it
// from the drop box, carries it in the status it puts on the relay's copy
// and pushes a CRL, whose take wakes the keeper's read of the copy
// (the relay server's GroupMirror spec RuleApply, PeerTake). The machine
// then admits a client of group web to pg, as the rule says, and no other
// service.
func TestKeptMachineTakesTheRootsAccessRules(t *testing.T) {
	f := newFleetWith(t, func(f *fleet) { f.copy = true })
	f.holdLog(t)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	keep(t, ctx, f.keeper())
	cur, _ := f.m.Current()
	chain := []*x509.Certificate{cur, issuerOf(t, f.dir)}
	if _, err := f.m.CheckClient(chain, []string{"pg"}, f.clk.Now()); err == nil {
		t.Fatal("admitted with no rule")
	}
	sp, err := orgpki.SignPolicy(f.org.rootKey, orgid.Policy{OrgID: f.org.id, Number: 1,
		Rules: []orgid.Rule{{Who: "group:web", Where: "machine:web-1", Service: "pg"}}})
	check(t, err)
	if _, err := SendPolicy(f.ctx, f.relay, f.org.id, sp, hang); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the rule reaches the machine", func() bool {
		_, err := f.m.CheckClient(chain, []string{"pg"}, f.clk.Now())
		return err == nil
	})
	if _, err := f.m.CheckClient(chain, []string{"ssh"}, f.clk.Now()); err == nil {
		t.Error("a service no rule names admitted")
	}
}

// The root's move order (the relay server's GroupMirror spec Move, Pickup): applied and answered, the
// relay's status copy shows web-1 in db, and its keeper, seeing its
// serial in the CRL, renews at once into db (mutant no-renew-when-moved).
func TestServiceAppliesTheRootsMoveOrder(t *testing.T) {
	f := newFleetWith(t, func(f *fleet) { f.copy = true })
	keep(t, f.ctx, f.keeper())
	var pins orgpki.Pins
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		pins = orgpki.Pins{OrgID: iss.OrgID(), Root: iss.Root(), Issuer: iss.Cert()}
	})
	o, err := orgpki.MoveOrder(pins, f.org.rootKey, "web-1", hex.EncodeToString(f.joined.Cert.SerialNumber.Bytes()), []string{"db"}, f.clk.Now())
	check(t, err)
	if name, err := SendOrder(f.ctx, f.relay, f.org.id, o, hang); err != nil || name != "web-1" {
		t.Fatalf("the move: %q, %v", name, err)
	}
	eventually(t, "the status copy shows web-1 in db", func() bool {
		st := f.status(t)
		return st != nil && len(st.Members) == 1 && slices.Equal(st.Members[0].Groups, []string{"db"})
	})
	eventually(t, "the machine renews into db", func() bool {
		c, _ := f.m.Current()
		return slices.Equal(c.Subject.OrganizationalUnit, []string{"db"})
	})
}

// GroupMirror.tla Reput: the relay restarts (its copy gone) while the
// issuer cannot read its requests; the issuer puts the status again at
// once, not copyEvery later (mutant no-reput-on-reconnect).
func TestServicePutsItsStatusAgainWhenTheRelayIsBack(t *testing.T) {
	f := newFleetWith(t, func(f *fleet) { f.copy = true })
	eventually(t, "the first status", func() bool { return f.status(t) != nil })
	f.relay.mu.Lock()
	f.relay.statuses, f.relay.down = nil, true
	f.relay.mu.Unlock()
	eventually(t, "the status put again", func() bool { return f.status(t) != nil })
}

// An issuer whose log lost its last lines does not serve: the relay's
// copy of its status names a head the log lacks (orgpki.ErrTruncated; mutant truncation-served). The whole log
// serves.
func TestIssuerWithALostTailDoesNotServe(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	o := newOrg(t, now)
	var st orgpki.SignedStatus
	o.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		_, err := iss.MakeToken("web-1", []string{"web"}, "", time.Hour, now)
		check(t, err)
		st, err = iss.SignedStatus(now)
		check(t, err)
	})
	msg, err := json.Marshal(st)
	check(t, err)
	r := newRelay()
	r.statuses = map[string][]byte{o.id: msg}
	run := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		return Service{Mailbox: copyRelay{r}, Dir: o.dir, Logger: quiet(), Now: func() time.Time { return now }, Wait: 50 * time.Millisecond}.Run(ctx)
	}
	if err := run(); err != nil {
		t.Fatalf("the whole log: %v", err)
	}
	log := filepath.Join(o.dir, orgissuer.LogFile)
	data, err := os.ReadFile(log)
	check(t, err)
	lines := bytes.SplitAfter(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	check(t, os.WriteFile(log, bytes.Join(lines[:len(lines)-1], nil), 0o600))
	if err := run(); !errors.Is(err, orgpki.ErrTruncated) {
		t.Fatalf("a log without its last line: %v, want ErrTruncated", err)
	}
}

// Each change a request makes is on the relay's status copy when its
// answer arrives: a client's next request, sent at once, reads it there
// (StatusCopy.tla AnsweredInCopy, mutant answer-before-put; two nfltr
// access allow back to back were refused "run again"). Two of each kind
// back to back, every read straight after the answer, none waits: access
// rules (the next signs the copy's number + 1), people acts (the next
// signs on the copy's head), the root's revoke order and its renewal.
func TestAnsweredChangeIsOnTheCopyAtOnce(t *testing.T) {
	f := newFleetWith(t, func(f *fleet) { f.copy = true })
	for range 2 {
		n := int64(1)
		if st := f.status(t); st != nil && st.Policy != nil {
			p, err := orgid.VerifyPolicy(*st.Policy, f.org.root(t), f.org.id)
			check(t, err)
			n = p.Number + 1
		}
		sp, err := orgpki.SignPolicy(f.org.rootKey, orgid.Policy{OrgID: f.org.id, Number: n,
			Rules: []orgid.Rule{{Who: "group:web", Where: "machine:web-1", Service: "pg"}}})
		check(t, err)
		if _, err := SendPolicy(f.ctx, f.relay, f.org.id, sp, hang); err != nil {
			t.Fatalf("rules %d: %v", n, err)
		}
		st := f.status(t)
		if st == nil || st.Policy == nil {
			t.Fatalf("rules %d answered, the copy carries none", n)
		}
		if p, err := orgid.VerifyPolicy(*st.Policy, f.org.root(t), f.org.id); err != nil || p.Number != n {
			t.Fatalf("rules %d answered, the copy carries %d (%v)", n, p.Number, err)
		}
	}
	for _, person := range []string{"a@x.test", "b@x.test"} {
		_, key, err := orgpki.NewInvite(f.org.id)
		check(t, err)
		pr, err := orgpki.SignPeople(orgpki.PeopleAct{OrgID: f.org.id, Head: f.status(t).Head, Act: orgpki.PeopleInvite, Person: person, Role: "member", InviteKey: key}, f.org.rootKey, nil, f.clk.Now())
		check(t, err)
		if _, err := SendPeople(f.ctx, f.relay, f.org.id, pr, hang); err != nil {
			t.Fatalf("invite %s on the copy's head: %v", person, err)
		}
	}
	var pins orgpki.Pins
	var req orgpki.IssuerRenewalRequest
	f.org.do(t, func(iss *orgpki.Issuer, _ *orgissuer.Store) {
		pins = orgpki.Pins{OrgID: iss.OrgID(), Root: iss.Root(), Issuer: iss.Cert()}
		var err error
		req, err = iss.RenewalRequest(iss.Groups())
		check(t, err)
	})
	o, err := orgpki.RevokeOrder(pins, f.org.rootKey, "web-1", hex.EncodeToString(f.joined.Cert.SerialNumber.Bytes()), f.clk.Now())
	check(t, err)
	if _, err := SendOrder(f.ctx, f.relay, f.org.id, o, hang); err != nil {
		t.Fatal(err)
	}
	if st := f.status(t); len(st.Members) == 0 || !st.Members[0].Revoked {
		t.Fatal("the revoke answered, the copy does not show web-1 revoked")
	}
	f.clk.Add(time.Hour)
	ans, err := orgpki.SignIssuerRenewal(pins, f.org.rootKey, req, false, f.clk.Now())
	check(t, err)
	until, err := SendRenewal(f.ctx, f.relay, f.org.id, ans, hang)
	check(t, err)
	if got := issuerNotAfter(t, f.status(t)); !got.Equal(until) {
		t.Fatalf("the renewal answered (until %v), the copy shows %v", until, got)
	}
}

// A grant request is on the relay's status copy when its answer arrives:
// the approver's next read of the open requests (nfltr access requests)
// shows it at once (StatusCopy.tla AnsweredInCopy, mutant
// answer-before-put). Two back to back, each read straight after its
// answer, none waits.
func TestAnsweredGrantIsOnTheCopyAtOnce(t *testing.T) {
	f := newFleetWith(t, func(f *fleet) { f.copy = true })
	v := newVendorOrg(t, f.clk.Now())
	for _, id := range []string{"xreq-0001", "xreq-0002"} {
		if a, err := SendCrossGrant(f.ctx, f.relay, f.org.id, v.id, v.ask(t, f, id, "pg"), hang); err != nil || a.Request != id {
			t.Fatalf("the request %s: %+v, %v", id, a, err)
		}
		st := f.status(t)
		if st == nil || !slices.ContainsFunc(st.Requests, func(r orgpki.StatusGrantRequest) bool { return r.ID == id }) {
			t.Fatalf("the request %s answered, the copy does not carry it", id)
		}
	}
}

// A member log entry is on the relay's copy of the log when its answer
// arrives: the next signer reads the log and signs on its head at once
// (StatusCopy.tla AnsweredInCopy, mutant answer-before-put). Two back to
// back, each read straight after its answer, none waits.
func TestAnsweredLogEntryIsOnTheCopyAtOnce(t *testing.T) {
	f := newLogFleet(t)
	for _, email := range []string{"a@x.test", "b@x.test"} {
		f.append(t, f.log, orglog.OpPersonAdd, orglog.PersonAdd{Email: email})
		want, n := f.log.Head()
		l, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
		check(t, err)
		if l == nil {
			t.Fatalf("%s appended, the relay holds no log", email)
		}
		if got, m := l.Head(); got != want {
			t.Fatalf("%s appended at %d, the relay's log ends at %d", email, n, m)
		}
	}
}

// An enrolment is on the relay's status copy when its answer arrives:
// the root's next read (nfltr machines list) shows the machine at once
// (StatusCopy.tla AnsweredInCopy, mutant answer-before-put). Two back to
// back, each copy read the moment the machine pulls its answer (Join's
// own checks and writes after it would give the issuer's next round
// time), none waits.
func TestAnsweredEnrolmentIsOnTheCopyAtOnce(t *testing.T) {
	f := newFleetWith(t, func(f *fleet) { f.copy = true })
	for _, name := range []string{"web-2", "web-3"} {
		var st *orgpki.Status
		held, _, err := f.relay.Pull(f.ctx, orgpki.AnswersMailbox(f.org.id), 0, 0, 0)
		check(t, err)
		mb := answerTap{Mailbox: f.relay, box: orgpki.AnswersMailbox(f.org.id), tap: func() {
			if st == nil {
				st = f.status(t)
			}
		}}
		if len(held) > 0 {
			mb.past = held[len(held)-1].Seq
		}
		j, err := Join(f.ctx, mb, filepath.Join(t.TempDir(), name), f.org.pins, f.org.token(t, name, f.clk.Now()), hang, f.clk.Now)
		check(t, err)
		serial := hex.EncodeToString(j.Cert.SerialNumber.Bytes())
		if st == nil || !slices.ContainsFunc(st.Members, func(m orgpki.StatusMember) bool { return m.Name == name && m.Serial == serial }) {
			t.Fatalf("%s enrolled (serial %s), the copy did not carry its certificate when the answer came", name, serial)
		}
	}
}

// answerTap runs tap when a Pull of box returns an envelope past the
// past it held before: the moment a client holds its answer.
type answerTap struct {
	Mailbox
	box  string
	past uint64
	tap  func()
}

func (a answerTap) Pull(ctx context.Context, box string, after uint64, max int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	envs, next, err := a.Mailbox.Pull(ctx, box, after, max, wait)
	if box == a.box && len(envs) > 0 && envs[len(envs)-1].Seq > a.past {
		a.tap()
	}
	return envs, next, err
}
