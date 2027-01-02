// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// passRig is an organisation of machines with their directories: db-1 serves
// pg, and a rule lets ana-1 use it and pass it on steps times. ben-1, cem-1
// and dan-1 have no rule. now is a moment of each test's own.
type passRig struct {
	o                      *testOrg
	db, ana, ben, cem, dan *Identity
	now                    time.Time
	number                 int64
}

func newPassRig(t testing.TB, steps int) *passRig {
	t.Helper()
	r := &passRig{now: time.Now()}
	r.o = newTestOrg(t, r.now)
	r.o.tokenPerson = ownerPerson(r.o.orgID) // everybody goes by the machine's name
	d := t.TempDir()
	names := []string{"db-1", "ana-1", "ben-1", "cem-1", "dan-1"}
	for _, n := range names {
		r.o.enrolDir(t, filepath.Join(d, n), n, r.now, "ci")
	}
	r.db, r.ana, r.ben, r.cem, r.dan = load(t, filepath.Join(d, names[0])), load(t, filepath.Join(d, names[1])), load(t, filepath.Join(d, names[2])), load(t, filepath.Join(d, names[3])), load(t, filepath.Join(d, names[4]))
	r.allow(t, Rule{Who: "machine:ana-1", Where: "machine:db-1", Service: "pg", Pass: steps})
	return r
}

// allow has every machine take the organisation's new rules.
func (r *passRig) allow(t testing.TB, rules ...Rule) {
	t.Helper()
	r.number++
	sp := r.o.policy(t, Policy{Number: r.number, Rules: rules})
	msg := r.o.status(t, r.now.Add(time.Duration(r.number)*time.Second), r.now.Add(crlLife), &sp)
	for _, m := range []*Identity{r.db, r.ana, r.ben, r.cem, r.dan} {
		if took, err := m.TakeStatus(msg, r.now); err != nil || !took {
			t.Fatalf("the rules were not taken: %v %v", took, err)
		}
	}
}

// open is db-1's answer to a session of m for service at at, with whatever
// m presents; by is the audit's word.
func (r *passRig) open(t testing.TB, m *Identity, service string, at time.Time) (by string, err error) {
	t.Helper()
	cert, _ := m.PassCertificate(service, "db-1")
	if cert == nil {
		c, err := m.ClientCertificate(service, "machine:db-1")(nil)
		check(t, err)
		cert = c
	}
	var certs []*x509.Certificate
	for _, der := range cert.Certificate {
		c, err := x509.ParseCertificate(der)
		check(t, err)
		certs = append(certs, c)
	}
	if _, err := r.db.CheckClient(certs, []string{service}, at); err != nil {
		return "", err
	}
	return AdmittedBy(r.db.ver, &r.db.rules, certs, Checked{Name: "db-1", Groups: []string{"ci"}}, []string{service}, at), nil
}

func (r *passRig) give(t testing.TB, from, to *Identity, a PassAsk) (string, Pass) {
	t.Helper()
	a.Service, a.Machine, a.To = "pg", "db-1", to.cert.Leaf.Subject.CommonName
	line, p, err := from.GivePass(a, r.now)
	check(t, err)
	return line, p
}

func (r *passRig) take(t testing.TB, m *Identity, line string) Pass {
	t.Helper()
	p, ruled, err := m.TakePass(line, r.now)
	if err != nil || ruled {
		t.Fatalf("the pass was not taken: by a rule %v, %v", ruled, err)
	}
	return p
}

// mail is a revoke mailbox: one message, replaced whole.
type mail struct {
	mu  sync.Mutex
	msg RevokeMessage
}

func (b *mail) publish(_ context.Context, m RevokeMessage) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.msg = m
	return nil
}

func (b *mail) ids(t testing.TB) map[string]bool {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	ids := map[string]bool{}
	for _, raw := range b.msg.Revokes {
		var sa SignedAct
		var a GrantAct
		check(t, json.Unmarshal(raw, &sa))
		check(t, json.Unmarshal(sa.Body, &a))
		ids[a.ID] = true
	}
	return ids
}

// Ana gives ben a pass he may pass on once, ben gives cem one: both are let
// in by it alone, and the audit names everybody. Ana ends hers with its first
// letters: db-1, told by her mailbox, refuses both, and ben reads whom to ask.
func TestAPassIsGivenTakenAndRevoked(t *testing.T) {
	t.Parallel()
	r := newPassRig(t, 2)
	if _, err := r.open(t, r.ben, "pg", r.now); err == nil {
		t.Fatal("ben is let in with no pass")
	}
	line, p := r.give(t, r.ana, r.ben, PassAsk{More: 1})
	if p.By != "ana-1" || p.For != "ben-1" || p.Target() != "db-1/pg" || p.More != 1 || p.Steps != 1 || p.Run || !p.Until.Equal(r.now.Add(2*time.Hour).UTC().Truncate(time.Second)) {
		t.Fatalf("the pass: %+v", p)
	}
	if got := r.take(t, r.ben, "  "+line[:40]+"\n"+line[40:]+"\n"); got.ID != p.ID { // a mail program broke it
		t.Fatalf("taken: %+v", got)
	}
	r.take(t, r.ben, line) // again: kept once
	taken, err := r.ben.TakenPasses(r.now)
	if err != nil || len(taken) != 1 {
		t.Fatalf("ben holds %d passes: %v", len(taken), err)
	}
	line2, p2 := r.give(t, r.ben, r.cem, PassAsk{For: 5 * time.Minute})
	r.take(t, r.cem, line2)
	want := "pass " + p.ID + " by machine:ana-1 for machine:ben-1"
	if by, err := r.open(t, r.ben, "pg", r.now); err != nil || by != want {
		t.Fatalf("ben: %q %v", by, err)
	}
	want += ", pass " + p2.ID + " by machine:ben-1 for machine:cem-1"
	if by, err := r.open(t, r.cem, "pg", r.now); err != nil || by != want {
		t.Fatalf("cem: %q %v", by, err)
	}
	if _, err := r.open(t, r.cem, "pg", r.now.Add(5*time.Minute)); err == nil {
		t.Fatal("cem's five minutes are over and cem is let in")
	}
	if _, err := r.open(t, r.ben, "web", r.now); err == nil {
		t.Fatal("ben is let in to another service")
	}

	var box mail
	got, forIssuer, err := r.ana.RevokePass(t.Context(), p.ID[:7], r.now, box.publish)
	if err != nil || got.ID != p.ID || !got.Revoked {
		t.Fatalf("the revoke: %+v %v", got, err)
	}
	if until, by, err := RevokablePass(forIssuer.Req, r.o.orgID, p.ID); err != nil || !until.Equal(p.Until) || len(by) != 1 {
		t.Fatalf("what the issuer reads: %s %v %v", until, by, err)
	}
	if n, err := r.db.TakeRevokes(raws(box.msg)); err != nil || !n {
		t.Fatalf("db-1 took no revoke: %v", err)
	}
	for _, m := range []*Identity{r.ben, r.cem} {
		if _, err := r.open(t, m, "pg", r.now); !errors.Is(err, errPassRevoked) {
			t.Fatalf("%s after the revoke: %v", m.cert.Leaf.Subject.CommonName, err)
		}
	}
	if w := r.ben.PassWord(p.ID, "pg", "db-1", r.now); !strings.Contains(w, "You use db-1/pg on a pass from ana-1") || !strings.Contains(w, "Ask ana-1.") {
		t.Fatalf("ben, who was not told, reads %q", w)
	}
	_, err = r.ben.TakeRevokes(raws(box.msg))
	check(t, err)
	r.ben.ver.TakeKeptRevokes(bytes.Join(raws(box.msg), []byte("\n"))) // as a list that names it does
	if w := r.ben.PassWord("", "pg", "db-1", r.now); w != "ana-1's pass for db-1/pg was ended before its time. Ask ana-1 for another." {
		t.Fatalf("ben, told, reads %q", w)
	}
	if presents(r.ben) {
		t.Fatal("ben presents a pass he knows is revoked")
	}
	if given, _ := r.ana.GivenPasses(r.now); len(given) != 1 || !given[0].Revoked {
		t.Fatalf("ana's list: %+v", given)
	}
	r.take(t, r.ben, func() string { l, _ := r.give(t, r.ana, r.ben, PassAsk{}); return l }())
	if _, err := r.open(t, r.ben, "pg", r.now); err != nil {
		t.Fatalf("ben on a new pass, beside the revoked one: %v", err)
	}
}

func presents(m *Identity) bool {
	c, _ := m.PassCertificate("pg", "db-1")
	return c != nil
}

func raws(m RevokeMessage) (out [][]byte) {
	for _, r := range m.Revokes {
		out = append(out, r)
	}
	return out
}

// The rule's owner takes the leave to pass on back, or the rule: ben is out,
// ana, for as long as she has the rule, is in.
func TestAPassEndsWithTheGiversRule(t *testing.T) {
	t.Parallel()
	r := newPassRig(t, 1)
	line, _ := r.give(t, r.ana, r.ben, PassAsk{})
	r.take(t, r.ben, line)
	if _, err := r.open(t, r.ben, "pg", r.now); err != nil {
		t.Fatal(err)
	}
	rule := Rule{Who: "machine:ana-1", Where: "machine:db-1", Service: "pg"}
	r.allow(t, rule)
	if _, err := r.open(t, r.ben, "pg", r.now); !errors.Is(err, errPassOff) {
		t.Fatalf("the rule allows no passing on: %v", err)
	}
	if by, err := r.open(t, r.ana, "pg", r.now); err != nil || by != "rule machine:ana-1 machine:db-1 pg" {
		t.Fatalf("ana: %q %v", by, err)
	}
	r.allow(t)
	if _, err := r.open(t, r.ben, "pg", r.now); !errors.Is(err, errPassGiver) {
		t.Fatalf("the rule is gone: %v", err)
	}
	rule.Pass = 1
	r.allow(t, rule)
	if _, err := r.open(t, r.ben, "pg", r.now); err != nil {
		t.Fatalf("ana has it again, the pass has not ended: %v", err)
	}
}

// Whoever cannot give or take a pass reads why, and the command that helps.
func TestPassRefusalsSayWhatToDo(t *testing.T) {
	t.Parallel()
	r := newPassRig(t, 1)
	capped := time.Hour
	r.o.ml.sign(r.o.rootKey, orglog.OpApprovers, orglog.Approvers{Service: "web", Place: "machine:db-1", Persons: []string{ownerPerson(r.o.orgID)}, MaxS: int64(capped / time.Second)})
	for _, m := range []*Identity{r.db, r.ana, r.ben, r.cem, r.dan} {
		r.o.ml.write(m.dir)
		_, err := m.Reload(r.now)
		check(t, err)
	}
	r.allow(t, Rule{Who: "machine:ana-1", Where: "machine:db-1", Service: "pg", Pass: 1}, Rule{Who: "group:ci", Where: "group:ci", Service: "log"},
		Rule{Who: "machine:ana-1", Where: "machine:db-1", Service: "web", Pass: 3})
	line, _ := r.give(t, r.ana, r.ben, PassAsk{})
	r.take(t, r.ben, line)
	pg := PassAsk{Service: "pg", Machine: "db-1", To: "ben-1"}
	with := func(f func(*PassAsk)) PassAsk { a := pg; f(&a); return a }
	for name, c := range map[string]struct {
		from *Identity
		ask  PassAsk
		want string
	}{
		"to nobody":         {r.ana, with(func(a *PassAsk) { a.To = "eve-1" }), `"eve-1" is no machine of your organisation. Its machines: ana-1 (the owner), ben-1 (the owner), `},
		"to several":        {r.ana, with(func(a *PassAsk) { a.To = "owner@" + Domain(r.ana.OrgID()) }), "a pass is for one machine, and "},
		"to oneself":        {r.ana, with(func(a *PassAsk) { a.To = "ana-1" }), "ana-1 is this machine: it has the access already"},
		"of no machine":     {r.ana, with(func(a *PassAsk) { a.Machine = "db-9" }), "nfltr services lists them"},
		"of every service":  {r.ana, with(func(a *PassAsk) { a.Service = "*" }), "is not one service"},
		"for oneself only":  {r.ana, with(func(a *PassAsk) { a.Service = "log" }), "Your access to db-1/log is for you only. The owner can change that: nfltr access allow ci 'ci/log' --pass-on 1"},
		"without access":    {r.cem, pg, "You have no access to db-1/pg by a rule, so there is none to pass on (a time-limited grant is for you only). Ask for it: nfltr access request db-1/pg"},
		"a pass that stops": {r.ben, with(func(a *PassAsk) { a.To = "cem-1" }), "ana-1 let you use db-1/pg, and it goes no further. Ask ana-1 for a pass with --more 1"},
		"more than allowed": {r.ana, with(func(a *PassAsk) { a.More = 1 }), "leave --more out"},
		"more than the 3":   {r.ana, with(func(a *PassAsk) { a.Service, a.More = "web", 3 }), "at most: --more 2"},
		"too long":          {r.ana, with(func(a *PassAsk) { a.For = 8 * 24 * time.Hour }), "the latest you can give db-1/pg until: --until "},
		"past the root's":   {r.ana, with(func(a *PassAsk) { a.Service, a.For = "web", capped+time.Minute }), "the latest you can give db-1/web until"},
		"already over":      {r.ana, with(func(a *PassAsk) { a.Until = r.now.Add(-time.Minute) }), "would end before it starts"},
	} {
		_, _, err := c.from.GivePass(c.ask, r.now)
		if _, ok := errors.AsType[*PassRefusal](err); !ok || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, p, err := r.ana.GivePass(with(func(a *PassAsk) { a.Service, a.More = "web", 2 }), r.now); err != nil || p.Until.After(r.now.Add(capped)) || p.Until.Before(r.now.Add(capped-2*time.Minute)) {
		t.Errorf("two hours by default are past the root's hour: until %s, %v", p.Until, err)
	}

	other := newPassRig(t, 1)
	theirs, _ := other.give(t, other.ana, other.ben, PassAsk{})
	var box mail
	line2, p2 := r.give(t, r.ana, r.dan, PassAsk{})
	_, _, err := r.ana.RevokePass(t.Context(), p2.ID, r.now, box.publish)
	check(t, err)
	r.dan.ver.TakeKeptRevokes(raws(box.msg)[0])
	for name, c := range map[string]struct {
		m    *Identity
		line string
		at   time.Time
		want string
	}{
		"half a line":            {r.ben, line[:len(line)-3], r.now, "that is not a whole pass"},
		"no pass":                {r.ben, "nfltr-code1.abc", r.now, "that is not a whole pass: it starts with nfltr-pass1. and is one line; copy it again"},
		"another machine's":      {r.cem, line, r.now, "this pass works on ben-1 only, and this is cem-1"},
		"another organisation's": {r.ben, theirs, r.now, "the pass is another organisation's"},
		"an ended one":           {r.ben, line, r.now.Add(3 * time.Hour), "ana-1's pass for db-1/pg ended " + r.now.Add(2*time.Hour).Local().Format(passTime) + ". Ask ana-1 for another"},
		"a revoked one":          {r.dan, line2, r.now, "this pass was ended before its time. Ask ana-1 for another"},
	} {
		if _, _, err := c.m.TakePass(c.line, c.at); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("take %s: %v, want %q", name, err, c.want)
		}
	}
	if w := r.ben.PassWord("", "pg", "db-1", r.now.Add(3*time.Hour)); w != "ana-1's pass for db-1/pg ended "+r.now.Add(2*time.Hour).Local().Format(passTime)+". Ask ana-1 for another." {
		t.Errorf("after the end ben reads %q", w)
	}
	if w := r.ben.PassWord("", "web", "db-1", r.now); w != "" {
		t.Errorf("of a service ben has no pass for: %q", w)
	}
	r.allow(t, Rule{Who: "machine:ana-1", Where: "machine:db-1", Service: "pg", Pass: 1}, Rule{Who: "machine:cem-1", Where: "machine:db-1", Service: "pg"})
	l3, _ := r.give(t, r.ana, r.cem, PassAsk{})
	if _, ruled, err := r.cem.TakePass(l3, r.now); err != nil || !ruled || presents(r.cem) {
		t.Errorf("a member a rule lets in: by the rule %v, %v; it presents the pass: %v", ruled, err, presents(r.cem))
	}
}

// A pass never runs longer than what it stands on, whatever its giver asks.
func TestAPassEndsNoLaterThanTheOneItStandsOn(t *testing.T) {
	t.Parallel()
	r := newPassRig(t, 2)
	line, p := r.give(t, r.ana, r.ben, PassAsk{For: time.Hour, More: 1})
	r.take(t, r.ben, line)
	if _, _, err := r.ben.GivePass(PassAsk{Service: "pg", Machine: "db-1", To: "cem-1", For: 2 * time.Hour}, r.now); err == nil || !strings.Contains(err.Error(), "would run past "+p.Until.Local().Format(passTime)) {
		t.Fatalf("longer than ben has it: %v", err)
	}
	if _, q := r.give(t, r.ben, r.cem, PassAsk{}); !q.Until.Equal(p.Until) || q.More != 0 || q.Steps != 2 {
		t.Fatalf("the default: %+v, want ben's own end %s", q, p.Until)
	}
}

// One command uses the access with a key made for it, which is in no file
// and passes nothing on. The audit has its name in quotes and ana's. db-1
// refuses such a key when the organisation knows it, and once ana's revoke
// arrives.
func TestARunHasAKeyOfItsOwn(t *testing.T) {
	t.Parallel()
	r := newPassRig(t, 2)
	before, err := filepath.Glob(filepath.Join(r.ana.dir, "*"))
	check(t, err)
	ask := PassAsk{Service: "pg", Machine: "db-1"}
	run, p, err := r.ana.RunPass(ask, "claude", r.now)
	if err != nil || !p.Run || p.For != "claude" || p.By != "ana-1" || p.More != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	if by, err := r.open(t, run, "pg", r.now); err != nil || by != `pass `+p.ID+` by machine:ana-1 for "claude"` {
		t.Fatalf("the command: %q %v", by, err)
	}
	if _, err := r.open(t, run, "web", r.now); err == nil {
		t.Fatal("the command is let in to another service")
	}
	leaf := run.run.cert.Leaf
	if w := orgaudit.WhoOf(leaf); w.Name != "key:claude" || w.Person != "" || len(w.Groups) != 0 {
		t.Fatalf("whom the audit names: %+v", w)
	}
	if _, err := AdmitClient(r.db.ver, &r.db.rules, []*x509.Certificate{leaf}, Checked{Name: "db-1"}, []string{"pg"}, r.now); err == nil {
		t.Fatal("the key is let in without its pass")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(run.run.cert.PrivateKey)
	check(t, err)
	after, err := filepath.Glob(filepath.Join(r.ana.dir, "*"))
	check(t, err)
	for _, f := range after {
		b, err := os.ReadFile(f)
		check(t, err)
		if bytes.Contains(b, keyDER[len(keyDER)-32:]) || bytes.Contains(b, []byte(base64.StdEncoding.EncodeToString(keyDER)[:60])) {
			t.Fatalf("%s holds the command's key", f)
		}
	}
	if len(after) != len(before)+2 { // passes-given.jsonl and its lock
		t.Fatalf("files %q, before %q", after, before)
	}

	for name, a := range map[string]struct {
		name string
		ask  PassAsk
		want string
	}{
		"a bad name": {"My Agent", ask, "cannot name a command in the audit"},
		"more":       {"claude", PassAsk{Service: "pg", Machine: "db-1", More: 1}, "a command passes nothing on: leave --more out"},
		"a day long": {"claude", PassAsk{Service: "pg", Machine: "db-1", For: 25 * time.Hour}, "the latest you can give db-1/pg until"},
	} {
		if _, _, err := r.ana.RunPass(a.ask, a.name, r.now); err == nil || !strings.Contains(err.Error(), a.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	var box mail
	_, _, err = r.ana.RevokePass(t.Context(), p.ID, r.now, box.publish)
	check(t, err)
	_, err = r.db.TakeRevokes(raws(box.msg))
	check(t, err)
	if _, err := r.open(t, run, "pg", r.now); !errors.Is(err, errPassRevoked) {
		t.Fatalf("after its revoke: %v", err)
	}
}

// A step that calls a member's key a command's carries nothing: nobody would
// hear that the member left (PassOn.tla run-unchecked). Nor does one that a
// command's key passes on (run-passes-on).
func TestAMembersKeyIsNoCommands(t *testing.T) {
	t.Parallel()
	g := newPassOrg(t)
	cmd := g.o.passMan(t, "tmp-1", "tmp@acme.com") // a member's key
	s := g.step(1, cmd, 0)
	s.Who = "key:claude"
	raw := chain(t, passLink{g.ana, s})
	c := passCarrierOf(t, g.o.orgID, s.ID, cmd.cert, cmd.key, raw)
	own := mint(t, &x509.Certificate{SerialNumber: serialNumber(t), NotBefore: t0, NotAfter: t0.Add(time.Hour), Subject: nameOf("key:claude")}, &x509.Certificate{SerialNumber: serialNumber(t)}, cmd.key.Public(), cmd.key)
	for name, certs := range map[string][]*x509.Certificate{"as a member": {cmd.cert, g.o.iss, c}, "as a command": {own, c}} {
		if _, _, err := admitClient(g.o.ver, g.rules, certs, g.self, []string{"pg"}, g.at); !errors.Is(err, errPassRun) {
			t.Errorf("%s: %v", name, err)
		}
	}
	s = g.step(1, g.ben, 1)
	s.Who = "key:claude"
	p, err := readPass(chain(t, passLink{g.ana, s}, passLink{g.ben, g.step(2, g.cem, 0)}), g.o.orgID)
	check(t, err)
	if _, err := p.admit(g.facts(g.cem)); !errors.Is(err, errPassRun) {
		t.Errorf("passed on by a command: %v", err)
	}
}

// Commands of one machine end at once, each in a process of its own: every
// revoke one of them said it published is in the mailbox at the end
// (PassRevokes.tla SaidStays; no-lock, own-not-kept).
func TestRevokesOfCommandsEndingAtOnceAllStay(t *testing.T) {
	t.Parallel()
	r := newPassRig(t, 1)
	const n = 12
	var ids []string
	for range n {
		_, p, err := r.ana.RunPass(PassAsk{Service: "pg", Machine: "db-1"}, "job", r.now)
		check(t, err)
		ids = append(ids, p.ID)
	}
	var box mail
	var publishing atomic.Int32
	publish := func(ctx context.Context, m RevokeMessage) error {
		if publishing.Add(1) > 1 {
			t.Error("two processes publish at once: the older message may stay")
		}
		for range 5000 { // the others get here, unless the lock keeps them
			runtime.Gosched()
		}
		defer publishing.Add(-1)
		return box.publish(ctx, m)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, id := range ids {
		m := load(t, r.ana.dir)
		wg.Go(func() {
			<-start
			if _, _, err := m.RevokePass(t.Context(), id, r.now, publish); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	got := box.ids(t)
	for _, id := range ids {
		if !got[id] {
			t.Errorf("the revoke of %s was said to be published and is not there (%d of %d are)", id, len(got), n)
		}
	}
	if _, err := r.db.TakeRevokes(raws(box.msg)); err != nil {
		t.Fatal(err)
	}
}

// A publish that fails is the revoke's error, and the next one, of any pass,
// carries it too.
func TestAFailedRevokeIsNotLost(t *testing.T) {
	t.Parallel()
	r := newPassRig(t, 1)
	_, p := r.give(t, r.ana, r.ben, PassAsk{})
	_, q := r.give(t, r.ana, r.cem, PassAsk{})
	off := errors.New("the relay is off")
	if _, sa, err := r.ana.RevokePass(t.Context(), p.ID, r.now, func(context.Context, RevokeMessage) error { return off }); !errors.Is(err, off) || sa != nil {
		t.Fatalf("a publish that failed: %v", err)
	}
	var box mail
	if _, _, err := load(t, r.ana.dir).RevokePass(t.Context(), q.ID, r.now, box.publish); err != nil {
		t.Fatal(err)
	}
	if got := box.ids(t); !got[p.ID] || !got[q.ID] {
		t.Fatalf("published: %v", got)
	}
	if _, _, err := r.ana.RevokePass(t.Context(), "p-none", r.now, box.publish); err == nil {
		t.Fatal("a revoke of a pass nobody gave")
	}
	if _, _, err := r.ana.RevokePass(t.Context(), "p-", r.now, box.publish); err == nil || !strings.Contains(err.Error(), "p- names 2 passes you gave") {
		t.Fatalf("a name of two: %v", err)
	}
	if _, sa, err := r.ana.RevokePass(t.Context(), p.ID, r.now.Add(3*time.Hour), box.publish); err != nil || sa != nil {
		t.Fatalf("a pass that is over needs no revoke: %v %v", sa, err)
	}
}

// Nobody gives more passes at once than a serving machine keeps revokes of
// (PassRevokes.tla gives-past-bound), and a machine keeps exactly that many.
func TestNoMorePassesThanRevokesAreKept(t *testing.T) {
	t.Parallel()
	r := newPassRig(t, 1)
	_, p := r.give(t, r.ana, r.ben, PassAsk{For: 10 * time.Minute})
	file := filepath.Join(r.ana.dir, passesGiven)
	check(t, os.WriteFile(file, bytes.Repeat(append(bytes.Clone(p.raw), '\n'), maxPassRevokes-1), 0o600))
	r.give(t, r.ana, r.ben, PassAsk{})
	if _, _, err := r.ana.GivePass(PassAsk{Service: "pg", Machine: "db-1", To: "ben-1"}, r.now); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("you gave %d passes that have not reached their end", maxPassRevokes)) {
		t.Fatalf("one more: %v", err)
	}
	if _, _, err := r.ana.GivePass(PassAsk{Service: "pg", Machine: "db-1", To: "ben-1"}, r.now.Add(12*time.Minute)); err != nil {
		t.Fatalf("once they have ended: %v", err)
	}
}

// A machine forgets the revoke of a pass that has ended, and not before
// (PassRevokes.tla forgets-early, counts-ended, publishes-ended): not
// counted, not published, and dropped from the file once they are many.
func TestRevokesOfEndedPassesAreForgotten(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := newPassOrg(t)
		dir := t.TempDir()
		start := time.Now()
		sign := func(id int, until time.Time) []byte {
			body := mustJSON(t, GrantAct{OrgID: g.o.orgID, Act: GrantRevokeAct, ID: fmt.Sprintf("p-%016x", id), Until: until, NotAfter: until})
			return mustJSON(t, SignedAct{Body: body, Sig: signWith(g.ana, GrantActPrefix, body), Cert: g.ana.cert.Raw})
		}
		g.o.ver.follow(g.ana.id, start.Add(1000*time.Hour))
		var rs [][]byte
		for i := range maxPassRevokes {
			rs = append(rs, sign(i, start.Add(time.Hour)))
		}
		if got, err := KeepRevokes(dir, g.o.ver, rs); err != nil || !got {
			t.Fatal(err)
		}
		if ok, _ := KeepRevokes(dir, g.o.ver, [][]byte{sign(5000, start.Add(9*time.Hour))}); ok {
			t.Fatal("one more than the bound was kept")
		}
		time.Sleep(time.Hour + revokeSkew - time.Second)
		if ok, _ := KeepRevokes(dir, g.o.ver, [][]byte{sign(5001, start.Add(9*time.Hour))}); ok || !g.o.ver.holdsRevoke("p-0000000000000000", g.ana.id) {
			t.Fatal("a revoke was forgotten before its pass ended on every clock")
		}
		time.Sleep(time.Second)
		for i := range 2 { // the second finds the lines the first counted
			if ok, err := KeepRevokes(dir, g.o.ver, [][]byte{sign(5002+i, start.Add(9*time.Hour))}); err != nil || !ok {
				t.Fatalf("past their end the revokes still count: %v %v", ok, err)
			}
		}
		if g.o.ver.holdsRevoke("p-0000000000000000", g.ana.id) {
			t.Fatal("the machine still holds it")
		}
		b, err := os.ReadFile(filepath.Join(dir, RevokesFile))
		check(t, err)
		if n := bytes.Count(b, []byte("\n")); n != 2 {
			t.Fatalf("the file holds %d lines, want the 2 that stand", n)
		}
		v, err := NewVerifier(g.o.root, g.o.rec, Fingerprint(g.o.root), Fingerprint(g.o.rec))
		check(t, err)
		v.TakeKeptRevokes(append(b, append(rs[0], '\n')...))
		if v.holdsRevoke("p-0000000000000000", g.ana.id) || !v.holdsRevoke("p-000000000000138a", g.ana.id) || v.overLines != 1 {
			t.Fatalf("after a restart: %d lines over", v.overLines)
		}
		m := &Identity{ver: g.o.ver}
		if n := len(m.RevokesBy(g.ana.id).Revokes); n != 2 {
			t.Fatalf("the mailbox would hold %d revokes, want the 2 that stand", n)
		}
		time.Sleep(9 * time.Hour)
		if n := len(m.RevokesBy(g.ana.id).Revokes); n != 0 {
			t.Fatalf("the mailbox would hold %d revokes of passes that ended", n)
		}
	})
}

// A pass whose holder has a grant for the same service presents the grant.
func TestAGrantGoesBeforeAPass(t *testing.T) {
	t.Parallel()
	r := newPassRig(t, 1)
	line, _ := r.give(t, r.ana, r.ben, PassAsk{})
	r.take(t, r.ben, line)
	if !presents(r.ben) {
		t.Fatal("ben presents no pass")
	}
	key, err := orglog.KeyID(r.ben.cert.Leaf.PublicKey)
	check(t, err)
	a := GrantAct{OrgID: r.o.orgID, Act: GrantApproveAct, ID: "r-12345678", Who: "machine:ben-1", Where: "machine:db-1", Service: "pg", Key: key, NB: r.now.Add(-time.Minute), Until: r.now.Add(time.Hour), NotAfter: r.now.Add(time.Hour)}
	body := mustJSON(t, a)
	check(t, r.ben.TakeDirectGrant(mustJSON(t, SignedAct{Body: body, Sig: []byte("x"), Cert: r.ana.cert.Leaf.Raw})))
	if presents(r.ben) {
		t.Fatal("ben presents a pass beside a grant")
	}
	var c *tls.Certificate
	if c, err = r.ben.ClientCertificate("pg", "machine:db-1")(nil); err != nil || len(c.Certificate) != 3 {
		t.Fatalf("the grant: %v", err)
	}
}

// The revoke mailbox of whoever gave a pass is read from the first session on
// it, not at a later look: a revoke right after that session, which the
// issuer's list does not carry, ends it at once.
func TestTheGiversMailboxIsReadFromTheFirstSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newPassRig(t, 1)
		line, _ := r.give(t, r.ana, r.ben, PassAsk{})
		r.take(t, r.ben, line)
		cert, err := r.ana.Certificate()
		check(t, err)
		key, err := orglog.KeyID(cert.Leaf.PublicKey)
		check(t, err)
		mb := &boxes{m: map[string]mailboxmsg.Envelope{}, pulls: map[string]int{}}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			followRevokes(ctx, mb, r.db, FollowEvery, time.Now, slog.New(slog.DiscardHandler))
		}()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		if _, err := r.open(t, r.ben, "pg", r.now); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		mb.mu.Lock()
		defer mb.mu.Unlock()
		if n := mb.pulls[RevokeMailbox(r.o.orgID, key)]; n == 0 {
			t.Errorf("ana's revoke mailbox is not read %s after ben's first session", time.Since(r.now))
		}
	})
}

// A rule that lets ben in goes before a pass he holds, so a machine from
// before passes takes him; he keeps a pass that lets him do more than the
// rule, pass the access on.
func TestARuleGoesBeforeAPass(t *testing.T) {
	t.Parallel()
	r := newPassRig(t, 2)
	line, _ := r.give(t, r.ana, r.ben, PassAsk{For: time.Minute})
	r.take(t, r.ben, line)
	if !presents(r.ben) {
		t.Fatal("ben presents no pass")
	}
	r.allow(t, Rule{Who: "machine:ana-1", Where: "machine:db-1", Service: "pg", Pass: 2}, Rule{Who: "machine:ben-1", Where: "machine:db-1", Service: "pg"})
	if presents(r.ben) {
		t.Fatal("ben presents a pass beside a rule")
	}
	if _, err := r.open(t, r.ben, "pg", r.now); err != nil {
		t.Fatalf("ben, by the rule: %v", err)
	}
	if w := r.ben.PassWord("", "pg", "db-1", r.now.Add(2*time.Minute)); w != "" {
		t.Fatalf("ben, whom the rule lets in, reads %q", w)
	}
	if _, ruled, err := r.ben.TakePass(line, r.now); err != nil || !ruled {
		t.Fatalf("the rule gives all of this pass: %v %v", ruled, err)
	}
	line, _ = r.give(t, r.ana, r.ben, PassAsk{More: 1})
	r.take(t, r.ben, line)
	onward, _ := r.give(t, r.ben, r.cem, PassAsk{})
	r.take(t, r.cem, onward)
	if _, err := r.open(t, r.cem, "pg", r.now); err != nil {
		t.Fatalf("cem, on the pass ben passed on: %v", err)
	}
}

// A person with passes from two colleagues reads of the one the session was
// on, not of the other's.
func TestARefusalNamesThePassOfTheSession(t *testing.T) {
	t.Parallel()
	r := newPassRig(t, 1)
	r.allow(t, Rule{Who: "machine:ana-1", Where: "machine:db-1", Service: "pg", Pass: 1}, Rule{Who: "machine:cem-1", Where: "machine:db-1", Service: "pg", Pass: 1})
	anas, p := r.give(t, r.ana, r.ben, PassAsk{For: 5 * time.Hour})
	cems, _ := r.give(t, r.cem, r.ben, PassAsk{For: time.Hour})
	r.take(t, r.ben, anas)
	r.take(t, r.ben, cems)
	later := r.now.Add(2 * time.Hour)
	if w := r.ben.PassWord(p.ID, "pg", "db-1", later); !strings.HasPrefix(w, "You use db-1/pg on a pass from ana-1") {
		t.Errorf("a session on ana's pass, cem's over: %q", w)
	}
	if w := r.ben.PassWord("", "pg", "db-1", later); !strings.HasPrefix(w, "cem-1's pass for db-1/pg ended") {
		t.Errorf("a session on none: %q", w)
	}
}

// A machine whose commands each end their pass forgets the ended ones by
// itself, and its file does not grow with every run.
func TestAGiversRevokesDoNotPileUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newPassRig(t, 1)
		var box mail
		for range maxOverLines + 1 {
			_, p, err := r.ana.RunPass(PassAsk{Service: "pg", Machine: "db-1", For: time.Minute}, "job", time.Now())
			check(t, err)
			_, _, err = r.ana.RevokePass(t.Context(), p.ID, time.Now(), box.publish)
			check(t, err)
			time.Sleep(30 * time.Second)
		}
		time.Sleep(time.Minute + revokeSkew)
		var p Pass
		for range 2 { // the second finds the lines that the first counted
			var err error
			_, p, err = r.ana.RunPass(PassAsk{Service: "pg", Machine: "db-1", For: time.Minute}, "job", time.Now())
			check(t, err)
			_, _, err = r.ana.RevokePass(t.Context(), p.ID, time.Now(), box.publish)
			check(t, err)
		}
		b, err := os.ReadFile(filepath.Join(r.ana.dir, RevokesFile))
		check(t, err)
		if n := bytes.Count(b, []byte("\n")); n > 2 || !box.ids(t)[p.ID] {
			t.Fatalf("%d lines after %d runs, the last one published: %v", n, maxOverLines+3, box.ids(t)[p.ID])
		}
	})
}
