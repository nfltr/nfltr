// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// stranger is a certificate its own key signs: no organisation's.
func stranger(t *testing.T, name string) *member {
	t.Helper()
	k := newKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(72 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	return &member{cert: parse(t, der), key: k}
}

// The issuer's log grows by at most maxStrangerRefusals short lines in
// OrderLife for the cross-organisation requests it refuses, whatever they
// hold; the next period's first line says how many it did not hold; an
// honest vendor's request among them is still taken.
func TestRefusedStrangersRequestsAreLoggedShortAndFew(t *testing.T) {
	t.Parallel()
	c := newCrossOrg(t)
	who := stranger(t, strings.Repeat("n", 1000))
	at := t0.Add(time.Minute)
	from := len(c.lines)
	big := strings.Repeat("x", 2000)
	const asks = 60
	for i := range asks {
		a := GrantAct{Act: GrantAsk, ID: fmt.Sprintf("xreq-%04d", i), Who: "person:" + big, Where: big, Service: "web", ForS: 3600, VOrg: c.vendor.vlog.org, Genesis: string(c.genesis)}
		switch i % 3 {
		case 1:
			a.VOrg = big // no organisation's
		case 2:
			a.Reason = strings.Repeat(big, 8) // over maxCrossRequestSize
		}
		if _, err := c.crossAct(t, who, a, at); !errors.Is(err, ErrRefused) || len(err.Error()) > 1000 {
			t.Fatalf("ask %d: %.200v", i, err)
		}
	}
	lines := c.lines[from:]
	if len(lines) != maxStrangerRefusals {
		t.Fatalf("%d refused requests left %d lines, want %d", asks, len(lines), maxStrangerRefusals)
	}
	for _, l := range lines {
		if len(l) > 1024 {
			t.Fatalf("a refusal is logged in %d bytes: %.300s", len(l), l)
		}
	}
	if _, err := c.crossAsk(t, "xreq-honest1", at); err != nil {
		t.Fatalf("an honest vendor's request after them: %v", err)
	}
	n := len(c.lines)
	if _, err := c.crossAct(t, who, GrantAct{Act: GrantAsk, ID: "short", Where: "nowhere", Service: "web", VOrg: c.vendor.vlog.org, Genesis: string(c.genesis)}, at.Add(OrderLife)); err == nil {
		t.Fatal("taken")
	}
	if want := fmt.Sprintf("(%d more refused", asks-maxStrangerRefusals); len(c.lines) != n+1 || !strings.Contains(string(c.lines[n]), want) {
		t.Fatalf("the next period's line does not say %q: %s", want, c.lines[n:])
	}
}

// A request over maxCrossRequestSize is refused before its certificate or
// signature is read; one the issuer takes is logged whole, so that bounds
// the log too.
func TestAnOversizedCrossRequestIsRefused(t *testing.T) {
	t.Parallel()
	c := newCrossOrg(t)
	a := GrantAct{Act: GrantAsk, ID: "xreq-0001", Where: "machine:crm", Service: "web", ForS: 3600, VOrg: c.vendor.vlog.org, Genesis: string(c.genesis) + strings.Repeat(" ", maxCrossRequestSize)}
	_, err := c.crossAct(t, &c.eng, a, t0.Add(time.Minute))
	wantRefused(t, err, "the most is")
}

// The checks of an entry's signer wait for no operation of the issuer
// (its lock is held here throughout) and refuse a key the log does not
// name, a member's key as a code, and a signature that does not verify.
func TestAnEntrysSignerIsCheckedOutsideTheIssuersLock(t *testing.T) {
	t.Parallel()
	o := newLogOrg(t)
	member, k := newKey(t), newKey(t)
	o.must(t, o.root, orglog.OpMachineAdd, orglog.MachineAdd{Key: encKey(t, member.Public()), Machine: "m-1", Person: o.owner, Groups: []string{"db"}})
	code := o.code(t, o.owner, "db")
	redeem := orglog.Redeem{Key: encKey(t, k.Public()), Machine: "x-1"}
	req := EnrolRequest{CSR: csr(t, k, "x-1")}
	good := o.sign(t, code, orglog.OpRedeem, redeem)
	bad := map[string][]byte{
		"a key the log does not name": o.sign(t, newKey(t), orglog.OpRedeem, redeem),
		"a member's key, no code":     o.sign(t, member, orglog.OpRedeem, redeem),
	}
	e, err := orglog.Parse(good)
	if err != nil {
		t.Fatal(err)
	}
	bad["another signature"] = []byte(strings.Replace(string(good), e.Sig, "AA==", 1))
	o.iss.mu.Lock()
	defer o.iss.mu.Unlock()
	for name, line := range bad {
		req.Entry = line
		if err := o.iss.CheckEnrolEntry(req); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := o.iss.CheckLogEntry(bad["a key the log does not name"]); !errors.Is(err, ErrRefused) {
		t.Errorf("an append by an unknown key: %v", err)
	}
	req.Entry = good
	if err := o.iss.CheckEnrolEntry(req); err != nil {
		t.Errorf("the code's own entry: %v", err)
	}
}

// A refused enrolment or append by a key the log does not name costs the
// same whatever the log's length: nothing of the log is built again. The
// issuer logs at most maxStrangerRefusals of them.
func TestAStrangersEntryRebuildsNoLog(t *testing.T) {
	//serial: testing.AllocsPerRun counts every goroutine's allocations
	o := newLogOrg(t)
	for i := range 200 {
		o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: fmt.Sprintf("p%d@example.com", i)})
	}
	k, nobody := newKey(t), newKey(t)
	line := o.sign(t, nobody, orglog.OpRedeem, orglog.Redeem{Key: encKey(t, k.Public()), Machine: "x-1"})
	req := EnrolRequest{CSR: csr(t, k, "x-1"), Entry: line}
	from := len(o.lines)
	for name, ask := range map[string]func() error{
		"enrolment": func() error { _, _, err := o.iss.EnrolByLog(req, t0); return err },
		"append":    func() error { _, err := o.iss.AppendLog(line, t0); return err },
	} {
		// Reading the one entry makes about 90; copying the log's makes one
		// or more for each of its 201.
		allocs := testing.AllocsPerRun(50, func() {
			if err := ask(); !errors.Is(err, ErrRefused) {
				t.Fatalf("%s: %v", name, err)
			}
		})
		if allocs > 180 {
			t.Errorf("a refused %s makes %.0f allocations on a log of 200 entries", name, allocs)
		}
	}
	if n := len(o.lines) - from; n > maxStrangerRefusals {
		t.Errorf("the refused enrolments left %d lines, want at most %d", n, maxStrangerRefusals)
	}
}

// Any refusal's line is short, whatever the request's length: it stays in
// the issuer's log for good (bounded).
func TestRefusalLineIsBounded(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	long := strings.Repeat("\x01", 1_000_000) // six bytes each in JSON
	n := len(o.lines)
	if _, err := o.iss.Enrol(EnrolRequest{TokenID: long}, t0); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	if len(o.lines) != n+1 || len(o.lines[n]) > 64<<10 {
		t.Fatalf("%d lines, the last of %d bytes; want one of at most 64 KiB", len(o.lines)-n, len(o.lines[len(o.lines)-1]))
	}
	if err := o.iss.refuse(Entry{Time: t0, Name: "db-1", Token: long}, long); !errors.Is(err, ErrRefused) { // a sender the issuer knows
		t.Fatal(err)
	}
	if len(o.lines) != n+2 || len(o.lines[n+1]) > 64<<10 {
		t.Fatalf("a known sender's refusal: %d lines, the last of %d bytes", len(o.lines)-n, len(o.lines[len(o.lines)-1]))
	}
	g := GrantEntry{ID: long, Who: long, Service: long, Reason: long, Req: long, Genesis: long}
	b := bounded(Entry{Name: long, Subject: long, Reason: long, Grant: &g})
	if line, err := json.Marshal(b); err != nil || len(line) > 64<<10 {
		t.Fatalf("a refusal of %d bytes, %v", len(line), err)
	}
	if g.Req != long {
		t.Fatal("bounded changed the caller's grant")
	}
	short := Entry{Name: "db-1", Reason: "no", Grant: &GrantEntry{ID: "r-1", Req: "{}"}}
	if b := bounded(short); b.Name != "db-1" || *b.Grant != *short.Grant {
		t.Fatalf("a short refusal became %+v", b)
	}
}

// Whatever a sender repeats that is refused, the issuer's log grows by at
// most maxStrangerRefusals lines in OrderLife for all it does not know, and
// by at most maxSenderRefusals for one machine it does; the next period's
// first line says how many were left out, and another machine's refusal
// among them is still logged.
func TestRepeatedRefusalsAreLoggedAFewTimes(t *testing.T) {
	t.Parallel()
	const asks = maxSenderRefusals + 20
	at := t0.Add(time.Minute)
	for name, c := range map[string]struct {
		most int
		ask  func(t *testing.T, c *crossOrg, n int, at time.Time) error
	}{
		"a give-back of no request": {maxStrangerRefusals, func(t *testing.T, c *crossOrg, n int, at time.Time) error {
			_, err := c.crossAct(t, &c.eng, GrantAct{Act: GrantRevoke, ID: fmt.Sprintf("none-%04d", n), VOrg: c.vendor.vlog.org}, at)
			return err
		}},
		"an unknown token": {maxStrangerRefusals, func(t *testing.T, c *crossOrg, n int, at time.Time) error {
			_, err := c.iss.Enrol(EnrolRequest{TokenID: fmt.Sprint(n)}, at)
			return err
		}},
		"a renewal of no certificate": {maxStrangerRefusals, func(t *testing.T, c *crossOrg, n int, at time.Time) error {
			_, err := c.iss.Renew(RenewRequest{Cert: []byte("none")}, at)
			return err
		}},
		"a renewal of another issuer's certificate": {maxStrangerRefusals, func(t *testing.T, c *crossOrg, n int, at time.Time) error {
			_, err := c.iss.Renew(RenewRequest{Cert: c.eng.cert.Raw}, at)
			return err
		}},
		"an unknown sign-in rule": {maxStrangerRefusals, func(t *testing.T, c *crossOrg, n int, at time.Time) error {
			_, _, err := c.iss.EnrolSignIn(t.Context(), SignInRequest{Rule: fmt.Sprint(n)}, at)
			return err
		}},
		"a member's revoke of no grant": {maxSenderRefusals, func(t *testing.T, c *crossOrg, n int, at time.Time) error {
			_, err := c.act(t, &c.bob, GrantAct{Act: GrantRevoke, ID: fmt.Sprintf("none-%04d", n)}, at)
			return err
		}},
		"a member's renewal not signed by its key": {maxSenderRefusals, func(t *testing.T, c *crossOrg, n int, at time.Time) error {
			_, err := c.iss.Renew(RenewRequest{Cert: c.bob.cert.Raw}, at)
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := newCrossOrg(t)
			from := len(o.lines)
			for n := range asks {
				if err := c.ask(t, o, n, at); !errors.Is(err, ErrRefused) {
					t.Fatalf("ask %d: %v", n, err)
				}
			}
			if n := len(o.lines) - from; n != c.most {
				t.Fatalf("%d refused requests left %d lines, want %d", asks, n, c.most)
			}
			if _, err := o.act(t, &o.alice, GrantAct{Act: GrantRevoke, ID: "none"}, at); !errors.Is(err, ErrRefused) || len(o.lines) != from+c.most+1 {
				t.Fatalf("another machine's refusal: %v, %d lines, want %d", err, len(o.lines)-from, c.most+1)
			}
			o.iss.strangers.from = at.Add(-OrderLife) // a day later; a member's certificate would have ended
			for _, r := range o.iss.senders {
				r.from = at.Add(-OrderLife)
			}
			if err := c.ask(t, o, 0, at); !errors.Is(err, ErrRefused) {
				t.Fatal(err)
			}
			if want := fmt.Sprintf("(%d more refused", asks-c.most); len(o.lines) != from+c.most+2 || !strings.Contains(string(o.lines[len(o.lines)-1]), want) {
				t.Fatalf("the next period's line does not say %q: %s", want, o.lines[len(o.lines)-1])
			}
		})
	}
}

// One person holds at most MaxOpenRequests open requests and makes at most
// MaxRequestsADay in OrderLife, one of at most maxCrossRequestSize; the
// others' are taken meanwhile, and theirs again once those ended.
func TestAMembersRequestsAreBounded(t *testing.T) {
	t.Parallel()
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	n := 0
	ask := func(m *member, at time.Time, service string) (string, error) {
		n++
		id := fmt.Sprintf("many-%04d", n)
		_, err := o.act(t, m, GrantAct{Act: GrantAsk, ID: id, Where: "machine:crm", Service: service, ForS: 60}, at)
		return id, err
	}
	if _, err := ask(&o.bob, at, strings.Repeat("s", maxCrossRequestSize)); err == nil || !strings.Contains(err.Error(), "the most is") {
		t.Fatalf("an oversized request: %v", err)
	}
	var first string
	for i := range MaxOpenRequests {
		id, err := ask(&o.bob, at, "web")
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = id
		}
	}
	if _, err := ask(&o.bob, at, "web"); err == nil || !strings.Contains(err.Error(), "requests open") {
		t.Fatalf("request %d: %v", MaxOpenRequests+1, err)
	}
	if _, err := ask(&o.alice, at, "web"); err != nil {
		t.Fatalf("another person's: %v", err)
	}
	for made := MaxOpenRequests; made < MaxRequestsADay; made++ { // one given back lets one more in
		if _, err := o.act(t, &o.bob, GrantAct{Act: GrantRevoke, ID: first}, at); err != nil {
			t.Fatal(err)
		}
		id, err := ask(&o.bob, at, "web")
		if err != nil {
			t.Fatalf("after one given back, request %d: %v", made+1, err)
		}
		first = id
	}
	if _, err := o.act(t, &o.bob, GrantAct{Act: GrantRevoke, ID: first}, at); err != nil {
		t.Fatal(err)
	}
	if _, err := ask(&o.bob, at, "web"); err == nil || !strings.Contains(err.Error(), "the most one makes") {
		t.Fatalf("request %d of the day: %v", MaxRequestsADay+1, err)
	}
	for _, r := range o.iss.grants.reqs { // a day later; bob's certificate would have ended
		r.void = at
	}
	if _, err := ask(&o.bob, at, "web"); err != nil {
		t.Fatalf("the next day: %v", err)
	}
}

// The holder of a code that is spent, who may name any machine, has its
// refusals counted as one sender's.
func TestASpentCodesRefusalsAreOneSenders(t *testing.T) {
	t.Parallel()
	o := newLogOrg(t)
	ck := o.code(t, o.owner, "db")
	if _, _, err := o.redeem(t, ck, "db-1"); err != nil {
		t.Fatal(err)
	}
	from := len(o.lines)
	for n := range maxSenderRefusals + 20 {
		if _, _, err := o.redeem(t, ck, fmt.Sprintf("name-%d", n)); !errors.Is(err, ErrRefused) {
			t.Fatalf("redeem %d of a spent code: %v", n, err)
		}
	}
	if n := len(o.lines) - from; n != maxSenderRefusals {
		t.Fatalf("a spent code's refusals left %d lines, want %d", n, maxSenderRefusals)
	}
}

// Day after day of requests given back: once those whose access has not ended
// are MaxOutstanding, the next is refused, and the CRL still fits the relay's
// copy. When their time is over they leave the CRL and the person asks again.
func TestAMembersGivenBackRequestsFitTheCopy(t *testing.T) {
	t.Parallel()
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	n := 0
	round := func() error { // one request for the longest time, given back at once
		n++
		id := fmt.Sprintf("back-%04d", n)
		if _, err := o.act(t, &o.bob, GrantAct{Act: GrantAsk, ID: id, Where: "machine:crm", Service: "web", ForS: int64(MaxGrantFor / time.Second)}, at); err != nil {
			return err
		}
		_, err := o.act(t, &o.bob, GrantAct{Act: GrantRevoke, ID: id}, at)
		return err
	}
	var err error
	for err == nil && n <= 4*MaxRequestsADay {
		if err = round(); err != nil && strings.Contains(err.Error(), "the most one makes") {
			for _, r := range o.iss.grants.reqs { // the next day; bob's certificate would have ended
				r.void = at
			}
			err = round()
		}
	}
	if err == nil || !strings.Contains(err.Error(), "access has not ended") || n > MaxOutstanding+3 {
		t.Fatalf("after %d requests given back: %v", n, err)
	}
	size := func(at time.Time) (entries, bytes int) {
		t.Helper()
		der, err := o.iss.CRL(at)
		if err != nil {
			t.Fatal(err)
		}
		l, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(orgid.CRLMessage{CRL: der, Issuer: o.iss.Cert().Raw})
		if err != nil {
			t.Fatal(err)
		}
		return len(l.RevokedCertificateEntries), len(b)
	}
	if e, b := size(at); e < MaxOutstanding || 2*b > orgid.MaxCRLCopy {
		t.Errorf("one person's %d entries take %d bytes of the copy's %d: with a grant's serial beside each they do not fit", e, b, orgid.MaxCRLCopy)
	}
	end := at.Add(MaxGrantFor + ClockSkew)
	if e, _ := size(end.Add(-time.Second)); e < MaxOutstanding-MaxRequestsADay {
		t.Errorf("%d entries left a second before the first can have ended", e)
	}
	for _, r := range o.iss.grants.reqs {
		r.void = at
	}
	if e, _ := size(end); e != 0 {
		t.Errorf("%d entries still listed once no grant of them can stand", e)
	}
	at = at.Add(time.Second)
	for _, r := range o.iss.grants.reqs {
		r.void = at.Add(-MaxGrantFor - ClockSkew)
	}
	if err := round(); err != nil {
		t.Errorf("once their time is over: %v", err)
	}
}

// What a stolen machine asked is not held against its person once the machine
// is revoked: the person's new one asks at once.
func TestAStolenMachinesRequestsAreNotItsPersons(t *testing.T) {
	t.Parallel()
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	other := o.member(t, "bob-new", "bob@acme.com", "web")
	for n := range MaxOutstanding {
		id := fmt.Sprintf("stolen-%04d", n)
		if _, err := o.act(t, &o.bob, GrantAct{Act: GrantAsk, ID: id, Where: "machine:crm", Service: "web", ForS: int64(MaxGrantFor / time.Second)}, at); err != nil {
			t.Fatal(err)
		}
		if _, err := o.act(t, &o.bob, GrantAct{Act: GrantRevoke, ID: id}, at); err != nil {
			t.Fatal(err)
		}
		o.iss.grants.reqs[id].void = at // the day after, for the day's bound
	}
	ask := func(id string) error {
		_, err := o.act(t, &other, GrantAct{Act: GrantAsk, ID: id, Where: "machine:crm", Service: "web", ForS: 3600}, at)
		return err
	}
	if err := ask("before-0001"); err == nil || !strings.Contains(err.Error(), "access has not ended") {
		t.Fatalf("while the machine counts: %v", err)
	}
	if err := o.iss.Revoke("bob-mac", at); err != nil {
		t.Fatal(err)
	}
	if err := ask("after-0001"); err != nil {
		t.Errorf("the stolen machine is revoked, and its person still asks for nothing: %v", err)
	}
}
