// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// nfltr access log and nfltr org audit-sink: bob's session to
// db-1/web, admitted by the grant alice approved, is audited by db-1 (its
// open and close), shipped by db-1's keeper through the relay to the
// issuer, and nfltr access log on the issuer's machine shows it, by its
// grant, filtered and as JSON; an edit of the issuer's copy is a finding
// (exit 1); the sink takes the lines.
func TestAccessLogShowsAGrantSession(t *testing.T) {
	h, relay := grantSetup(t)
	db := h.joinPerson(t, relay, "db-1", "")
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	if code, _, errs := h.access("approvers", "db-1/web", "alice@example.com"); code != 0 {
		t.Fatalf("approvers: %s", errs)
	}
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })
	_, out, _ := bob.access("request", "db-1/web", "--for", "1h")
	id := requestID.FindStringSubmatch(out)[1]
	waitFor(t, "the status lists the request", func() bool { _, out, _ := alice.access("grants"); return strings.Contains(out, id) })
	if code, _, errs := alice.access("approve", "--yes", id); code != 0 {
		t.Fatalf("approve: %s", errs)
	}
	waitFor(t, "bob's machine holds the grant", func() bool { _, out, _ := bob.access("grants"); return strings.Contains(out, "grant ") })

	// bob opens db-1/web: db-1's machine admits him by the grant alone (no
	// rule names him) and audits the session.
	bm, err := orgid.Load(filepath.Join(bob.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := bm.ClientCertificate("web", "machine:db-1")(nil)
	if err != nil || len(c.Certificate) != 3 {
		t.Fatalf("bob's session presents %d certificates (%v)", len(c.Certificate), err)
	}
	var certs []*x509.Certificate
	for _, der := range c.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, cert)
	}
	dm, err := orgmachine.Open(filepath.Join(db.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dm.TakeSequenced(h.memberLines(t), h.memberCheckpoint(t)); err != nil { // the log the issuer publishes, as db-1's keeper takes it
		t.Fatal(err)
	}
	if _, err := dm.CheckClient(certs, []string{"web"}, time.Now()); err != nil {
		t.Fatalf("db-1 refuses bob's grant: %v", err)
	}
	opened := time.Now()
	end, err := dm.Audit(certs, "web", []string{"web"}, opened)
	if err != nil {
		t.Fatal(err)
	}
	end(orgaudit.End{Closed: opened.Add(90 * time.Second), In: 300, Out: 4000, Reason: orgaudit.ReasonClosed, Path: "relayed"})
	ctx, cancel := context.WithCancel(context.Background())
	kept := make(chan struct{})
	go func() {
		defer close(kept)
		orgenrol.Keeper{Mailbox: relay, Machine: dm, Logger: slog.New(slog.DiscardHandler), RetryWait: 10 * time.Millisecond}.Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-kept })

	want := "db-1/web  bob@example.com (bob-mac) groups web  by grant " + id + " by alice@example.com  1m30s in 300 out 4000 closed relayed"
	waitFor(t, "the issuer's log shows the session", func() bool { _, out, _ := h.access("log"); return strings.Contains(out, want) })
	if code, out, errs := h.access("log", "--service", "ssh"); code != 0 || out != "" {
		t.Errorf("--service ssh: %d %q %s", code, out, errs)
	}
	if code, out, _ := h.access("log", "--person", "bob@example.com", "--since", "1h", "--json"); code != 0 {
		t.Errorf("--json: exit %d", code)
	} else {
		var v orgenrol.AuditView
		if err := json.Unmarshal([]byte(out), &v); err != nil || len(v.Sessions) != 1 || v.Sessions[0].Close == nil || v.Sessions[0].Open.By != "grant "+id+" by alice@example.com" || v.Findings == nil || len(v.Findings) != 0 {
			t.Errorf("--json: %v %s", err, out)
		}
	}
	if code, _, errs := h.access("log", "--since", "yesterday"); code != 2 || !strings.Contains(errs, "RFC 3339") {
		t.Errorf("a bad --since: %d %s", code, errs)
	}

	// The sink takes every line, from the first.
	sink := filepath.Join(t.TempDir(), "audit.ndjson")
	if out := h.ok("audit-sink", "set", sink); !strings.Contains(out, "audit.sink "+sink) {
		t.Fatalf("audit-sink set: %q", out)
	}
	if out := h.ok("audit-sink"); out != "audit.sink "+sink+"\n" {
		t.Errorf("audit-sink: %q", out)
	}
	waitFor(t, "the sink holds the two lines", func() bool { b, _ := os.ReadFile(sink); return bytes.Count(b, []byte("\n")) == 2 })
	if code, _, errs := h.run("", "audit-sink", "set", "http://example.com/in"); code != 1 || !strings.Contains(errs, "https") {
		t.Errorf("a plain http sink: %d %s", code, errs)
	}
	h.ok("audit-sink", "off")

	// An edit of the issuer's copy is a finding, exit 1.
	f := filepath.Join(h.env.dir, orgenrol.SessionsFile)
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, bytes.Replace(b, []byte(`"out":4000`), []byte(`"out":40`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := h.access("log"); code != 1 || !strings.Contains(out, "findings:\n  machine db-1: bad signature at seq 2") || !strings.Contains(errs, "the audit has findings") {
		t.Errorf("an edited line: %d %q %s", code, out, errs)
	}
}

// A session closed lost (its serving process ended without closing it,
// relay orgaudit.ReasonLost) shows no byte counts: they are unknown, not
// zero.
func TestAccessLogLostSessionShowsNoCounts(t *testing.T) {
	at := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	open := orgaudit.Record{Service: "pg", Who: orgaudit.Who{Name: "ci-1"}, By: "rule group:ops machine:db pg", Opened: at}
	lost := open
	lost.Reason, lost.MS = orgaudit.ReasonLost, 90_000
	got := sessionLine(orgenrol.AuditSession{Machine: "db-1", Open: open, Close: &lost}, nil)
	if !strings.HasSuffix(got, "lost after 1m30s (the serving process ended without closing it)") || strings.Contains(got, " in 0 ") {
		t.Fatalf("a lost session: %q", got)
	}
}

// A session whose client went without an end says that nothing more is
// known of why, never that it was revoked.
func TestAccessLogCutSessionSaysWhatIsKnown(t *testing.T) {
	t.Parallel()
	open := orgaudit.Record{Service: "pg", Who: orgaudit.Who{Name: "ci-1"}, By: "rule group:ops machine:db pg", Opened: time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)}
	cut := open
	cut.Reason, cut.MS, cut.In, cut.Out, cut.Path = orgaudit.ReasonCut, 1500, 5, 6, "relayed"
	got := sessionLine(orgenrol.AuditSession{Machine: "db-1", Open: open, Close: &cut}, nil)
	if !strings.HasSuffix(got, "1.5s in 5 out 6 cut relayed (its client went without an end: stopped, or its connection lost)") {
		t.Fatalf("a cut session: %q", got)
	}
}

// A refused client (relay orgaudit.KindRefused: no session) is one line
// naming who, the service and why, with the refusals the machine counted
// and did not write; the time filters read its time.
func TestAccessLogShowsARefusal(t *testing.T) {
	at := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	r := orgaudit.Record{Kind: orgaudit.KindRefused, Service: "pg", Who: orgaudit.Who{Name: "nfltr-2", Person: "bob@example.com", Groups: []string{"staff"}},
		Opened: at, Reason: "no access rule lets nfltr-2 use db-1/pg"}
	s := orgenrol.AuditSession{Machine: "db-1", Open: r}
	if got, want := sessionLine(s, nil), "2026-11-28T09:00:00Z  db-1/pg  bob@example.com (nfltr-2) groups staff  refused: no access rule lets nfltr-2 use db-1/pg"; got != want {
		t.Fatalf("a refusal:\n got %q\nwant %q", got, want)
	}
	s.Open.Repeats = 4
	if got := sessionLine(s, nil); !strings.HasSuffix(got, "refused: no access rule lets nfltr-2 use db-1/pg (4 more since the line before)") {
		t.Fatalf("a refusal with repeats: %q", got)
	}
	for _, c := range []struct {
		f    auditFilter
		keep bool
	}{
		{auditFilter{person: "bob@example.com", service: "pg", machine: "db-1"}, true},
		{auditFilter{since: at.Add(time.Minute)}, false},
		{auditFilter{since: at.Add(-time.Minute), until: at.Add(time.Minute)}, true},
		{auditFilter{until: at.Add(-time.Minute)}, false},
	} {
		if c.f.keeps(s) != c.keep {
			t.Errorf("%+v keeps %v, want %v", c.f, !c.keep, c.keep)
		}
	}
}

// memberCerts is m's client chain for service on db-1, as its session
// presents it.
func memberCerts(t *testing.T, m *harness, service string) []*x509.Certificate {
	t.Helper()
	id, err := orgid.Load(filepath.Join(m.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := id.ClientCertificate(service, "machine:db-1")(nil)
	if err != nil {
		t.Fatal(err)
	}
	var certs []*x509.Certificate
	for _, der := range c.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, cert)
	}
	return certs
}

// Refusals at once against one serving machine (a client refused two
// services, another with no rule, a revoked one; three in a second once
// left no record) are each one line with the check's reason, shipped to the issuer, and nfltr access
// log shows every one (relay orgaudit TestRefusalBurstEachTold: a
// client's burst within a minute is one more line when the minute is up).
func TestAccessLogShowsEveryRefusal(t *testing.T) {
	h, relay := grantSetup(t)
	db := h.joinPerson(t, relay, "db-1", "")
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	carol := h.joinPerson(t, relay, "carol-mac", "carol@example.com")
	eve := h.joinPerson(t, relay, "eve-mac", "eve@example.com")
	dm, err := orgmachine.Open(filepath.Join(db.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	type try struct {
		who     *harness
		service string
		person  string
	}
	tries := []try{{bob, "web", "bob@example.com"}, {bob, "ssh", "bob@example.com"}, {carol, "web", "carol@example.com"}, {eve, "web", "eve@example.com"}}
	certs := make([][]*x509.Certificate, len(tries))
	for i, c := range tries {
		certs[i] = memberCerts(t, c.who, c.service)
	}
	if err := h.revoke(certs[3][0].Subject.CommonName); err != nil {
		t.Fatal(err)
	}
	crl, err := os.ReadFile(filepath.Join(h.env.dir, orgissuer.CRLFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dm.TakeCRL(crl, certs[3][1].Raw, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := dm.TakeSequenced(h.memberLines(t), h.memberCheckpoint(t)); err != nil {
		t.Fatal(err)
	}
	why := make([]string, len(tries))
	var wg sync.WaitGroup
	for i, c := range tries {
		wg.Go(func() {
			now := time.Now()
			_, err := dm.CheckClient(certs[i], []string{"web", "ssh"}, now)
			if err == nil {
				t.Errorf("db-1 admits %s to %s", c.person, c.service)
				return
			}
			why[i] = err.Error()
			dm.AuditRefused(certs[i], c.service, err, now)
		})
	}
	wg.Wait()
	if !strings.Contains(why[3], "revoked") {
		t.Errorf("eve's refusal: %q, want her revocation", why[3])
	}
	ctx, cancel := context.WithCancel(context.Background())
	kept := make(chan struct{})
	go func() {
		defer close(kept)
		orgenrol.Keeper{Mailbox: relay, Machine: dm, Logger: slog.New(slog.DiscardHandler), RetryWait: 10 * time.Millisecond}.Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-kept })
	waitFor(t, "the issuer's log shows every refusal", func() bool {
		_, out, _ := h.access("log")
		return strings.Count(out, "refused: ") == len(tries)
	})
	_, out, _ := h.access("log")
	for i, c := range tries {
		if n := strings.Count(out, "db-1/"+c.service+"  "+c.person+" ("+certs[i][0].Subject.CommonName+") groups web  refused: "+why[i]+"\n"); n != 1 {
			t.Errorf("%s refused %s: %d lines, want 1:\n%s", c.person, c.service, n, out)
		}
	}
}

// A member's machine writes its own records: what it names a service, and why
// it refused a client, are its words, and each stays one line of the log.
func TestAccessLogIsOneLineARecord(t *testing.T) {
	//serial: the grant harness runs an issuer on the real clock
	const forged = "\r\x1b[2K\n2026-11-28T09:00:00Z  db-1/web  eve@example.com\u202e"
	h, relay := grantSetup(t)
	db := h.joinPerson(t, relay, "db-1", "")
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	dm, err := orgmachine.Open(filepath.Join(db.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	certs := memberCerts(t, bob, "web")
	dm.AuditRefused(certs, "web"+forged, errors.New("no rule"), time.Now())
	dm.AuditRefused(certs, "ssh", errors.New("no rule"+forged), time.Now())
	ctx, cancel := context.WithCancel(t.Context())
	kept := make(chan struct{})
	go func() {
		defer close(kept)
		orgenrol.Keeper{Mailbox: relay, Machine: dm, Logger: slog.New(slog.DiscardHandler), RetryWait: 10 * time.Millisecond}.Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-kept })
	var out string
	waitFor(t, "the issuer's log shows both", func() bool { _, out, _ = h.access("log"); return strings.Count(out, "refused: ") == 2 })
	if n := strings.Count(out, "\n"); n != 2 || rawTerminal(strings.ReplaceAll(out, "\n", " ")) {
		t.Errorf("2 records are %d lines: %q", n, out)
	}
}

// A session on a grant to another organisation says this machine's name for
// it, as the request and the grant did, with the organisation id; one it has
// no name for, or whose id is another than the named one's, keeps the ids.
func TestAccessLogSaysTheVendorsName(t *testing.T) {
	t.Parallel()
	o := orgaudit.Record{Service: "pg", Who: orgaudit.Who{Name: "eng-1", Person: "bo@vendor.example"}, By: "grant xreq-1 by ana@example.com for log-v (o-vendor)", Opened: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}
	s := orgenrol.AuditSession{Machine: "db-1", Open: o}
	names := map[string]vendorName{"log-v": {ID: "o-vendor", Name: "Acme support"}}
	if got := sessionLine(s, names); !strings.Contains(got, "by grant xreq-1 by ana@example.com for Acme support (your name for organisation o-vendor)  open") {
		t.Errorf("a named vendor's session: %s", got)
	}
	for what, names := range map[string]map[string]vendorName{"no name": nil, "another id under it": {"log-v": {ID: "o-other", Name: "Acme support"}}, "another organisation's": {"log-w": {ID: "o-vendor", Name: "Acme support"}}} {
		if got := sessionLine(s, names); !strings.Contains(got, "for log-v (o-vendor)  open") {
			t.Errorf("%s: %s", what, got)
		}
	}
	s.Open.By = "rule person:for log-v (o-vendor) pg"
	if got := sessionLine(s, names); !strings.Contains(got, "by "+s.Open.By) {
		t.Errorf("a rule's session: %s", got)
	}
}

// --since and --until count days and weeks back too.
func TestParseWhenTakesDays(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	if at, err := parseWhen("2d", now); err != nil || !at.Equal(now.Add(-48*time.Hour)) {
		t.Errorf("2d back: %v, %v", at, err)
	}
	if _, err := parseWhen("yesterday", now); err == nil || !strings.Contains(err.Error(), "24h, 2d or 1w") {
		t.Errorf("yesterday: %v", err)
	}
}
