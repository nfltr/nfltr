// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// What this machine asked a customer, and what became of it, is told from
// its own record: whom a request waits on and since when, with nothing to
// ask again; when a grant ended or was revoked, a request denied or left
// unanswered, with the command that asks again.
func TestAskedRequestSaysWhatBecameOfIt(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	const again = "nfltr access request site-1/console --org o-cust --reason WHY"
	ask := func(change func(*CrossAsk)) CrossAsk {
		a := CrossAsk{Org: "o-cust", ID: "r-1", Where: "site-1", Service: "console", ForS: 600, Reason: "INC-1", At: at}
		change(&a)
		return a
	}
	for _, c := range []struct {
		name  string
		a     CrossAsk
		after time.Duration
		state string
		want  []string
		again bool
	}{
		{"asked by an invite", ask(func(a *CrossAsk) { a.Approver = "ann@cust.example" }), time.Minute, AskWaiting,
			[]string{"request r-1 is waiting on approver (ann@cust.example of organisation o-cust) since 2026-12-28T09:00:00Z", "nfltr access approve r-1", "until 2026-12-29T09:00:00Z"}, false},
		{"asked by the id", ask(func(*CrossAsk) {}), time.Minute, AskWaiting, []string{"waiting on approver (an approver organisation o-cust named for site-1/console) since 2026-12-28T09:00:00Z"}, false},
		{"unanswered", ask(func(*CrossAsk) {}), orgpki.OrderLife, AskLapsed, []string{"nobody answered request r-1 by 2026-12-29T09:00:00Z"}, true},
		{"denied", ask(func(a *CrossAsk) { a.Denied = at.Add(time.Minute) }), time.Hour, AskDenied, []string{"organisation o-cust denied request r-1"}, true},
		{"in force", ask(func(a *CrossAsk) { a.Until = at.Add(10 * time.Minute) }), 9 * time.Minute, AskGranted, nil, false},
		{"ended", ask(func(a *CrossAsk) { a.Until = at.Add(10 * time.Minute) }), 10 * time.Minute, AskEnded, []string{"grant ended 2026-12-28T09:10:00Z; run " + again}, true},
		{"revoked", ask(func(a *CrossAsk) { a.Until, a.Revoked = at.Add(time.Hour), at.Add(time.Minute) }), 2 * time.Minute, AskRevoked, []string{"organisation o-cust revoked the grant at 2026-12-28T09:01:00Z"}, true},
		{"never sent", ask(func(a *CrossAsk) { a.Unsent = true }), time.Minute, AskUnsent, nil, false},
	} {
		now := at.Add(c.after)
		if got := c.a.State(now); got != c.state {
			t.Errorf("%s: state %q, want %q", c.name, got, c.state)
		}
		got := c.a.Refused(now)
		if c.want == nil && got != "" {
			t.Errorf("%s: %q, want nothing said", c.name, got)
		}
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q, want %q", c.name, got, w)
			}
		}
		if strings.Contains(got, again) != c.again {
			t.Errorf("%s: %q names the command that asks again: %v, want %v", c.name, got, !c.again, c.again)
		}
	}
}

// Each request that waits for the service has its approver's line; one
// answered, lapsed, of another service or of another organisation has none
// there.
func TestApprovalsNameEveryWaitingRequest(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	ask := func(org, id, service string, at time.Time) CrossAsk {
		return CrossAsk{Org: org, ID: id, Where: "site-1", Service: service, At: at}
	}
	denied := ask("o-cust", "r-3", "console", at)
	denied.Denied = at
	asks := []CrossAsk{ask("o-cust", "r-1", "console", at), ask("o-cust", "r-2", "console", at), denied,
		ask("o-cust", "r-4", "console", at.Add(-orgpki.OrderLife)), ask("o-cust", "r-5", "other", at), ask("o-else", "r-6", "console", at)}
	got := approvals(asks, asks[0], at.Add(time.Minute))
	if want := []string{"nfltr access approve r-1", "nfltr access approve r-2"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
	if got, want := SendApprover(got...), "\n  nfltr access approve r-1\n  nfltr access approve r-2\n"; !strings.HasSuffix(got, want) {
		t.Errorf("%q, want each on a line of its own", got)
	}
}

// The record outlives the relay's copy: a denial and a grant's end are
// kept once read, a request is one entry however often it is written, and
// a line with no details (an older nfltr's) still names the answer box and
// describes nothing.
func TestCrossAsksKeepWhatWasLearned(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, CrossRequestsFile), []byte("o-cust r-old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	for _, a := range []CrossAsk{
		{Org: "o-cust", ID: "r-1", Where: "site-1", Service: "console", Reason: "two words\nand a line", At: at},
		{Org: "o-cust", ID: "r-2", Where: "site-1", Service: "console", At: at.Add(time.Minute)},
		{Org: "o-else", ID: "r-3", Where: "site-1", Service: "console", At: at.Add(2 * time.Minute)},
	} {
		if err := AddCrossRequest(dir, a); err != nil {
			t.Fatal(err)
		}
	}
	name := svcname.Name{Where: "site-1", Service: "console"}
	now := at.Add(5 * time.Minute)
	if a, ok := askOf(CrossAsks(dir), "o-cust", name, now); !ok || a.ID != "r-2" {
		t.Errorf("two wait: %+v %v, want the last made, r-2", a, ok)
	}
	if _, ok := askOf(CrossAsks(dir), "o-cust", svcname.Name{Where: "site-1", Service: "other"}, now); ok {
		t.Error("a service nobody asked for has a request")
	}
	if a, ok := askOf([]CrossAsk{
		{Org: "o-cust", ID: "r-1", Where: "site-1", Service: "console", At: at},
		{Org: "o-cust", ID: "r-2", Where: "site-1", Service: "console", At: at.Add(time.Minute), Denied: at.Add(2 * time.Minute)},
	}, "o-cust", name, now); !ok || a.ID != "r-1" {
		t.Errorf("r-1 waits, r-2 (made later) denied: %+v, want the one that waits", a)
	}
	until := at.Add(10 * time.Minute)
	grant := CustomerGrant{GrantAct: orgpki.GrantAct{ID: "r-1", Until: until.Add(700 * time.Millisecond)}} // it ends on the whole second
	for range 2 {                                                                                          // read again: nothing new is written
		if err := recordAnswers(dir, "o-cust", []string{"r-2", "r-3", "r-old"}, []CustomerGrant{grant}, now); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, CrossRequestsFile))
	if err != nil || strings.Count(string(data), "\n") != 6 {
		t.Errorf("%d lines (%v), want 4 requests and 2 answers:\n%s", strings.Count(string(data), "\n"), err, data)
	}
	asks := CrossAsks(dir)
	if len(asks) != 4 || asks[1].Reason != "two words\nand a line" || !asks[1].Until.Equal(until) || asks[2].State(now) != AskDenied || asks[3].State(now) != AskWaiting {
		t.Fatalf("the record: %+v", asks)
	}
	if ids := crossRequests(dir, "o-cust"); strings.Join(ids, " ") != "r-old r-1 r-2" {
		t.Errorf("the answer boxes read: %q", ids)
	}
	if a, ok := askOf(asks, "o-cust", name, now); !ok || a.ID != "r-1" {
		t.Errorf("r-1 granted, r-2 denied: %+v, want the granted one", a)
	}
	if a, ok := askOf(asks, "", name, until); !ok || a.ID != "r-3" {
		t.Errorf("r-1 ended, r-3 of another organisation waits: %+v, want r-3", a)
	}
	if a, ok := askOf(asks, "o-cust", name, until); !ok || a.State(until) != AskDenied || a.ID != "r-2" {
		t.Errorf("r-1 ended, r-2 (made later) denied: %+v, want the last made", a)
	}
}
