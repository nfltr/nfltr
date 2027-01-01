// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// answers is a store that says what the test last set for each token.
type answers map[string]Purchase

func (a answers) Purchase(_ context.Context, product, token string) (Purchase, error) {
	p := a[token]
	if p.Product != product {
		p.Product = ""
	}
	return p, nil
}

// monthly is an issuer of the two launch products whose keys each sign in
// their own month, from January 2027 on, and the clock it runs by.
func monthly(t *testing.T, store Store, months int) (*Issuer, []SignKey, *time.Time) {
	t.Helper()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var ks []SignKey
	for m := range months {
		from := now.AddDate(0, m, 0)
		k, err := NewSignKey("plus", Month(from), now.AddDate(0, m+2, 0), 50_000_000_000)
		if err != nil {
			t.Fatal(err)
		}
		k.From, k.Until = from, now.AddDate(0, m+1, 0)
		ks = append(ks, k)
	}
	l, err := OpenLedger("")
	if err != nil {
		t.Fatal(err)
	}
	is := NewIssuer(map[string]Store{"play": store}, map[string]map[string]string{"play": {"plus_monthly": "plus", "plus_yearly": "plus"}}, l, map[string]int{"plus": 20}, ks...)
	is.Now = func() time.Time { return now }
	l.Now = is.Now
	return is, ks, &now
}

// take asks for passes of product under k until the issuer gives no more.
func take(t *testing.T, is *Issuer, k SignKey, product, token string, most int) int {
	t.Helper()
	got := 0
	for got < most {
		b, _, err := Request(k.Key, min(7, most-got))
		if err != nil {
			t.Fatal(err)
		}
		_, sigs, err := is.Issue(ctx, "play", product, token, k.ID(), b)
		if errors.Is(err, ErrBudget) || errors.Is(err, ErrKey) || errors.Is(err, ErrNotActive) {
			return got
		}
		if err != nil {
			t.Fatal(err)
		}
		got += len(sigs)
	}
	return got
}

// A yearly subscription is one purchase for its year: 20 new passes under
// each month's key, 12 times. What a month left is not carried over, and
// neither last month's key nor next month's gives more.
func TestAYearlySubscriptionsMonths(t *testing.T) {
	t.Parallel()
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	is, ks, now := monthly(t, answers{"y": {ID: "GPA.year", Product: "plus_yearly", Active: true, Time: start, Ends: start.AddDate(1, 0, 0)}}, 13)
	for m := range 12 {
		*now = start.AddDate(0, m, 0) // the month's first moment
		asked := 100
		if m%3 == 1 {
			asked = 5 // a month that leaves 15
		}
		if m > 0 {
			if n := take(t, is, ks[m-1], "plus_yearly", "y", 100); n != 0 {
				t.Fatalf("month %d: %d passes under the last month's key", m+1, n)
			}
		}
		if n := take(t, is, ks[m+1], "plus_yearly", "y", 100); n != 0 {
			t.Fatalf("month %d: %d passes under the next month's key", m+1, n)
		}
		if n := take(t, is, ks[m], "plus_yearly", "y", asked); n != min(asked, 20) {
			t.Fatalf("month %d: %d passes, want %d", m+1, n, min(asked, 20))
		}
		if m%3 == 1 {
			continue
		}
		*now = start.AddDate(0, m+1, 0).Add(-time.Second) // its last
		if n := take(t, is, ks[m], "plus_yearly", "y", 100); n != 0 {
			t.Fatalf("month %d: %d more passes at its end", m+1, n)
		}
	}
}

// One budget a month, whatever happens to the subscription in it: a
// renewal (the same id), a second phone (the same purchase), a switch
// between monthly and yearly and back (new purchases that name the ones
// they replaced).
func TestOneBudgetAcrossASwitch(t *testing.T) {
	t.Parallel()
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	a := answers{"m": {ID: "GPA.m", Product: "plus_monthly", Active: true, Ends: start.AddDate(0, 0, 10)}}
	is, ks, now := monthly(t, a, 2)
	if n := take(t, is, ks[0], "plus_monthly", "m", 6); n != 6 {
		t.Fatal(n)
	}
	a["m"] = Purchase{ID: "GPA.m", Product: "plus_monthly", Active: true, Ends: start.AddDate(0, 1, 10)} // renewed on the 10th
	*now = start.AddDate(0, 0, 11)
	if n := take(t, is, ks[0], "plus_monthly", "m", 6); n != 6 {
		t.Fatal(n)
	}
	y := Purchase{ID: "GPA.y", Older: []string{"GPA.m"}, Product: "plus_yearly", Active: true, Ends: start.AddDate(1, 0, 11)}
	a["y"] = y
	if n := take(t, is, ks[0], "plus_yearly", "y", 5); n != 5 {
		t.Fatalf("after the switch: %d", n)
	}
	// A request that asked the store before the switch, and comes to the
	// ledger after it.
	if n := take(t, is, ks[0], "plus_monthly", "m", 100); n != 0 {
		t.Fatalf("the replaced purchase took %d more", n)
	}
	a["m2"] = Purchase{ID: "GPA.m2", Older: []string{"GPA.y", "GPA.m"}, Product: "plus_monthly", Active: true, Ends: start.AddDate(0, 1, 11)}
	if n := take(t, is, ks[0], "plus_monthly", "m2", 100); n != 3 {
		t.Fatalf("switched back: %d, want the 3 left of 20", n)
	}
	*now = start.AddDate(0, 1, 0)
	if n := take(t, is, ks[1], "plus_monthly", "m2", 100); n != 20 {
		t.Fatalf("the next month: %d, want 20", n)
	}
}

// A request sent on a month's last day whose answer was lost is answered
// in the next: it was counted. One that was never counted is not signed
// by the old key: the app asks anew under the new month's.
func TestALostAnswerAcrossTheMonthsEnd(t *testing.T) {
	t.Parallel()
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	is, ks, now := monthly(t, answers{"y": {ID: "GPA.y", Product: "plus_yearly", Active: true, Ends: start.AddDate(1, 0, 0)}}, 2)
	*now = start.AddDate(0, 1, 0).Add(-time.Second)
	counted, _, _ := Request(ks[0].Key, 4)
	never, _, _ := Request(ks[0].Key, 4)
	ask := func(b [][]byte) (int, error) {
		_, s, err := is.Issue(ctx, "play", "plus_yearly", "y", ks[0].ID(), b)
		return len(s), err
	}
	if n, err := ask(counted); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	*now = start.AddDate(0, 1, 0)
	if n, err := ask(counted); n != 4 || err != nil {
		t.Fatalf("the counted request again: %d, %v", n, err)
	}
	if _, err := ask(never); !errors.Is(err, ErrKey) {
		t.Fatalf("a new request under the old key: %v, want ErrKey", err)
	}
	if n := take(t, is, ks[1], "plus_yearly", "y", 100); n != 20 {
		t.Fatalf("the new month: %d", n)
	}
}

// The question how many passes a purchase was given takes none, however
// often, and names no key; it is the calendar month's by the issuer's clock,
// one number across a switch, and says what a lost answer held.
func TestCountTakesNothing(t *testing.T) {
	t.Parallel()
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	a := answers{"m": {ID: "GPA.m", Product: "plus_monthly", Active: true, Ends: start.AddDate(0, 3, 0)}}
	is, ks, now := monthly(t, a, 2)
	srv := httptest.NewServer(is)
	defer srv.Close()
	post := func(in IssueRequest) (int, IssueResponse) {
		t.Helper()
		in.Store = "play"
		b, _ := json.Marshal(in)
		resp, err := http.Post(srv.URL, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out IssueResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	want := func(when string, in IssueRequest, w Count) {
		t.Helper()
		in.Count, w.Of, w.At = true, 20, now.Unix()
		for range 3 {
			if st, out := post(in); st != http.StatusOK || out.Count == nil || *out.Count != w || len(out.Sigs) != 0 {
				t.Fatalf("%s: HTTP %d, %+v, %d passes; want %+v and none", when, st, out.Count, len(out.Sigs), w)
			}
		}
	}
	m := IssueRequest{Product: "plus_monthly", PurchaseToken: "m"}
	want("a new purchase", m, Count{})
	batch := m
	kid := ks[0].ID()
	batch.Key = kid[:]
	batch.Blinded, _, _ = Request(ks[0].Key, 4)
	want("a batch not counted yet", batch, Count{})
	if st, out := post(batch); st != http.StatusOK || len(out.Sigs) != 4 || out.Count == nil || *out.Count != (Count{Given: 4, Of: 20, At: now.Unix()}) {
		t.Fatalf("the passes: HTTP %d, %d of them, count %+v", st, len(out.Sigs), out.Count)
	}
	want("4 taken", m, Count{Given: 4})
	want("the batch whose answer was lost", batch, Count{Given: 4, Unanswered: 4})
	*now = start.AddDate(0, 1, 0)
	want("the next month", batch, Count{Unanswered: 4})
	*now = start.AddDate(0, 0, 20)

	a["y"] = Purchase{ID: "GPA.y", Older: []string{"GPA.m"}, Product: "plus_yearly", Active: true, Ends: start.AddDate(1, 0, 0)}
	y := IssueRequest{Product: "plus_yearly", PurchaseToken: "y"}
	want("after a switch, before its first passes", y, Count{Given: 4})
	want("the old purchase still", m, Count{Given: 4})
	if n := take(t, is, ks[0], "plus_yearly", "y", 100); n != 16 {
		t.Fatal(n)
	}
	want("all given", y, Count{Given: 20})
	m.Count = true
	if st, _ := post(m); st != http.StatusPaymentRequired {
		t.Fatalf("the replaced purchase: HTTP %d, want 402", st)
	}
	if st, out := post(batch); st != http.StatusOK || len(out.Sigs) != 4 { // its lost answer comes still
		t.Fatalf("the replaced purchase's counted batch: HTTP %d, %d passes", st, len(out.Sigs))
	}
	a["y"] = Purchase{ID: "GPA.y", Product: "plus_yearly", Ends: *now}
	y.Count = true
	if st, _ := post(y); st != http.StatusPaymentRequired {
		t.Fatalf("a refunded purchase: HTTP %d, want 402", st)
	}
}
