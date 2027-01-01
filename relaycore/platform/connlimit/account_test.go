// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connlimit

import (
	"fmt"
	"net"
	"testing"
)

var nat = net.ParseIP("203.0.113.7")

// Open connections: per account and per (account, source); a release
// frees its slot once (spec CountsMatch, mutant release-twice).
func TestAccountsOpenLimits(t *testing.T) {
	t.Parallel()
	a := NewAccounts(Limits{Max: 3, SourceMax: 2})
	r1, _ := a.Admit("acct", nat)
	r2, _ := a.Admit("acct", nat)
	if _, why := a.Admit("acct", nat); why != ReasonAccountSourceConns {
		t.Fatalf("third from one source: %q, want %s", why, ReasonAccountSourceConns)
	}
	r3, why := a.Admit("acct", net.ParseIP("198.51.100.1"))
	if why != "" {
		t.Fatalf("another source: %q", why)
	}
	if _, why := a.Admit("acct", net.ParseIP("198.51.100.2")); why != ReasonAccountConns {
		t.Fatalf("fourth of the account: %q, want %s", why, ReasonAccountConns)
	}
	r1()
	r1() // a second Close frees nothing more
	if _, why := a.Admit("acct", nat); why != "" {
		t.Fatalf("after a release: %q", why)
	}
	if _, why := a.Admit("acct", nat); why != ReasonAccountConns {
		t.Fatalf("a double release freed a second slot: %q", why)
	}
	r2()
	r3()
}

// Two accounts' visitors behind one address have a budget each (spec
// NoAccountStarvesAnother, mutant count-by-ip-only).
func TestAccountsNoAccountStarvesAnother(t *testing.T) {
	t.Parallel()
	a := NewAccounts(Limits{SourceMax: 1, SourceRate: 1, SourceBurst: 1})
	if _, why := a.Admit("one", nat); why != "" {
		t.Fatal(why)
	}
	if _, why := a.Admit("one", nat); why == "" {
		t.Fatal("one over its own limit was admitted")
	}
	if _, why := a.Admit("two", nat); why != "" {
		t.Fatalf("two refused for one's connections: %s", why)
	}
}

// New connections a second, and a plan lowered under buckets already
// made reaches them (spec LimitHolds, mutant cache-stale-plan).
func TestAccountsPlanReachesBuckets(t *testing.T) {
	t.Parallel()
	a := NewAccounts(Limits{Rate: 0.001, Burst: 5})
	for i := range 2 {
		r, why := a.Admit("acct", nat)
		if why != "" {
			t.Fatalf("admission %d: %s", i, why)
		}
		r()
	}
	a.SetPlan(&Limits{Rate: 0.001, Burst: 1})
	r, why := a.Admit("acct", nat)
	if why != "" {
		t.Fatalf("first under the lowered plan: %s", why)
	}
	r()
	if _, why := a.Admit("acct", nat); why != ReasonAccountRate {
		t.Fatalf("second under a plan of burst 1: %q, want %s (the bucket kept the old burst)", why, ReasonAccountRate)
	}
	a.SetPlan(nil)
	if got := a.Limits(); got.Burst != 5 {
		t.Fatalf("SetPlan(nil): %+v, want the default", got)
	}
}

// A refusal by the source bucket spends no token of the account's.
func TestAccountsRefusalSpendsNothing(t *testing.T) {
	t.Parallel()
	a := NewAccounts(Limits{Rate: 0.001, Burst: 2, SourceRate: 0.001, SourceBurst: 1})
	if _, why := a.Admit("acct", nat); why != "" {
		t.Fatal(why)
	}
	if _, why := a.Admit("acct", nat); why != ReasonAccountSourceRate {
		t.Fatalf("got %q, want %s", why, ReasonAccountSourceRate)
	}
	if _, why := a.Admit("acct", net.ParseIP("198.51.100.1")); why != "" {
		t.Fatalf("the refused one spent the account's token: %s", why)
	}
}

// AdmitSpare leaves room for one more in each limit: at 1 it is refused and
// takes nothing, at 2 it is admitted and one more is after it, and the last
// place or token is never its (spec ControlLeavesRoom).
func TestAccountsSpareLeavesRoom(t *testing.T) {
	t.Parallel()
	for reason, limits := range map[string]func(n int) Limits{
		ReasonAccountConns:       func(n int) Limits { return Limits{Max: n} },
		ReasonAccountSourceConns: func(n int) Limits { return Limits{SourceMax: n} },
		ReasonAccountRate:        func(n int) Limits { return Limits{Rate: 0.001, Burst: n} },
		ReasonAccountSourceRate:  func(n int) Limits { return Limits{SourceRate: 0.001, SourceBurst: n} },
	} {
		for n := 1; n <= 2; n++ {
			a := NewAccounts(limits(n))
			if _, why := a.AdmitSpare("acct", nat); n == 1 && why != reason || n == 2 && why != "" {
				t.Errorf("%s of %d: a spare one first: %q", reason, n, why)
			}
			if _, why := a.Admit("acct", nat); why != "" {
				t.Errorf("%s of %d: the one after it is refused: %s", reason, n, why)
			}
		}
		a := NewAccounts(limits(2))
		if _, why := a.Admit("acct", nat); why != "" {
			t.Fatal(why)
		}
		if _, why := a.AdmitSpare("acct", nat); why != reason {
			t.Errorf("a spare one took the last of 2: %q, want %s", why, reason)
		}
		if _, why := a.Admit("acct", nat); why != "" {
			t.Errorf("%s: the last of 2 after a refused spare one: %s", reason, why)
		}
	}
}

// Spare ones spend only the first half of a burst: however many come first,
// half of it admits others, and those admitted together are never more than
// the burst (spec ControlLeavesHalf, mutant control-leaves-one).
func TestAccountsSpareLeavesHalfTheBurst(t *testing.T) {
	t.Parallel()
	for reason, limits := range map[string]func(burst int) Limits{
		ReasonAccountRate:       func(b int) Limits { return Limits{Rate: 1e-6, Burst: b} },
		ReasonAccountSourceRate: func(b int) Limits { return Limits{SourceRate: 1e-6, SourceBurst: b} },
	} {
		for _, tc := range []struct{ burst, spare, others int }{{1, 0, 1}, {2, 1, 1}, {3, 1, 2}, {4, 2, 2}, {5, 2, 3}, {20, 10, 10}} {
			a := NewAccounts(limits(tc.burst))
			count := func(admit func(string, net.IP) (func(), string)) (n int) {
				for range 2 * tc.burst {
					release, why := admit("acct", nat)
					if why == "" {
						release()
						n++
					} else if why != reason {
						t.Fatalf("burst %d: refused by %q, want %s", tc.burst, why, reason)
					}
				}
				return n
			}
			if spare, others := count(a.AdmitSpare), count(a.Admit); spare != tc.spare || others != tc.others {
				t.Errorf("%s: a burst of %d admitted %d spare ones, then %d others, want %d and %d", reason, tc.burst, spare, others, tc.spare, tc.others)
			}
		}
	}
}

func TestAccountsWithoutLimitsAdmit(t *testing.T) {
	t.Parallel()
	var none *Accounts
	if r, why := none.Admit("acct", nat); why != "" || r == nil {
		t.Fatal("nil limiter refused")
	}
	a := NewAccounts(Limits{})
	if r, why := a.Admit("acct", nat); why != "" || r == nil {
		t.Fatal("no limits refused")
	}
	a.SetPlan(&Limits{Max: 1})
	if _, why := a.Admit("", nat); why != "" {
		t.Fatal("no account refused")
	}
}

// The scale of many accounts: 10,000 accounts with visitors from 100,000 addresses.
func BenchmarkAccountsAdmit(b *testing.B) {
	a := NewAccounts(Limits{Max: 1 << 30, Rate: 1e9, Burst: 1 << 30, SourceMax: 1 << 30, SourceRate: 1e9, SourceBurst: 1 << 30})
	accts := make([]string, 10_000)
	for i := range accts {
		accts[i] = fmt.Sprintf("acct-%d@example.com", i)
	}
	ips := make([]net.IP, 100_000)
	for i := range ips {
		ips[i] = net.IPv4(10, byte(i>>16), byte(i>>8), byte(i))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, why := a.Admit(accts[i%len(accts)], ips[i%len(ips)])
		if why != "" {
			b.Fatal(why)
		}
		r()
	}
}

// No plan: what every connection pays on a relay without account limits.
func BenchmarkAccountsAdmitNoLimits(b *testing.B) {
	a := NewAccounts(Limits{})
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r, _ := a.Admit("acct", nat)
		r()
	}
}

// TestAccountsIPv6SourceIsSlash64: the addresses of one IPv6 /64 are one
// source (an attacker with a /64 holds 2^64 addresses), another /64 is
// another (the anonymous
// caps).
func TestAccountsIPv6SourceIsSlash64(t *testing.T) {
	t.Parallel()
	a := NewAccounts(Limits{SourceMax: 1})
	if _, why := a.Admit("acct", net.ParseIP("2001:db8:1:2::1")); why != "" {
		t.Fatal(why)
	}
	if _, why := a.Admit("acct", net.ParseIP("2001:db8:1:2:ffff::9")); why != ReasonAccountSourceConns {
		t.Fatalf("same /64: %q, want %s", why, ReasonAccountSourceConns)
	}
	if _, why := a.Admit("acct", net.ParseIP("2001:db8:1:3::1")); why != "" {
		t.Fatalf("another /64: %q", why)
	}
}
