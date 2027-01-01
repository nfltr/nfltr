// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package svcname

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, c := range []struct {
		in, want, err string
	}{
		{in: "db/pg", want: "db/pg"},
		{in: "web-1/ssh", want: "web-1/ssh"},
		{in: "pg@db", err: "name a service as <where>/<service>"},
		{in: "alice@web-1/ssh", err: "name a service as"},
		{in: "pg", err: "want one target"},
		{in: "a/b/c", err: "want one target"},
		{in: "web-1.web-1/pg", err: "invalid <where>"},
		{in: "Web/pg", err: "invalid <where>"},
		{in: "/pg", err: "invalid <where>"},
		{in: "db/", err: "invalid service"},
		{in: "db/5432", err: "invalid service"},
		{in: "db/-pg", err: "invalid service"},
	} {
		n, err := Parse(c.in)
		switch {
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("Parse(%q) = %v, %v; want error %q", c.in, n, err, c.err)
		case c.err == "" && (err != nil || n.String() != c.want):
			t.Errorf("Parse(%q) = %v, %v; want %s", c.in, n, err, c.want)
		}
	}
}

func TestDNS(t *testing.T) {
	n := Name{Where: "db", Service: "pg"}
	if got := n.DNS("acme"); got != "pg.db.acme.nfltr.internal" {
		t.Fatalf("DNS = %q", got)
	}
	for _, c := range []struct {
		in       string
		ok       bool
		name, or string
	}{
		{"pg.db.acme.nfltr.internal", true, "db/pg", "acme"},
		{"PG.DB.Acme.nfltr.internal.", true, "db/pg", "acme"},
		{"pg.db.o-abc.nfltr.internal", true, "db/pg", "o-abc"},
		{"db.acme.nfltr.internal", false, "", ""},
		{"x.pg.db.acme.nfltr.internal", false, "", ""},
		{"pg.db.acme.internal", false, "", ""},
		{"1pg.db.acme.nfltr.internal", false, "", ""},
		{"nfltr.internal", false, "", ""},
	} {
		n, org, ok := ParseDNS(c.in)
		if ok != c.ok || (ok && (n.String() != c.name || org != c.or)) {
			t.Errorf("ParseDNS(%q) = %v, %q, %v", c.in, n, org, ok)
		}
	}
}
