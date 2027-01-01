// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import "testing"

// A connect: target is a dial name <where>/<service> (or an nf1
// address); the removed forms, <agent> <port> included, are refused.
func TestTCPConnectTarget(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"home/db"}, "home/db"},
		{[]string{"db/pg"}, "db/pg"},
	} {
		got, err := parseTarget(tc.args)
		if err != nil || got.String() != tc.want {
			t.Errorf("%q: %q %v", tc.args, got.String(), err)
		}
	}
	for _, args := range [][]string{
		nil, {"my-db"}, {"my-db", "5432"}, {"m-abc-web", "22"}, {"alice.home/web-2"}, {"my-db", "x"}, {"my-db", "70000"}, {"my-db", "0"}, {"my-db", "022"}, {"home/db", "5432"}, {"home/5432"},
		{"home/"}, {"/db"}, {"home/db/x"}, {"home/DB"}, {"ho me/db"}, {"home/../db"},
		{"pg@db"}, {"pg@db", "5432"}, {"pg@"}, {"@db"}, {"PG@db"}, {"pg@DB"}, {"pg@db/x"}, {"pg@d_b"}, {"a", "b", "c"},
		{"nf1" + "abcdefghijklmnopqrstuvwxyz234567abcdefghijkl", "22"},
	} {
		if got, err := parseTarget(args); err == nil {
			t.Errorf("%q accepted: %q", args, got.String())
		}
	}
}
