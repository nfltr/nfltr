// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import "testing"

// A policy without rules admits nobody, to anything: an empty list is no
// "everything goes" (mutant no-rules-admit-all).
func TestAPolicyWithoutRulesAdmitsNobody(t *testing.T) {
	t.Parallel()
	self := Checked{Name: "web", Groups: []string{everyGroup, "web"}}
	for name, p := range map[string]Policy{
		"the zero policy": {},
		"an empty list":   {Number: 2, Rules: []Rule{}},
		"approvers alone": {Number: 3, Approvers: []Approver{{Where: "group:web", Service: "pg", People: []string{"alice@example.com"}}}},
	} {
		for _, c := range []Checked{{}, self, {Name: "cli", Groups: []string{everyGroup}, Person: "alice@example.com"}} {
			for _, service := range []string{"", "pg", "ssh", AnyService} {
				if p.Admits(c, self, service) {
					t.Errorf("%s admits %+v to %q", name, c, service)
				}
			}
		}
	}
}
