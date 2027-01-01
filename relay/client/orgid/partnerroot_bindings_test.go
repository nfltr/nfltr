// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The bindings of spec/proverif/partnerroot.pv a partner holds: a record
// is taken only when its genesis entry is the one this machine was given
// (BIND:pr.gid: a grant's VOrg, or a record a person imported), or, by
// the organisation's id alone, only when the key that id names signed it
// (BIND:pr.idkey). Each row changes what a relay or a thief of the first
// root can change in an honest record and requires a refusal; the honest
// record passes. The model's other pr.* ids are the record's own
// (client/orglog TestPartnerRootRecordModelBindings). `make
// spec-bindings`.

import (
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/internal/modelbind"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// prRecord: the model's ids whose rows are client/orglog's (one string,
// so client's TestEveryModelBindingHasARow does not take them for rows
// here).
var prRecord = strings.Fields("pr.recovery pr.rotgid")

var prBindings = map[string]func(*testing.T){
	"pr.gid": func(t *testing.T) {
		o := newPartnerOrg(t)
		p := MemoryPartners()
		if _, _, err := p.Take(Pin{Genesis: o.gid}, o.record(t), t0); err != nil {
			t.Fatalf("the honest record: %v", err)
		}
		// A second genesis under the same first root key, and another
		// organisation's whole record: neither is the genesis given.
		other := newPartnerOrg(t)
		for what, r := range map[string]orglog.Record{"a second genesis of the same root key": o.secondGenesis(t), "another organisation's record": other.record(t)} {
			for who, p := range map[string]*Partners{"a machine that holds it": p, "a new machine": MemoryPartners()} {
				if h, moved, err := p.Take(Pin{Genesis: o.gid}, r, t0); err == nil || moved {
					t.Fatalf("%s, %s: taken as %+v", what, who, h)
				}
			}
		}
	},
	"pr.idkey": func(t *testing.T) {
		o := newPartnerOrg(t)
		if _, _, err := MemoryPartners().Take(Pin{ID: o.id}, o.record(t), t0); err != nil {
			t.Fatalf("the honest record on first use: %v", err)
		}
		// Another organisation's record, whose genesis another root key
		// signed, shown for this id.
		other := newPartnerOrg(t)
		p := MemoryPartners()
		if h, moved, err := p.Take(Pin{ID: o.id}, other.record(t), t0); err == nil || moved {
			t.Fatalf("a genesis another root key signed was taken for the id: %+v", h)
		}
		if _, ok := p.Held(o.id); ok {
			t.Fatal("the refused record left the organisation held")
		}
		// A genesis that names this id's root key and that another key
		// signed.
		enc := func(k any) string {
			s, err := orglog.EncodeKey(k)
			check(t, err)
			return s
		}
		body, err := orglog.Body(orglog.Genesis{Name: "acme", Root: enc(o.rootKey.Public()), Recovery: []string{enc(newKey(t).Public()), enc(newKey(t).Public())}, Domains: []string{Domain(o.orgID)}})
		check(t, err)
		forged, err := orglog.Sign(newKey(t), orglog.Entry{V: 1, N: 1, Prev: orglog.ZeroID, Op: orglog.OpGenesis, At: t0.Format("2006-01-02T15:04:05Z07:00"), Body: body})
		check(t, err)
		if h, moved, err := p.Take(Pin{ID: o.id}, orglog.Record{Genesis: forged}, t0); err == nil || moved {
			t.Fatalf("a genesis the id's key did not sign was taken: %+v", h)
		}
	},
}

// TestPartnerRootModelBindings: every pr.* id of partnerroot.pv has its
// row here or in client/orglog, and each passes.
func TestPartnerRootModelBindings(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("../../spec/proverif/partnerroot.pv")
	check(t, err)
	rows := slices.Concat(slices.Collect(maps.Keys(prBindings)), prRecord)
	if err := modelbind.Check(src, regexp.MustCompile(`BIND:(pr\.[a-z]+)`), rows); err != nil {
		t.Fatal(err)
	}
	for id, row := range prBindings {
		t.Run(id, row)
	}
}
