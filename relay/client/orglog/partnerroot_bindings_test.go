// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// The bindings of spec/proverif/partnerroot.pv the member log holds: a
// rotation's record names a root only by a rotate entry under a recovery
// key of the record's own genesis (BIND:pr.recovery) that carries that
// genesis's id (BIND:pr.rotgid). Each row changes what a relay, or a
// thief of the root, can change in an honest record and requires a
// refusal; the honest record passes. The model's other pr.* ids are the
// partner's own (client/orgid TestPartnerRootModelBindings). `make
// spec-bindings`.

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/internal/modelbind"
)

// prLater: the model's ids whose rows are client/orgid's (one string, so
// client's TestEveryModelBindingHasARow does not take them for rows here).
var prLater = strings.Fields("pr.gid pr.idkey")

var partnerRootBindings = map[string]func(t *testing.T){
	"pr.recovery": func(t *testing.T) {
		f, r := rotated(t)
		if _, err := CheckRecord(r); err != nil {
			t.Fatalf("the honest record: %v", err)
		}
		g := f.log.Chain()[0]
		h := newOrg(t)
		for _, line := range [][]byte{
			h.sign(kRoot, OpRotate, Rotate{Root: enc(t, kRoot2)}),  // the root held names its successor
			h.sign(kAdmin, OpRotate, Rotate{Root: enc(t, kRoot2)}), // an admin's key
			h.sign(kIss, OpRotate, Rotate{Root: enc(t, kRoot2)}),   // a key of no entry
		} {
			if at, err := CheckRecord(Record{Genesis: g, Rotate: line}); err == nil {
				t.Fatalf("a rotate entry under a key the genesis names no recovery key was taken: root %s", short(at.Key))
			}
		}
	},
	"pr.rotgid": func(t *testing.T) {
		f, r := rotated(t)
		if _, err := CheckRecord(r); err != nil {
			t.Fatalf("the honest record: %v", err)
		}
		// The owner's other organisation, the same recovery keys: its
		// rotate entry is honest there and is not this log's.
		og, err := Sign(kAna, Entry{V: 1, N: 1, Prev: ZeroID, Op: OpGenesis, At: at, Body: mustBody(t, Genesis{Name: "other", Root: enc(t, kAna), Recovery: []string{enc(t, kRec1), enc(t, kRec2)}, Domains: []string{"example.org"}})})
		if err != nil {
			t.Fatal(err)
		}
		other := &fx{t: t, log: New(id(t, og))}
		if err := other.log.Append(og, t0); err != nil {
			t.Fatal(err)
		}
		theirs := other.sign(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
		if _, err := CheckRecord(Record{Genesis: og, Rotate: theirs}); err != nil {
			t.Fatalf("the other organisation's own record: %v", err)
		}
		if at, err := CheckRecord(Record{Genesis: f.log.Chain()[0], Rotate: theirs}); err == nil {
			t.Fatalf("another member log's rotate entry was taken: root %s", short(at.Key))
		}
	},
}

func TestPartnerRootRecordModelBindings(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("../../spec/proverif/partnerroot.pv")
	if err != nil {
		t.Fatal(err)
	}
	rows := slices.Concat(slices.Collect(func(yield func(string) bool) {
		for k := range partnerRootBindings {
			if !yield(k) {
				return
			}
		}
	}), prLater)
	if err := modelbind.Check(src, regexp.MustCompile(`BIND:(pr\.[a-z]+)`), rows); err != nil {
		t.Fatal(err)
	}
	for id, row := range partnerRootBindings {
		t.Run(id, row)
	}
}
