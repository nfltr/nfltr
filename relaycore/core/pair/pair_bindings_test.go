// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pair

// The checks spec/proverif/pair_qr.pv relies on, against the real code:
// every mutant the model plants (its NOT:<mutant> lines) has one row here
// that runs the Go test refusing it, or names the code that holds the
// check (pairForeignRows). The test fails when the model's mutants and the
// rows differ, so a check added to the model needs its row
// (`make spec-bindings`).

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

const pairBindModel = "../../spec/proverif/pair_qr.pv"

// pairForeignRows are the model's mutants whose check is not in core/pair:
// no-pake the anon-share mailbox's CPace (not written yet), any-key the
// member log's OpPair (relay client/orglog), no-confirm the join prompt
// (nfltr up).
var pairForeignRows = []string{"no-pake", "any-key", "no-confirm"}

var pairBindings = map[string]func(t *testing.T){
	"no-fp":           TestShownComputerOnlyFingerprintMismatchRefused,
	"unsigned-reveal": TestUnsignedRevealRefused,
	"reveal-first":    TestRevealFirstNoRevealBeforeCommit,
	"fp-words":        TestWordsBindRootAndSession,
}

func TestPairQrModelBindings(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile(pairBindModel)
	if err != nil {
		t.Fatal(err)
	}
	var model []string
	for _, m := range regexp.MustCompile(`\(\* NOT:([a-z-]+) \*\)`).FindAllStringSubmatch(string(src), -1) {
		if !slices.Contains(model, m[1]) {
			model = append(model, m[1])
		}
	}
	var rows []string
	for id := range pairBindings {
		rows = append(rows, id)
	}
	rows = append(rows, pairForeignRows...)
	slices.Sort(model)
	slices.Sort(rows)
	if !slices.Equal(model, rows) {
		t.Fatalf("pair_qr.pv mutants %v, rows %v", model, rows)
	}
	for id, row := range pairBindings {
		t.Run(id, row)
	}
}
