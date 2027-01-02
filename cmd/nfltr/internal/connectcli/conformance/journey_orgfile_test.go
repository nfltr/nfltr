// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"os"
	"strings"
	"testing"
)

// An organisation kept in one file, on real binaries: export, a person and
// their rule added to the file and applied with one question and one
// passphrase, the same file on the member's machine, and --prune, which takes
// back what the file leaves out once it is typed.
func TestJourneyOrgFile(t *testing.T) {
	t.Parallel()
	if os.Getenv("NFLTR_JOURNEY") != "1" {
		t.Skip("the organisation's file runs with NFLTR_JOURNEY=1 (make test-journey)")
	}
	tm := newTeam(t)
	ana := tm.machine("ana-laptop", "home")
	tm.serve(tm.home, "notes", journeyGoal, "")
	before := tm.ok(tm.home, "org", "export")
	first := writeFile(t, tm.home.home, "first.yaml", before)
	tm.says(tm.ok(tm.home, "org", "diff", first), "are the same")

	want := strings.NewReplacer(
		"people: []\n", "people:\n  - email: ana@example.com\n    role: member\n    groups:\n      - dev\n",
		"rules:\n", "rules:\n  - who: person:ana@example.com\n    use: machine:home/notes\n").Replace(before)
	file := writeFile(t, tm.home.home, "org.yaml", want)
	tm.says(tm.ok(tm.home, "org", "diff", "--check", file), "people: 1")
	tm.refused(tm.home, []string{"org", "diff", file}, "invite ana@example.com as a member", "let ana@example.com use home/notes")
	tm.refused(tm.home, []string{"org", "apply", file}, "say which with --sign-in", "nothing was signed") // the relay's sign-in made one too
	out, err := tm.runTyped("passphrase", tm.home, "y\n"+journeyPass+"\n", "org", "apply", "--sign-in", "dev", file)
	if err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	tm.joins(tm.home, ana, "ana@example.com", out)
	if why := tm.pipe(ana, "home/notes", true); why != "" {
		t.Fatalf("ana does not reach what the file lets them use: %s", why)
	}
	tm.says(tm.ok(tm.home, "org", "diff", file), "are the same")
	theirs := writeFile(t, ana.home, "org.yaml", want)
	tm.says(tm.ok(ana, "org", "diff", theirs), "are the same")

	if out, err := tm.runTyped("passphrase", tm.home, "y\n", "org", "apply", "--prune", first); err == nil {
		t.Fatalf("a yes removes a person\n%s", out)
	}
	if out, err = tm.runTyped("passphrase", tm.home, "remove ana@example.com, remove 1 rule\n"+journeyPass+"\n", "org", "apply", "--prune", first); err != nil {
		t.Fatalf("apply --prune: %v\n%s", err, out)
	}
	tm.says(tm.ok(tm.home, "org", "diff", first), "are the same")
	if why := tm.pipe(ana, "home/notes", true); why == "" {
		t.Fatal("ana still reaches home/notes")
	}
}
