// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/docs/reference"
	"github.com/nfltr/nfltr/docs/reference/doccheck"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

// dialTargets are the commands that dial a target, each with the parser
// it runs on it: a doc or --help example naming a form
// the parser refuses (laptop.laptop/inbox, inbox@ops) fails.
func dialTargets() map[string]func(string) error {
	dest := func(s string) error { _, err := transportcli.ParseDest(s); return err }
	ssh := func(s string) error { // [user@]<machine>/<service>, as ssh splits it
		if i := strings.LastIndex(s, "@"); i >= 0 && strings.Contains(s[i:], "/") {
			s = s[i+1:]
		}
		return dest(s)
	}
	return map[string]func(string) error{"pipe": dest, "forward": dest, "perf": dest, "cp": dest, "ssh": ssh}
}

// TestHelpExampleTargetsParse: every Examples line of every command's
// --help (all audiences) names its commands, flags and dial targets as
// the binary parses them.
func TestHelpExampleTargetsParse(t *testing.T) {
	check, err := doccheck.FromReference(reference.CLICommands)
	if err != nil {
		t.Fatal(err)
	}
	check.Targets = dialTargets()
	bin := nfltrtestbin.Build(t)
	cmds := docTreeForTest(t).Commands
	helps := make([]string, len(cmds))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, c := range cmds {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			out, _ := exec.Command(bin, append(append([]string(nil), c.Path...), "--help")...).CombinedOutput()
			helps[i] = string(out)
		})
	}
	wg.Wait()
	checked := 0
	for i, c := range cmds {
		if ex := helpExamples(helps[i]); ex != "" {
			checked++
			check.File(c.Name()+" --help Examples", "```\n"+ex+"\n```\n")
		}
	}
	if checked < 12 {
		t.Fatalf("found Examples in only %d of %d --help texts; extraction broke", checked, len(cmds))
	}
	if len(check.Problems) > 0 {
		t.Fatalf("%d --help problems:\n%s", len(check.Problems), strings.Join(check.Problems, "\n"))
	}
}

// helpExamples is the indented lines under each "Examples:" heading of a
// --help text (its line numbers kept: other lines are blank).
func helpExamples(help string) string {
	lines := strings.Split(help, "\n")
	out := make([]string, len(lines))
	in, any := false, false
	for i, l := range lines {
		switch {
		case strings.TrimSpace(l) == "Examples:":
			in = true
		case in && strings.HasPrefix(l, " "):
			out[i], any = l, true
		case strings.TrimSpace(l) != "":
			in = false
		}
	}
	if !any {
		return ""
	}
	return strings.Join(out, "\n")
}
