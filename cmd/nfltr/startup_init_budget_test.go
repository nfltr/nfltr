// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

// Every nfltr process, `nfltr version` as much as an agent or the relay,
// runs the package initialisers of everything nfltr links. Work done there
// (a pattern compiled, a template parsed, one metric registered at a time)
// is paid by every agent start.
// Allocation counts are deterministic for a build, unlike init time, so the
// budget is on what this module's packages allocate while initialising.
// Raise it only with a reason; prefer making the new
// work lazy (sync.OnceValue, internal/platform/lazyregexp).
const (
	ownedInitAllocsBudget = 420
	// 37 KiB: nfltr send and receive (2026-12-09) add no
	// allocation, but the registry's array and the handler map grow a size
	// class (+1312 bytes, inittrace on nfltr version).
	ownedInitBytesBudget = 37 << 10
)

func TestStartupOwnedInitBudget(t *testing.T) {
	checkOwnedInitBudget(t, nfltrtestbin.Build(t))
}

func checkOwnedInitBudget(t *testing.T, bin string) {
	cmd := exec.Command(bin, "version")
	cmd.Env = append(os.Environ(), "GODEBUG=inittrace=1")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("nfltr version: %v\n%s", err, stderr.String())
	}
	pkgs, allocs, bytes := ownedInitCost(stderr.String())
	if len(pkgs) == 0 {
		t.Fatalf("no init trace for this module's packages in:\n%s", stderr.String())
	}
	if allocs > ownedInitAllocsBudget || bytes > ownedInitBytesBudget {
		t.Fatalf("this module's package initialisers allocate %d objects / %d bytes per nfltr process, budget %d / %d; heaviest:\n%s",
			allocs, bytes, ownedInitAllocsBudget, ownedInitBytesBudget, strings.Join(pkgs, "\n"))
	}
}

// ownedInitCost sums the `GODEBUG=inittrace=1` lines of this module's
// packages (and main); pkgs lists them heaviest first.
func ownedInitCost(trace string) (pkgs []string, allocs, bytes int) {
	type cost struct {
		pkg           string
		allocs, bytes int
	}
	var costs []cost
	for line := range strings.Lines(trace) {
		// init <pkg> @<t> ms, <t> ms clock, <n> bytes, <n> allocs
		var c cost
		var at, clock float64
		if _, err := fmt.Sscanf(line, "init %s @%f ms, %f ms clock, %d bytes, %d allocs", &c.pkg, &at, &clock, &c.bytes, &c.allocs); err != nil {
			continue
		}
		if c.pkg != "main" && (!strings.HasPrefix(c.pkg, "github.com/nfltr/nfltr/") || otherTree(c.pkg)) {
			continue
		}
		costs = append(costs, c)
		allocs += c.allocs
		bytes += c.bytes
	}
	sort.Slice(costs, func(i, j int) bool { return costs[i].allocs > costs[j].allocs })
	for _, c := range costs {
		pkgs = append(pkgs, fmt.Sprintf("  %6d allocs %8d bytes  %s", c.allocs, c.bytes, c.pkg))
	}
	return pkgs, allocs, bytes
}
