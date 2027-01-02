// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

const guide = "../../web/docs/guides/peer-to-peer-app.md"

// readme is the public tree's, laid over this one from public/.
var readme = func() string {
	if _, err := os.Stat("../../public"); err == nil {
		return "../../public/README.md"
	}
	return "../../README.md"
}()

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- a file of this repository
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The guide's program is the example, which builds outside this module: it
// imports the standard library and this package alone.
func TestGuideExample(t *testing.T) {
	t.Parallel()
	src := read(t, "example/main.go")
	_, code, _ := strings.Cut(src, "// SPDX-License-Identifier: Apache-2.0\n\n")
	code = strings.ReplaceAll(code, "github.com/nfltr/nfltr", "github.com/nfltr/nfltr") // the module as it is published
	if !strings.Contains(read(t, guide), "```go\n"+code+"```\n") {
		t.Errorf("%s does not show send/peer/example/main.go as it is", guide)
	}
	_, program, _ := strings.Cut(code, "package main\n")
	if !strings.Contains(read(t, readme), "```go\npackage main\n"+program+"```\n") {
		t.Errorf("%s does not show send/peer/example/main.go as it is", readme)
	}
	_, kinds, _ := strings.Cut(read(t, "example_test.go"), "\n// serve answers")
	kinds, _, _ = strings.Cut(kinds, "\n}\n")
	if !strings.Contains(read(t, guide), "```go\n// serve answers"+kinds+"\n}\n```\n") {
		t.Errorf("%s does not show example_test.go's serve as it is", guide)
	}
	_, again, _ := strings.Cut(read(t, "example_test.go"), "\n// keep stores")
	again, _, _ = strings.Cut(again, "\n// call sends")
	if !strings.Contains(read(t, guide), "```go\n// keep stores"+again+"```\n") {
		t.Errorf("%s does not show example_test.go's keep and again as they are", guide)
	}
	_, call, _ := strings.Cut(read(t, "example_test.go"), "\n// call sends")
	call, _, _ = strings.Cut(call, "\n// A call's")
	if !strings.Contains(read(t, guide), "```go\n// call sends"+call+"```\n") {
		t.Errorf("%s does not show example_test.go's call as it is", guide)
	}
	for _, want := range []string{
		fmt.Sprintf("at most %d,%03d bytes", MaxDatagram/1000, MaxDatagram%1000),
		fmt.Sprintf("The newest %d wait", datagramsKept),
	} {
		if !strings.Contains(read(t, guide), want) {
			t.Errorf("%s does not say %q", guide, want)
		}
	}
	_, next, _ := strings.Cut(read(t, "example_test.go"), "\n// onward is")
	next, _, _ = strings.Cut(next, "\n// A session")
	if !strings.Contains(read(t, guide), "```go\n// onward is"+next+"```\n") {
		t.Errorf("%s does not show example_test.go's onward as it is", guide)
	}
	const lasts = "A direct session lasts until you close it; on nfltr.xyz a relayed one lasts an hour, and your app is told before it ends."
	if !strings.Contains(read(t, guide), lasts) {
		t.Errorf("%s does not say %q", guide, lasts)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range f.Imports {
		p, _ := strconv.Unquote(i.Path.Value)
		if host, _, _ := strings.Cut(p, "/"); strings.Contains(host, ".") && p != "github.com/nfltr/nfltr/send/peer" {
			t.Errorf("the example imports %s", p)
		}
	}
}

// limitRows is the guide's limits table, from the relay's defaults.
func limitRows(flag func(string) string) []string {
	l := anonshare.DefaultLimits
	return []string{
		fmt.Sprintf("| A code nobody uses | %d minutes |", anonshare.Unclaimed/time.Minute),
		"| A relayed session, from its join | 1 hour |",
		fmt.Sprintf("| Relayed bytes of one session | %s |", anonshare.Size(l.Cap)),
		fmt.Sprintf("| Relayed bytes of one network a day | %s |", anonshare.Size(l.DayBytes)),
		fmt.Sprintf("| Offers from one network an hour | %d |", l.PerHour),
		fmt.Sprintf("| Offers and offered sessions of one network at once | %s |", flag("nf1.anon.source_max")),
		fmt.Sprintf("| Pairings of one network that wait for the other side at once | %s |", flag("nf1.parked.source_max")),
		fmt.Sprintf("| New pairings of one network that wait, after the first %s | 1 an hour |", flag("nf1.parked.new_keys")),
		fmt.Sprintf("| Wrong codes from one network an hour | %d |", l.FailedClaims),
		fmt.Sprintf("| Sessions of all apps at once | a quarter of the relay's (%d of %d) |", l.Sessions/4, l.Sessions),
	}
}

// The guide's limits are the code's, and each setting it names is one.
func TestGuideLimits(t *testing.T) {
	t.Parallel()
	flags := read(t, "../../relaycore/platform/config/config.go")
	flag := func(name string) string {
		m := regexp.MustCompile(`fs\.\w+\("` + regexp.QuoteMeta(name) + `", ([^,]+),`).FindStringSubmatch(flags)
		if m == nil {
			t.Fatalf("no relay setting %s", name)
		}
		return m[1]
	}
	if every := flag("nf1.parked.new_key_every"); every != "time.Hour" {
		t.Errorf("a network brings a new pairing every %s, the guide says an hour", every)
	}
	text := read(t, guide)
	if want := strings.Join(limitRows(flag), "\n") + "\n"; !strings.Contains(text, want) {
		t.Errorf("%s: its limits are not the code's:\n%s", guide, want)
	}
	if l, f := anonshare.DefaultLimits.AppLife, flag("nf1.anon.app_life"); l != time.Hour || f != "time.Hour" {
		t.Errorf("the relay carries a session for %v (%s), the guide says an hour", l, f)
	}
	// TestNoNetwork, TestNoNetworkAnyMore and TestKilled hold a session to these.
	for _, want := range []string{
		fmt.Sprintf("A session goes on after %d seconds without a network", outages[len(outages)-1]/time.Second),
		fmt.Sprintf("the app is told within %d minutes", goneWithin/time.Minute),
		fmt.Sprintf("When the other program is killed, this side is told after about %d seconds", anonshare.PeerLeftAfter/time.Second),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%s does not say %q", guide, want)
		}
	}
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if name, ok := strings.CutPrefix(line, "| `NF1_ANON_"); ok {
			name, _, _ = strings.Cut(name, "`")
			flag("nf1.anon." + strings.ToLower(name))
			n++
		}
	}
	if n < 5 {
		t.Errorf("%s names %d settings", guide, n)
	}
}
