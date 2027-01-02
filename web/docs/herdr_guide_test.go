// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package docs

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// herdrExample is what the herdr-over-nfltr example in the public examples
// repository runs end to end (its README, desk.yaml and test script); that
// repository's herdr-over-nfltr/test/test_readme.py holds the same list.
// A change to either side changes both.
var herdrExample = []string{
	`agent: desk`,
	`ssh:   { tcp: 2222, e2ee: true }`,
	`pane1: { exec: [herdr, terminal, session, control, "w1:p1"], e2ee: true }`,
	`pane2: { exec: [herdr, terminal, session, control, "w1:p2"], e2ee: true }`,
	`watch1: { exec: [herdr, terminal, session, observe, "w1:p1"], e2ee: true }`,
	`nfltr up -c desk.yaml`,
	`nfltr access allow laptop desk/ssh`,
	`nfltr access allow teammate desk/pane1`,
	`nfltr access allow teammate desk/watch1`,
	`nfltr forward desk/ssh --listen 127.0.0.1:2200`,
	`hc machine add --via "ssh -F ssh_config desk" --name desk`,
	`hc run --on desk "echo hello from desk"`,
	`hc run --on desk --name ticker --bg "while :; do date; sleep 1; done"`,
	`hc ls`,
	`hc attach desk/ticker`,
	`nfltr pipe desk/pane1 | ./pane-view`,
	`nfltr pipe desk/watch1 | ./pane-view`,
	`nfltr access remove laptop desk/ssh`,
	`nfltr machines revoke teammate`,
}

// herdrTopologies is what the same example's test runs of the guide's
// topologies 3, 4, 6 and 7 (test_readme.py's SCRIPT holds it too).
var herdrTopologies = []string{
	`nfltr machines revoke coord`,
	`nfltr access allow desk1 desk2/pane1`,
	`nfltr serve watch1 --agent desk-share --exec --address --address-file`,
	`--new-address`,
	`nfltr access approvers customer-box/pane1`,
	`nfltr access request customer-box/pane1 --for 4h --org`,
	`nfltr access approve`,
	`nfltr access revoke`,
}

// TestHerdrGuideMatchesExample: the herdr guide shows the example's up file
// and commands as the example runs them, and every link of the guide to
// another docs page names a page that exists.
func TestHerdrGuideMatchesExample(t *testing.T) {
	b, err := fs.ReadFile(FS, "guides/herdr.md")
	if err != nil {
		t.Fatal(err)
	}
	guide := string(b)
	for _, line := range append(herdrExample, herdrTopologies...) {
		if !strings.Contains(guide, line) {
			t.Errorf("guides/herdr.md lacks the example's %q", line)
		}
	}
	if !strings.Contains(guide, "herdr-over-nfltr example") {
		t.Error("guides/herdr.md does not name the herdr-over-nfltr example")
	}
	for _, m := range regexp.MustCompile(`\]\(/docs/guides/([a-z0-9-]+)\)`).FindAllStringSubmatch(guide, -1) {
		if _, err := fs.Stat(FS, "guides/"+m[1]+".md"); err != nil {
			t.Errorf("guides/herdr.md links /docs/guides/%s: no such guide", m[1])
		}
	}
	index, err := fs.ReadFile(FS, "index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(index), `href="/docs/guides/herdr"`) {
		t.Error("index.html does not link the herdr guide")
	}
}
