// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"os"
	"strings"
	"testing"
)

// orgFileCovers is every command of nfltr org, people, access and machines, a
// flag after it where the flag sets something of its own: the field of the
// organisation's file that holds what it sets ("in: "), why the file does not
// hold it ("not: "), or that it sets nothing that lasts ("no: ").
var orgFileCovers = map[string]string{
	"people invite":             "in: people",
	"people invite --admin":     "in: people role",
	"people invite --allow":     "in: rules",
	"people invite --sign-in":   "not: a sign-in rule is the issuer's own setting, signed by no one, and pinned to the keys its IdP publishes",
	"people invite --client-id": "not: as --sign-in",
	"people invite --group":     "not: as --sign-in; a person's own groups are in people groups",
	"people invite --out":       "no: where the invite is written",
	"people set":                "in: people role",
	"people remove":             "in: people, with apply --prune",
	"people limit":              "in: machines_per_member",
	"people leave":              "not: only the person's own machine signs it",
	"people leave --yes":        "no: answers the question",
	"people list":               "no: reads",
	"people list --json":        "no: reads",

	"access allow":                    "in: rules",
	"access allow --pass-on":          "in: rules pass_on",
	"access allow --outside":          "in: rules outside",
	"access allow --wait":             "no: how long it waits",
	"access remove":                   "in: rules, with apply --prune",
	"access remove --yes":             "no: answers the question",
	"access remove --wait":            "no: how long it waits",
	"access approvers":                "in: approvers",
	"access approvers --enrol":        "not: a phone's key, made on the phone",
	"access approvers --origin":       "not: as --enrol",
	"access approvers --scope":        "not: as --enrol",
	"access approvers --remove-key":   "not: a key; its removal ends the machines only it paired",
	"access approvers --lost":         "not: as --remove-key",
	"access approvers --replaced":     "not: as --remove-key",
	"access approvers --yes":          "no: answers the question",
	"access approvers --wait":         "no: how long it waits",
	"access invite":                   "not: a code, and it ends",
	"access invite --for":             "not: a code, and it ends",
	"access invite --approver":        "in: approvers",
	"access invite --wait":            "no: how long it waits",
	"access pass":                     "not: access for a time, given by who has it",
	"access pass --code":              "not: as access pass",
	"access pass --for":               "not: as access pass",
	"access pass --more":              "not: as access pass",
	"access pass --name":              "not: as access pass",
	"access pass --org":               "not: as access pass",
	"access pass --until":             "not: as access pass",
	"access pass --wait":              "no: how long it waits",
	"access take":                     "not: as access pass",
	"access request":                  "not: a grant: access for a time",
	"access request --for":            "not: a grant",
	"access request --group":          "not: a grant",
	"access request --org":            "not: a grant",
	"access request --qr":             "not: a grant",
	"access request --reason":         "not: a grant",
	"access request --wait":           "no: how long it waits",
	"access approve":                  "not: a grant",
	"access approve --vendor-name":    "not: this machine's own name for another organisation",
	"access approve --yes":            "no: answers the question",
	"access approve --wait":           "no: how long it waits",
	"access deny":                     "not: a grant",
	"access deny --wait":              "no: how long it waits",
	"access revoke":                   "not: a grant or a pass",
	"access revoke --wait":            "no: how long it waits",
	"access grants":                   "no: reads",
	"access grants --json":            "no: reads",
	"access key":                      "no: reads",
	"access list":                     "no: reads",
	"access list --json":              "no: reads",
	"access log":                      "no: reads",
	"access log --json":               "no: reads",
	"access log --machine":            "no: reads",
	"access log --person":             "no: reads",
	"access log --service":            "no: reads",
	"access log --since":              "no: reads",
	"access log --until":              "no: reads",
	"machines add":                    "not: a code; the groups of the machine that joined are in machines, its powers (--may) are its code's for good",
	"machines cancel":                 "not: a code",
	"machines codes":                  "no: reads",
	"machines joined":                 "no: reads",
	"machines list":                   "no: reads",
	"machines move":                   "in: machines, people groups",
	"machines rename":                 "not: a machine's name at the relay, not in the organisation",
	"machines revoke":                 "not: it ends one key for good, which a missing line must not",
	"org init":                        "not: it makes the organisation; a new one has another id",
	"org init --groups":               "not: the groups the issuer may issue are in its certificate, which the root renews each month",
	"org init --json":                 "no: who asks",
	"org init --key-label":            "not: a key",
	"org init --recovery-out":         "not: a key",
	"org init --root":                 "not: a key",
	"org issuer":                      "not: a certificate, which ends; its groups as org init --groups",
	"org move":                        "not: which machine holds the issuer's key",
	"org partner":                     "not: another organisation's keys, on one machine",
	"org partner --yes":               "no: answers the question",
	"org recovery-key":                "not: a key",
	"org recovery-key --keep":         "not: a key",
	"org recovery-key --recovery-out": "not: a key",
	"org recovery-key --yes":          "no: answers the question",
	"org rotate":                      "not: a key",
	"org rotate --key-label":          "not: a key",
	"org rotate --recovery-key-file":  "not: a key",
	"org rotate --root":               "not: a key",
	"org rotate --yes":                "no: answers the question",
	"org sso":                         "not: as people invite --sign-in",
	"org audit-sink":                  "not: a file or address of the issuer's machine, signed by no one",
	"org status":                      "no: reads",
	"org status --json":               "no: reads",
	"org delegate":                    "not: what the relay's signer may do ends within 7 days, and is signed again by itself",
	"org token":                       "not: a code",
	"org join":                        "not: a machine's own key joins",
	"org export":                      "no: reads",
	"org diff":                        "no: reads",
	"org diff --check":                "no: reads",
	"org apply":                       "in: all of it",
	"org apply --sign-in":             "not: as people invite --sign-in",
	"org apply --prune":               "in: all of it",
}

// Everything lasting that a command can set is in the file, or has its reason:
// a new command or flag fails here until somebody decided. The list of
// commands is the frozen surface's.
func TestOrgFileCoversEveryCommand(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../testdata/v1-surface.golden")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{"org delegate": true, "org token": true, "org join": true} // not public
	for line := range strings.Lines(string(b)) {
		w := strings.Fields(line)
		if len(w) < 2 || strings.HasPrefix(w[1], "-") {
			continue
		}
		switch w[0] {
		case "org", "people", "access", "machines":
		default:
			continue
		}
		cmd := w[0] + " " + w[1]
		seen[cmd] = true
		for _, flag := range w[2:] {
			seen[cmd+" "+flag] = true
		}
	}
	if len(seen) < 50 {
		t.Fatalf("%d commands read of the surface", len(seen))
	}
	for c := range seen {
		if orgFileCovers[c] == "" {
			t.Errorf("nfltr %s: does it set something that lasts? Put it in the organisation's file, or say in orgFileCovers why not", c)
		}
	}
	for c, why := range orgFileCovers {
		if !seen[c] {
			t.Errorf("orgFileCovers has nfltr %s, which is no command", c)
		}
		if k, rest, _ := strings.Cut(why, ": "); k != "in" && k != "not" && k != "no" || rest == "" {
			t.Errorf("nfltr %s: %q", c, why)
		}
	}
}
