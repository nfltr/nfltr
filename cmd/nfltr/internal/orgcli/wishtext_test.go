// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
)

// rawTerminal reports whether s holds a byte or character a terminal acts
// on: a control character (an escape, a carriage return, a newline) or a
// direction override.
func rawTerminal(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
	})
}

// TestRelayCannotWriteRowsIntoTheWishList: a wish is said in words of this
// machine, whatever the relay put in its fields.
func TestRelayCannotWriteRowsIntoTheWishList(t *testing.T) {
	t.Parallel()
	row := "\n  w-ffff  asked 1 s ago\x1b[1A\x1b[2K"
	now := time.Now()
	changes := func(c change) json.RawMessage {
		b, _ := json.Marshal([]change{c})
		return b
	}
	wishes := []mailboxclient.OrgWish{
		{ID: "w-1" + row, Act: "revoke", Changes: changes(change{Act: "invite", Person: "bob@example.com" + row, Role: "member"}), At: now},
		{ID: "w-2", Act: "revoke", Changes: changes(change{Act: "revoke", Name: "web-7" + row, Serial: "0a"}), At: now},
		{ID: "w-3", Act: "revoke", Changes: changes(change{Act: "move", Name: "web-7", Serial: "0a", Groups: []string{"db" + row}}), At: now},
		{ID: "w-4", Act: "renew", Groups: []string{"db" + row}, At: now},
		{ID: "w-5", Act: "unknown" + row, At: now},
	}
	var out bytes.Buffer
	if err := listWishes(env{stdout: &out, now: func() time.Time { return now }}, "o-x", wishes); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 1+2*len(wishes) {
		t.Errorf("%d wishes listed as %d rows:\n%s", len(wishes), len(lines)-1, out.String())
	}
	for _, l := range lines {
		if rawTerminal(l) {
			t.Errorf("a row is raw: %q", l)
		}
	}
}

// TestRelayCannotWriteTheTerminalThroughAWishApproved: a wish with a person,
// a machine, a serial or a group that a terminal would act on is refused
// before anything is looked up or signed, in words safe to print.
func TestRelayCannotWriteTheTerminalThroughAWishApproved(t *testing.T) {
	//serial: the approve harness runs an issuer on the real clock
	h, relay, org, _ := approveSetup(t)
	h.ask(relay, dashAsk{ID: "w-1", Act: "revoke", Name: "web-1\r\x1b[2Krevoked nothing", Serial: "0a"})
	h.ask(relay, dashAsk{ID: "w-2", Act: "move", Name: "web-1", Serial: "0a\n", Groups: []string{"db"}})
	h.ask(relay, dashAsk{ID: "w-3", Act: "invite", Email: "\u202emallory@evil.example", Role: "admin"})
	h.ask(relay, dashAsk{ID: "w-4", raw: `[{"act":"invite \u001b[2K"}]`})
	relay.wishes = append(relay.wishes, mailboxclient.OrgWish{ID: "w-5", Act: "renew", Groups: []string{"db\u202e"}, At: h.clock()})
	for _, w := range slices.Clone(relay.wishes) {
		code, out, errs := h.access("approve", w.ID)
		if code != 1 || rawTerminal(strings.TrimSuffix(out+errs, "\n")) || !strings.Contains(errs, "nothing was signed") {
			t.Errorf("%s: exit %d %q %q", w.ID, code, out, errs)
		}
	}
	if n := relay.orders(org); n != 0 {
		t.Errorf("%d requests sent", n)
	}
}

// With no wish open, nfltr access approve says where people's requests are:
// "no pending wishes" read as if nobody had asked.
func TestNoWishesNamesTheAccessRequests(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := listWishes(env{stdout: &out}, "o-x", nil); err != nil || !strings.Contains(out.String(), "nfltr access grants") {
		t.Fatalf("%q, %v", out.String(), err)
	}
}
