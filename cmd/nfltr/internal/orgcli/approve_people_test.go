// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// requestSetup is peopleSetup with its relay: an organisation whose issuer
// serves there, with a sign-in rule at an in-process IdP.
func requestSetup(t *testing.T, email string) (*harness, *approveRelay, string) {
	t.Helper()
	h, relay, org, _ := approveSetup(t)
	if out := h.ok("sso", "add", "--id", "idp", "--issuer", "https://idp.example.com", "--client-id", "nfltr-cli", "--groups", "web"); !strings.Contains(out, "sign-in rule idp") {
		t.Fatalf("sso add: %q", out)
	}
	return h, relay, org
}

// dashAsk is one change asked on the dashboard. Was and WasGroups are the
// relay's to fill (org_wishes.go), of the status it holds; a test that sets
// them, or raw, is the relay that lies.
type dashAsk struct {
	ID, Act, Email, Role, Was, Name, Serial string
	Groups, WasGroups                       []string
	At                                      time.Time
	raw                                     string // the changes as they are
}

func (h *harness) ask(relay *approveRelay, ws ...dashAsk) {
	h.t.Helper()
	relay.mu.Lock()
	defer relay.mu.Unlock()
	var st orgpki.Status
	var signed orgpki.SignedStatus
	if json.Unmarshal(relay.status, &signed) == nil {
		_ = json.Unmarshal(signed.Body, &st)
	}
	var cs []change
	for _, w := range ws {
		c := change{Act: w.Act, Person: w.Email, Role: w.Role, Was: w.Was, Name: w.Name, Serial: w.Serial, Groups: w.Groups, WasGroups: w.WasGroups}
		if w.Email != "" && w.Was == "" {
			c.Was = orgNow{accessView: accessView{st: st}}.standing(w.Email)
		}
		for _, m := range st.Members {
			if m.Name == w.Name && w.Act == actMove && w.WasGroups == nil {
				c.WasGroups = m.Groups
			}
		}
		cs = append(cs, c)
	}
	raw, err := json.Marshal(cs)
	if err != nil {
		h.t.Fatal(err)
	}
	if ws[0].raw != "" {
		raw = []byte(ws[0].raw)
	}
	at := ws[0].At
	if at.IsZero() {
		at = h.clock()
	}
	relay.wishes = append(relay.wishes, mailboxclient.OrgWish{ID: ws[0].ID, Act: ws[0].Act, Changes: raw, At: at})
}

// The dashboard's requests on the root's machine (nfltr-relay's
// spec/PeopleRequest.tla Prompt, Sign, Report): nfltr access approve lists
// each with what it changes and its age; approving one is one root
// signature on a prompt that says the same, the act goes to the issuer as
// nfltr people sends it, and the result is reported done. An invite's
// text is shown here only; a cancel voids it.
// Each asks for the root once, though the member log's entry is a second
// signature.
func TestApproveRequestInviteThenCancel(t *testing.T) {
	h, relay, _ := requestSetup(t, "lee@example.com")
	h.keys.onePerOpen = true
	h.ask(relay, dashAsk{ID: "r-1", Act: "invite", Email: "lee@example.com", Role: "member"})
	if out := h.accessOK("approve"); !strings.Contains(out, "r-1") || !strings.Contains(out, "invite lee@example.com as a member, their machines in group web") || !strings.Contains(out, "asked 0 s ago") {
		t.Fatalf("approve lists %q", out)
	}
	code, out, errs := h.access("approve", "r-1")
	if code != 0 || !strings.HasPrefix(out, "invite nfltr-org-invite-v1.") || !strings.Contains(errs, "invited lee@example.com as member") {
		t.Fatalf("approve r-1: %d %q %s", code, out, errs)
	}
	if got := h.keys.summaries[len(h.keys.summaries)-1]; !strings.HasPrefix(got, "invite lee@example.com as a member, their machines in group web") || !strings.Contains(got, " in organisation o-") || !strings.HasSuffix(got, ", asked 0 s ago") || !strings.Contains(errs, "asked 0 s ago:\n  invite lee@example.com as a member") {
		t.Fatalf("the root was asked to sign %q", got)
	}
	if got := relay.reported(); len(got) != 1 || got[0] != "r-1 done" {
		t.Fatalf("reported %q", got)
	}
	if _, out, _ := h.people("list"); !strings.Contains(out, "lee@example.com") || !strings.Contains(out, "invited, expires") {
		t.Fatalf("list after the invite: %q", out)
	}
	h.ask(relay, dashAsk{ID: "r-2", Act: "cancel", Email: "lee@example.com"})
	if out := h.accessOK("approve", "r-2"); !strings.Contains(out, "removed lee@example.com's open invite") {
		t.Fatalf("approve r-2: %q", out)
	}
	if got := relay.reported(); len(got) != 2 || got[1] != "r-2 done" {
		t.Fatalf("reported %q", got)
	}
	if _, out, _ := h.people("list"); strings.Contains(out, "lee@example.com") {
		t.Fatalf("list after the cancel: %q", out)
	}
	if code, out, errs := h.access("approve", "r-2"); code != 1 || !strings.Contains(errs, "no pending wish r-2") {
		t.Fatalf("approve of a reported request: %d %q %s", code, out, errs)
	}
}

// A role change and a removal asked from the dashboard, on a person who
// joined: each one signature, each reported done.
func TestApproveRequestRoleThenRemove(t *testing.T) {
	h, relay, _ := requestSetup(t, "ana@example.com")
	h.keys.onePerOpen = true
	h.ask(relay, dashAsk{ID: "r-1", Act: "invite", Email: "ana@example.com", Role: "member"})
	h.accessOK("approve", "r-1")
	h.ask(relay, dashAsk{ID: "r-2", Act: "role", Email: "ana@example.com", Role: "admin"})
	code, _, errs := h.access("approve", "r-2")
	// ana has not joined: refused before the root is asked, and reported with why
	if code != 1 || !strings.Contains(errs, "ana@example.com is invited, so has no role to change") {
		t.Fatalf("approve of a role for an invitee: %d %s", code, errs)
	}
	if got := relay.reported(); len(got) != 2 || !strings.HasPrefix(got[1], "r-2 failed ") || !strings.Contains(got[1], "nfltr people list") {
		t.Fatalf("reported %q", got)
	}
	h.ask(relay, dashAsk{ID: "r-3", Act: "remove", Email: "ana@example.com"})
	if out := h.accessOK("approve", "r-3"); !strings.Contains(out, "removed ana@example.com") {
		t.Fatalf("approve r-3: %q", out)
	}
	if got := relay.reported(); len(got) != 3 || got[2] != "r-3 done" {
		t.Fatalf("reported %q", got)
	}
}

// Declined on the root's machine: nothing signed or sent, the result
// reported failed, and the id spent: approving it after signs nothing.
func TestApproveRequestDeclined(t *testing.T) {
	h, relay, org := requestSetup(t, "lee@example.com")
	h.ask(relay, dashAsk{ID: "r-1", Act: "invite", Email: "lee@example.com", Role: "admin"})
	sigs, orders := len(h.keys.summaries), relay.orders(org)
	if out := h.accessOK("deny", "r-1"); !strings.Contains(out, "declined r-1: nothing was signed") {
		t.Fatalf("decline: %q", out)
	}
	if got := relay.reported(); len(got) != 1 || got[0] != "r-1 failed declined on the root's machine" {
		t.Fatalf("reported %q", got)
	}
	h.ask(relay, dashAsk{ID: "r-1", Act: "invite", Email: "lee@example.com", Role: "admin"}) // a replay
	if code, _, errs := h.access("approve", "r-1"); code != 1 || !strings.Contains(errs, "handled on this machine already") {
		t.Fatalf("approve of a declined request: %d %s", code, errs)
	}
	if len(h.keys.summaries) != sigs || relay.orders(org) != orders {
		t.Fatal("a declined request was signed or sent")
	}
}

// A request past its 5 min (PeopleRequest.tla Live) is
// never signed: approve reports it failed and asks for no signature.
func TestApproveRequestExpiredNeverSigned(t *testing.T) {
	h, relay, org := requestSetup(t, "lee@example.com")
	h.ask(relay, dashAsk{ID: "r-1", Act: "invite", Email: "lee@example.com", Role: "member", At: h.clock().Add(-mailboxclient.RequestLife)})
	sigs, orders := len(h.keys.summaries), relay.orders(org)
	if code, _, errs := h.access("approve", "r-1"); code != 1 || !strings.Contains(errs, "older than 5 min") || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("approve of an expired request: %d %s", code, errs)
	}
	if len(h.keys.summaries) != sigs || relay.orders(org) != orders {
		t.Fatal("an expired request was signed or sent")
	}
	if got := relay.reported(); len(got) != 1 || !strings.HasPrefix(got[0], "r-1 failed ") {
		t.Fatalf("reported %q", got)
	}
}

// The prompt answered after the request's life (Touch ID left waiting;
// PeopleRequest.tla Sign re-checks Live, mutant no-recheck): nothing is
// signed, the result is failed.
func TestApproveRequestLatePromptNeverSigned(t *testing.T) {
	h, relay, org := requestSetup(t, "lee@example.com")
	h.ask(relay, dashAsk{ID: "r-1", Act: "invite", Email: "lee@example.com", Role: "member"})
	h.keys.onOpen = func() { h.setNow(h.clock().Add(mailboxclient.RequestLife)) }
	orders := relay.orders(org)
	if code, _, errs := h.access("approve", "r-1"); code != 1 || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("approve answered late: %d %s", code, errs)
	}
	if relay.orders(org) != orders {
		t.Fatal("a request confirmed late was sent")
	}
	if got := relay.reported(); len(got) != 1 || !strings.HasPrefix(got[0], "r-1 failed ") {
		t.Fatalf("reported %q", got)
	}
}

// A second approve of a request while its prompt is up (a prompt shown
// twice; PeopleRequest.tla Prompt spends the id, mutant spend-at-sign)
// signs nothing and asks for no signature: the first signs once.
func TestApproveRequestPromptsOnce(t *testing.T) {
	h, relay, _ := requestSetup(t, "lee@example.com")
	h.ask(relay, dashAsk{ID: "r-1", Act: "invite", Email: "lee@example.com", Role: "member"})
	var second string
	h.keys.onOpen = func() {
		h.keys.onOpen = nil
		code, _, errs := h.access("approve", "r-1")
		second = fmt.Sprintf("%d %s", code, errs)
	}
	sigs := len(h.keys.summaries)
	if code, _, errs := h.access("approve", "r-1"); code != 0 {
		t.Fatalf("approve: %d %s", code, errs)
	}
	if !strings.HasPrefix(second, "1 ") || !strings.Contains(second, "handled on this machine already") {
		t.Fatalf("the second approve: %s", second)
	}
	if n := len(h.keys.summaries) - sigs; n != 1 {
		t.Fatalf("%d prompts for one request", n)
	}
	if got := relay.reported(); len(got) != 1 || got[0] != "r-1 done" {
		t.Fatalf("reported %q", got)
	}
}

// The spent mark is on disk (file and requests/ fsynced) before the root's
// prompt, so a machine crash after signing cannot bring the request back
// as fresh; an unsaved mark prompts nothing, is removed,
// and the error names the rerun that works.
func TestApproveRequestSpentMarkSyncedBeforePrompt(t *testing.T) {
	h, relay, _ := requestSetup(t, "lee@example.com")
	h.ask(relay, dashAsk{ID: "r-1", Act: "invite", Email: "lee@example.com", Role: "member"})
	var order []string
	old := syncSpent
	t.Cleanup(func() { syncSpent = old })
	syncSpent = func(f *os.File, dir string) error {
		order = append(order, "sync")
		return errors.New("disk gone")
	}
	sigs := len(h.keys.summaries)
	if code, _, errs := h.access("approve", "r-1"); code != 1 || !strings.Contains(errs, "nothing was signed; run nfltr access approve r-1 (or deny r-1) again") {
		t.Fatalf("approve with an unsaved mark: %d %s", code, errs)
	}
	if len(h.keys.summaries) != sigs {
		t.Fatal("prompted with an unsaved spent mark")
	}
	syncSpent = func(f *os.File, dir string) error {
		order = append(order, "sync")
		return old(f, dir)
	}
	h.keys.onOpen = func() { order = append(order, "prompt") }
	if code, _, errs := h.access("approve", "r-1"); code != 0 {
		t.Fatalf("the rerun: %d %s", code, errs)
	}
	if got := strings.Join(order, ","); got != "sync,sync,prompt" {
		t.Fatalf("order %s, want the mark synced before the prompt", got)
	}
}
