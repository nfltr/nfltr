// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// approveRelay is the relay as nfltr access approve and the issuer service
// use it: the mailboxes, the status copy the service puts, and the
// owner's wishes from the dashboard.
type approveRelay struct {
	*moveRelay
	mu     sync.Mutex
	status []byte            // the copy approve reads (the service's put, unless the test set another)
	byOrg  map[string][]byte // each organisation's last put (two organisations on one relay)
	fixed  bool              // the test set status: puts are not kept
	lag    time.Duration     // each put lands this late (a slow relay or issuer round)
	// staleReads reads of the copy serve stale (the copy before an
	// issuer round the reader has not seen yet).
	staleReads int
	stale      []byte
	wishes     []mailboxclient.OrgWish
	// results the root's machine reported ("<id> <state> <why>"), each
	// once: a request reported leaves wishes (the relay's 404 after).
	results []string
}

func (r *approveRelay) ReportOrgWish(_ context.Context, _, id, state, why string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(r.wishes)
	r.wishes = slices.DeleteFunc(r.wishes, func(w mailboxclient.OrgWish) bool { return w.ID == id })
	if len(r.wishes) == n {
		return &mailboxclient.Error{HTTPStatus: 404, Message: "no such request pending"}
	}
	r.results = append(r.results, strings.TrimSpace(id+" "+state+" "+why))
	return nil
}

func (r *approveRelay) reported() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.results)
}

func (r *approveRelay) PutOrgStatus(_ context.Context, org string, msg []byte) error {
	r.mu.Lock()
	lag := r.lag
	r.mu.Unlock()
	time.Sleep(lag)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.fixed {
		r.status = msg
		if r.byOrg == nil {
			r.byOrg = map[string][]byte{}
		}
		r.byOrg[org] = msg
	}
	return nil
}

func (r *approveRelay) OrgStatus(_ context.Context, org string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.staleReads > 0 {
		r.staleReads--
		return r.stale, nil
	}
	if st, ok := r.byOrg[org]; ok && !r.fixed {
		return st, nil
	}
	return r.status, nil
}

func (r *approveRelay) OrgWishes(context.Context, string) ([]mailboxclient.OrgWish, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.wishes), nil
}

func (r *approveRelay) DropOrgWish(_ context.Context, _, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.wishes = slices.DeleteFunc(r.wishes, func(w mailboxclient.OrgWish) bool { return w.ID == id })
	return nil
}

func (r *approveRelay) wishIDs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var ids []string
	for _, w := range r.wishes {
		ids = append(ids, w.ID)
	}
	return ids
}

// member is name's entry in the status the relay holds.
func (r *approveRelay) member(t *testing.T, name string) (orgpki.StatusMember, bool) {
	t.Helper()
	r.mu.Lock()
	data := r.status
	r.mu.Unlock()
	if data == nil {
		return orgpki.StatusMember{}, false
	}
	var s orgpki.SignedStatus
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	st, _, err := orgpki.CheckStatusSignature(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range st.Members {
		if m.Name == name {
			return m, true
		}
	}
	return orgpki.StatusMember{}, false
}

// orders is how many requests reached the enrol drop box.
func (r *approveRelay) orders(org string) int {
	r.moveRelay.mu.Lock()
	defer r.moveRelay.mu.Unlock()
	return len(r.boxes[orgpki.EnrolMailbox(org)])
}

// approveSetup: an organisation with web-1 enrolled, its issuer served on
// relay (which then holds its status), and the status's web-1 entry.
func approveSetup(t *testing.T) (*harness, *approveRelay, string, orgpki.StatusMember) {
	t.Helper()
	return approveOn(t, newHarness(t))
}

func approveOn(t *testing.T, h *harness) (*harness, *approveRelay, string, orgpki.StatusMember) {
	t.Helper()
	return approveOnGroups(t, h, "web")
}

// approveOnGroups is approveOn with the issuer's bound groups (init --groups).
func approveOnGroups(t *testing.T, h *harness, groups string) (*harness, *approveRelay, string, orgpki.StatusMember) {
	t.Helper()
	relay := &approveRelay{moveRelay: &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	h.ok("init", "--groups", groups, "--recovery-out", filepath.Join(h.tmp, "rec.key"))
	h.enrol(strings.TrimSpace(h.ok("token", "--name", "web-1", "--group", "web")), "web-1")
	_, st, _ := h.run("", "status")
	org := field(t, st, "organisation")
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = orgenrol.Service{Mailbox: relay, Dir: h.env.dir, Logger: slog.New(slog.DiscardHandler),
			Now: func() time.Time { return h.clock() }, Wait: 20 * time.Millisecond}.Run(t.Context())
	}()
	// joined before TempDir's cleanup removes the issuer's directory: a
	// round still writing there failed that cleanup
	t.Cleanup(func() { <-done })
	var m orgpki.StatusMember
	waitFor(t, "the issuer puts its status", func() (ok bool) { m, ok = relay.member(t, "web-1"); return ok })
	return h, relay, org, m
}

// TestApproveRevokesByTheRootsOrder (relay spec/orgmove/OrgDash.tla Approve, Apply): a revoke wish
// from the dashboard, approved on the root's machine, is one root
// signature over organisation, name and serial; the issuer applies the
// order, the next status shows the member revoked, and the wish is gone.
func TestApproveRevokesByTheRootsOrder(t *testing.T) {
	h, relay, org, m := approveSetup(t)
	h.ask(relay, dashAsk{ID: "w-1", Act: "revoke", Name: "web-1", Serial: m.Serial, At: h.clock()})
	if out := h.accessOK("approve"); !strings.Contains(out, "w-1") || !strings.Contains(out, "revoke machine web-1 of owner@"+org+".internal\n      loses all access: web-1") || !strings.Contains(out, org) {
		t.Fatalf("approve lists %q", out)
	}
	if out := h.accessOK("approve", "w-1"); !strings.Contains(out, "web-1 is revoked") {
		t.Fatalf("approve w-1: %q", out)
	}
	if ids := relay.wishIDs(); len(ids) != 0 {
		t.Fatalf("approved wish still pending: %v", ids)
	}
	waitFor(t, "the status shows web-1 revoked", func() bool { m, _ := relay.member(t, "web-1"); return m.Revoked })
}

// BIND:dash.serial (relay org/orgpki order.go): the serial a wish names
// reaches the order only when the verified status lists it as the
// member's current, unrevoked serial; otherwise nothing is signed or sent.
func TestApproveRefusesAnUnknownSerial(t *testing.T) {
	h, relay, org, _ := approveSetup(t)
	h.ask(relay, dashAsk{ID: "w-1", Act: "revoke", Name: "web-1", Serial: "0bad", At: h.clock()})
	code, _, errs := h.access("approve", "w-1")
	if code != 1 || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("approve of an unknown serial: exit %d %s", code, errs)
	}
	if n := relay.orders(org); n != 0 {
		t.Fatalf("%d requests sent for a refused wish", n)
	}
	if got := relay.reported(); len(got) != 1 || !strings.HasPrefix(got[0], "w-1 failed ") {
		t.Fatalf("a refused wish is reported %q", got)
	}
	if m, _ := relay.member(t, "web-1"); m.Revoked {
		t.Fatal("web-1 revoked by a refused wish")
	}
}

// BIND:dash.org: the status approve checks a wish against is this
// organisation's (signed under its pinned root); a relay serving another
// organisation's status signs and sends nothing.
func TestApproveRefusesAnotherOrganisation(t *testing.T) {
	h, relay, org, _ := approveSetup(t)
	_, otherRelay, _, om := approveSetup(t)
	otherRelay.mu.Lock()
	foreign := otherRelay.status
	otherRelay.mu.Unlock()
	relay.mu.Lock()
	relay.status, relay.fixed = foreign, true
	relay.mu.Unlock()
	h.ask(relay, dashAsk{ID: "w-1", Act: "revoke", Name: "web-1", Serial: om.Serial, At: h.clock()})
	code, _, errs := h.access("approve", "w-1")
	if code != 1 || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("approve against another organisation's status: exit %d %s", code, errs)
	}
	if n := relay.orders(org); n != 0 {
		t.Fatalf("%d requests sent for another organisation", n)
	}
}

// A declined wish is dropped and nothing is signed.
func TestApproveDecline(t *testing.T) {
	h, relay, org, m := approveSetup(t)
	h.ask(relay, dashAsk{ID: "w-1", Act: "revoke", Name: "web-1", Serial: m.Serial, At: h.clock()})
	h.accessOK("deny", "w-1")
	if ids := relay.wishIDs(); len(ids) != 0 || relay.orders(org) != 0 {
		t.Fatalf("decline: wishes %v, %d requests", ids, relay.orders(org))
	}
}

// issuerUntil is the NotAfter of the issuer certificate in the status the
// relay holds.
func (r *approveRelay) issuerUntil(t *testing.T) time.Time {
	t.Helper()
	r.mu.Lock()
	data := r.status
	r.mu.Unlock()
	var s orgpki.SignedStatus
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	_, c, err := orgpki.CheckStatusSignature(s)
	if err != nil {
		t.Fatal(err)
	}
	return c.NotAfter
}

// renewSetup: approveOn with the file root (its prompts counted), a renew
// wish pending, and approve's clock an hour on (a renewal ends after the
// current certificate; the service keeps its own clock).
func renewSetup(t *testing.T) (*harness, *typist, *approveRelay, string) {
	t.Helper()
	h, ty := fileHarness(t)
	h, relay, org, _ := approveOn(t, h)
	relay.wishes = []mailboxclient.OrgWish{{ID: "w-1", Act: "renew", At: h.clock()}}
	later := h.clock().Add(time.Hour)
	h.env.now = func() time.Time { return later }
	ty.prompts = nil
	return h, ty, relay, org
}

// TestApproveRenewsTheIssuer (relay spec/orgmove/OrgDash.tla Approve, Apply, I6
// OneTouchRenew): a renew wish from the dashboard, approved on the root's
// machine, is the issuer's renewal (certificate and checkpoint) under ONE
// approval; the issuer installs it from the enrol drop box, its NotAfter
// moves on, the next status shows it, and the wish is gone.
func TestApproveRenewsTheIssuer(t *testing.T) {
	h, ty, relay, _ := renewSetup(t)
	was := relay.issuerUntil(t)
	out := h.accessOK("approve", "w-1")
	if !strings.Contains(out, "renewed the issuer") {
		t.Fatalf("approve w-1: %q", out)
	}
	if len(ty.prompts) != 1 || !strings.Contains(ty.prompts[0], "renew") || !strings.Contains(ty.prompts[0], "checkpoint") {
		t.Fatalf("renew prompts %q, want exactly one naming the acts", ty.prompts)
	}
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	until := iss.Cert().NotAfter
	if !until.After(was) || !strings.Contains(out, until.UTC().Format(time.RFC3339)) {
		t.Fatalf("the issuer's NotAfter %v (was %v); approve said %q", until, was, out)
	}
	if ids := relay.wishIDs(); len(ids) != 0 {
		t.Fatalf("approved wish still pending: %v", ids)
	}
	waitFor(t, "the status shows the renewed issuer", func() bool { return relay.issuerUntil(t).Equal(until) })
}

// renewRefused: approve of the renew wish signs nothing (no prompt), sends
// nothing and keeps the wish.
func renewRefused(t *testing.T, h *harness, ty *typist, relay *approveRelay, org, why string) {
	t.Helper()
	code, _, errs := h.access("approve", "w-1")
	if code != 1 || !strings.Contains(errs, "nothing was signed") || !strings.Contains(errs, why) {
		t.Fatalf("approve: exit %d %s, want refused (%s)", code, errs, why)
	}
	if len(ty.prompts) != 0 || relay.orders(org) != 0 || len(relay.wishIDs()) != 1 {
		t.Fatalf("a refused renewal: prompts %q, %d requests, wishes %v", ty.prompts, relay.orders(org), relay.wishIDs())
	}
}

// BIND:dash.org for a renewal: another organisation's status (its own
// issuer's renewal request, validly signed) signs nothing.
func TestApproveRenewRefusesAnotherOrganisation(t *testing.T) {
	h, ty, relay, org := renewSetup(t)
	_, other, _, _ := approveSetup(t)
	other.mu.Lock()
	foreign := other.status
	other.mu.Unlock()
	relay.mu.Lock()
	relay.status, relay.fixed = foreign, true
	relay.mu.Unlock()
	renewRefused(t, h, ty, relay, org, "status")
}

// The renewal request the batch signs (its head, key and groups) comes
// from the issuer-signed status: one the relay edited signs nothing
// (BIND:dash.statussig, then orgpki's BIND:renew.*).
func TestApproveRenewRefusesAnEditedRequest(t *testing.T) {
	h, ty, relay, org := renewSetup(t)
	relay.mu.Lock()
	var s orgpki.SignedStatus
	if err := json.Unmarshal(relay.status, &s); err != nil {
		t.Fatal(err)
	}
	var st orgpki.Status
	if err := json.Unmarshal(s.Body, &st); err != nil {
		t.Fatal(err)
	}
	st.Renewal.Head = strings.Repeat("0", 64)
	s.Body, _ = json.Marshal(st)
	relay.status, _ = json.Marshal(s)
	relay.fixed = true
	relay.mu.Unlock()
	renewRefused(t, h, ty, relay, org, "status")
}

// Groups beyond the issuer's from the dashboard are not signed here: the
// status's request names the issuer's groups (widening waits for the
// groups merge, code order 4).
func TestApproveRenewRefusesWiderGroups(t *testing.T) {
	h, ty, relay, org := renewSetup(t)
	relay.wishes[0].Groups = []string{"web", "db"}
	renewRefused(t, h, ty, relay, org, "groups")
}

// TestApproveOnTheRootsMachineSaysWhyTheMemberViewFailed: on the root's
// machine, access approve takes the wish path only when this machine holds
// no member identity at all; a member identity it cannot read (here a
// root certificate that is not PEM) is the reason it fails with, and no
// wish is approved in its place.
func TestApproveOnTheRootsMachineSaysWhyTheMemberViewFailed(t *testing.T) {
	h, relay, org, m := approveSetup(t)
	h.ask(relay, dashAsk{ID: "w-1", Act: "revoke", Name: "web-1", Serial: m.Serial, At: h.clock()})
	dir := filepath.Join(h.env.dir, "machine")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, orgid.RootFile), []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := h.access("approve", "w-1")
	if code != 1 || !strings.Contains(errs, "not a PEM certificate") || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("approve with an unreadable member identity: exit %d, stdout %q, stderr %q; want exit 1 naming the reason", code, out, errs)
	}
	if n := relay.orders(org); n != 0 {
		t.Fatalf("%d orders sent: the wish path ran in the member view's place", n)
	}
	if ids := relay.wishIDs(); len(ids) != 1 {
		t.Fatalf("the wish was answered: %v", ids)
	}
}
