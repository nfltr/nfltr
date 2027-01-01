// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/machinecert/machinecerttest"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
)

// codeJoin joins a new machine, enrolled at the relay already, with the
// root's code for person's machine name ("" the owner's), as nfltr join
// does with nfltr machines add's code; link is that machine's relay API.
func codeJoin(t *testing.T, h *harness, relay *approveRelay, link *fakeRelay, name, person string) string {
	t.Helper()
	out, _ := codeJoined(t, h, relay, link, name, person)
	return out
}

// codeJoined is codeJoin (its output and errors), and the joined
// machine's harness.
func codeJoined(t *testing.T, h *harness, relay *approveRelay, link *fakeRelay, name, person string) (string, *harness) {
	t.Helper()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	var tok string
	if err == nil {
		tok, err = h.rootCode(iss, name, person, []string{"web"})
	}
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	m := newHarness(t)
	m.setNow(h.clock())
	m.env.mailbox = func() (orgenrol.Mailbox, error) { return machineRelay{relay}, nil }
	m.env.relay = func() (relayAPI, error) { return link, nil }
	machinecerttest.Save(t, m.tmp, "relay.example") // its relay account: nfltr join enrolled it there first
	tf := filepath.Join(m.tmp, "token")
	if err := os.WriteFile(tf, []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	st := h.ok("status")
	code, out, errs := m.run("", "join", "--root", field(t, st, "root"), "--recovery", field(t, st, "recovery"), "--token-file", tf)
	if code != 0 {
		t.Fatalf("nfltr join: exit %d: %s", code, errs)
	}
	return out + errs, m
}

// machineRelay is the relay as machinecerttest's machine uses it: the
// relay stamps each of its appends with that machine's id.
type machineRelay struct{ *approveRelay }

func (r machineRelay) Append(ctx context.Context, box string, p []byte, o mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	return r.appendFrom(ctx, machinecerttest.MachineID, box, p, o)
}

// A machine joined by a person's code is that person's at the relay too
// ("admin follows the person"; the relay's
// PersonEnrol.tla Link): nfltr join links it, as an invite's join does.
// Before, only an invite's join linked: a code's machine stayed no
// person's, which the relay counts as the owner's, so it did admin tasks
// whatever its person's role, and kept them after its person's demotion
// or removal (machines added by code listed ADMIN true).
// The owner's code makes a leaf that names the owner (an older relay's
// named no person: nothing to link, and that machine does no admin task
// until it joins again).
func TestCodeJoinLinksAPersonsMachine(t *testing.T) {
	t.Parallel()
	h, relay := grantSetup(t)

	bob := &fakeRelay{}
	out := codeJoin(t, h, relay, bob, "bob-laptop", "bob@example.com")
	body, ok := bob.posts[orgPersonPath]
	if !ok {
		t.Fatalf("the person's code-joined machine was not linked at the relay:\n%s", out)
	}
	var req struct {
		Org struct {
			OrgID string `json:"org_id"`
			Cert  []byte `json:"cert"`
		} `json:"org"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(req.Org.Cert)
	if err != nil || len(cert.EmailAddresses) != 1 || cert.EmailAddresses[0] != "bob@example.com" || req.Org.OrgID == "" {
		t.Fatalf("the link names %v (%v), org %q; want bob@example.com's leaf", cert, err, req.Org.OrgID)
	}
	if !strings.Contains(out, "linked this relay machine ("+machinecerttest.MachineID+") to bob@example.com") {
		t.Fatalf("the join does not say it linked the machine:\n%s", out)
	}

	owner := &fakeRelay{}
	out, m := codeJoined(t, h, relay, owner, "home-2", "")
	leaf, _ := orgmachine.Open(filepath.Join(m.env.dir, "machine"))
	cert, _ = leaf.Current()
	if _, ok := owner.posts[orgPersonPath]; ok != (len(cert.EmailAddresses) == 1) || strings.Contains(out, "not linked") {
		t.Fatalf("the owner's code-joined machine (leaf naming %v) linked %v, or warned:\n%s", cert.EmailAddresses, ok, out)
	}
}

// A machine whose join did not link it (the relay did not answer, or a
// join from before the link) does no admin task until it is linked: the
// join says so and that nfltr up links it; nfltr up then links it once
// A relay that links it already is a link.
func TestUpLinksAnUnlinkedMachine(t *testing.T) {
	t.Parallel()
	h, relay := grantSetup(t)
	bob := &fakeRelay{postErr: errors.New("relay unreachable")}
	out, m := codeJoined(t, h, relay, bob, "bob-laptop", "bob@example.com")
	if !strings.Contains(out, "is not linked to bob@example.com yet") || !strings.Contains(out, "removing you from the organisation does not end it") || !strings.Contains(out, "links it as soon as") {
		t.Fatalf("an unlinked join names no next step:\n%s", out)
	}
	var stdout, stderr strings.Builder
	m.env.stdout, m.env.stderr = &stdout, &stderr
	bob.postErr = nil
	linkOnUp(m.env)
	if n := bob.nposts; n != 2 || !strings.Contains(stdout.String(), "linked this relay machine ("+machinecerttest.MachineID+") to bob@example.com") {
		t.Fatalf("nfltr up did not link the machine (%d posts): %s %s", n, stdout.String(), stderr.String())
	}
	linkOnUp(m.env)
	if bob.nposts != 2 {
		t.Fatalf("nfltr up linked a linked machine again (%d posts)", bob.nposts)
	}

	carol := &fakeRelay{postErr: fleetapi.NewStatusError(http.StatusForbidden, errors.New("security: refused: the machine is not this account's, or is linked already"))}
	out, m = codeJoined(t, h, relay, carol, "carol-laptop", "carol@example.com")
	if strings.Contains(out, "not linked") {
		t.Fatalf("a machine the relay links already was warned of:\n%s", out)
	}
	linkOnUp(m.env)
	if carol.nposts != 1 {
		t.Fatalf("nfltr up linked a machine the relay links already (%d posts)", carol.nposts)
	}
}

// A login that enrols a machine of the organisation at the relay again
// links the new enrolment before it ends (LinkEnrolled), by the certificate
// that linked the first: until then a removal did not end it. A refusal for
// good says why and what to do, and is not asked again.
func TestEnrolledAgainIsLinkedAtOnce(t *testing.T) {
	t.Parallel()
	h, relay := grantSetup(t)
	bob := &fakeRelay{}
	_, m := codeJoined(t, h, relay, bob, "bob-laptop", "bob@example.com")
	linked := filepath.Join(m.env.dir, "machine", linkedFile)
	for _, c := range []struct{ refusal, want string }{
		{"", "linked this relay machine (" + machinecerttest.MachineID + ") to bob@example.com"},
		{"org_refused: the machine is linked already to another person of the organisation: the removal of either ends its relay credential", "To have your own now: nfltr logout, then join"},
		{"org_refused: bob@example.com was removed from the organisation, so this machine's relay credential ended with it", "nfltr logout"},
		{"org_refused: bob-laptop was revoked in the organisation", "nfltr people invite bob@example.com "},
		{"org_refused: the organisation does not vouch for this machine: the organisation is bound to another account", "in an account that is not your organisation's"},
	} {
		if err := os.WriteFile(linked, []byte("m-first"), 0o600); err != nil { // the relay machine linked before
			t.Fatal(err)
		}
		bob.postErr, bob.nposts = nil, 0
		if c.refusal != "" {
			bob.postErr = fleetapi.NewStatusError(http.StatusForbidden, errors.New(c.refusal))
		}
		var out strings.Builder
		m.env.stdout, m.env.stderr = &out, &out
		if err := linkEnrolled(m.env); (err != nil) != strings.Contains(c.refusal, "credential ended") {
			t.Errorf("%q: %v, want an error when the relay ended the enrolment", c.refusal, err)
		}
		if bob.nposts != 1 || !strings.Contains(out.String(), c.want) {
			t.Errorf("%q: %d posts, said %q, want %q", c.refusal, bob.nposts, out.String(), c.want)
		}
		if held, _ := os.ReadFile(linked); (string(held) == machinecerttest.MachineID) != (c.refusal == "" || strings.Contains(c.refusal, "linked already")) {
			t.Errorf("%q: the link recorded is %q", c.refusal, held)
		}
	}
}

// nfltr up keeps trying a link it could not make (the relay did not
// answer), without a restart, and stops once linked.
func TestUpLinksLaterWithoutRestart(t *testing.T) {
	t.Parallel()
	h, relay := grantSetup(t)
	bob := &fakeRelay{postErr: errors.New("relay unreachable")}
	_, m := codeJoined(t, h, relay, bob, "bob-laptop", "bob@example.com")
	var stdout, stderr strings.Builder
	m.env.stdout, m.env.stderr = &stdout, &stderr
	m.env.linkEvery = time.Millisecond
	bob.failFor = bob.nposts + 2 // the join's post failed; up's first two fail too
	want := "linked this relay machine (" + machinecerttest.MachineID + ") to bob@example.com"
	until := func(done func() bool) { // the service, until done holds after a look
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		looks := m.env
		looks.relay = func() (relayAPI, error) {
			if done() {
				cancel()
			}
			return bob, nil
		}
		linkUntil(ctx, looks)
	}
	until(func() bool { return bob.nposts == bob.failFor })
	if bob.nposts != bob.failFor+1 || !strings.Contains(stdout.String(), want) {
		t.Fatalf("nfltr up did not link once the relay answered (%d posts): %s %s", bob.nposts, stdout.String(), stderr.String())
	}
	// Linked: the same service asks nothing more, until a login beside it
	// enrols this machine again and could not link it.
	linked := filepath.Join(m.env.dir, "machine", linkedFile)
	stdout.Reset()
	looks, ids := 0, []string{"m-first"}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	m.env.relay = func() (relayAPI, error) { cancel(); return bob, nil }
	m.env.machineID = func() string { // the enrolment this machine holds at each look
		if looks++; looks == 5 {
			ids = append(ids, machinecerttest.MachineID)
			_ = os.WriteFile(linked, []byte("m-first"), 0o600)
		}
		return ids[len(ids)-1]
	}
	if err := os.WriteFile(linked, []byte("m-first"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := bob.nposts
	linkUntil(ctx, m.env)
	if bob.nposts != n+1 || looks < 5 || !strings.Contains(stdout.String(), want) {
		t.Fatalf("a later enrolment beside the running service: %d posts after %d looks: %s %s", bob.nposts-n, looks, stdout.String(), stderr.String())
	}
}
