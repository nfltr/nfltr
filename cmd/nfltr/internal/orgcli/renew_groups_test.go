// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"crypto/x509"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// twoGroups is an organisation made with nfltr org init --groups
// cloud,sites on the owner's machine home (the root, the issuer and a
// member, as the fleet guide's), its relay box and its root.
func twoGroups(t *testing.T) (*harness, *memBox, *x509.Certificate) {
	t.Helper()
	h := newHarness(t)
	h.setNow(time.Now()) // the in-process issuer and the join sign at now
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "home", nil }
	h.env.daemon = func(io.Writer) error { return nil }
	h.ok("init", "--groups", "cloud,sites", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	m, err := orgmachine.Open(filepath.Join(h.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := m.Root()
	if err != nil {
		t.Fatal(err)
	}
	return h, box, root
}

// awaitPublished waits until the issuer certificate the relay box holds
// with the CRL issues group (want) or does not.
func awaitPublished(t *testing.T, h *harness, box *memBox, root *x509.Certificate, group string, want bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for {
		box.mu.Lock()
		wake := box.wake
		box.mu.Unlock()
		if c, err := orgenrol.PublishedIssuer(ctx, box, root, h.clock()); err == nil && slices.Contains(c.Subject.OrganizationalUnit, group) == want {
			return
		}
		select {
		case <-wake:
		case <-ctx.Done():
			t.Fatalf("the published issuer certificate: group %s, want issued %v: %v", group, want, ctx.Err())
		}
	}
}

// heldCRL is a relay box whose CRL mailbox still holds what it held when
// the test took held: the issuer's service has not published since, or
// the relay withholds it.
type heldCRL struct {
	*memBox
	mailbox string
	held    []mailboxmsg.Envelope
}

func holdCRL(box *memBox, root *x509.Certificate) heldCRL {
	id, _ := orgid.OrgIDOfRoot(root)
	box.mu.Lock()
	defer box.mu.Unlock()
	return heldCRL{box, orgid.CRLMailbox(id), slices.Clone(box.boxes[orgid.CRLMailbox(id)])}
}

func (b heldCRL) Pull(ctx context.Context, box string, after uint64, n int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if box == b.mailbox {
		return b.held, "owner", nil
	}
	return b.memBox.Pull(ctx, box, after, n, wait)
}

// bundleFor mints a code for name in group on h's machine.
func bundleFor(h *harness, name, group string) (string, error) {
	bundle, ok, err := mintLoginBundle(h.env, name, group, h.clock())
	if err == nil && !ok {
		err = os.ErrNotExist
	}
	return bundle, err
}

// On the issuer's own machine a group added by nfltr org issuer renew
// --groups takes a machine as soon as renew returned, even while the relay
// still holds the certificate published before, and that machine's join
// is certified in it; renew says so and names the command. Before, nfltr
// machines add checked the issuer certificate of this machine's own
// chain, its last renewal's, and refused the new group until the
// machine's certificate renewed, up to 12 hours later ("groups [labs] are
// outside the issuer's groups [cloud sites]").
func TestMachinesAddInAGroupRenewJustAdded(t *testing.T) {
	t.Parallel()
	h, box, root := twoGroups(t)
	serveIssuer(t, h, box, h.env.dir)
	awaitPublished(t, h, box, root, "cloud", true)
	held := holdCRL(box, root) // what members read stays as it was before the renewal
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return held, nil }

	_, err := bundleFor(h, "lab-0", "labs")
	if err == nil || !strings.Contains(err.Error(), "groups [labs] are outside the issuer's groups [cloud sites]") ||
		!strings.Contains(err.Error(), "nfltr machines add lab-0 --group cloud,sites, or have the issuer issue them first, on its machine: nfltr org issuer renew --groups cloud,sites,labs (nothing was made)") {
		t.Errorf("a group the issuer does not issue yet: %v", err)
	}

	h.setNow(h.clock().Add(5 * time.Minute))
	code, out, errs := h.run("", "issuer", "renew", "--groups", "cloud,sites,labs")
	if code != 0 || !strings.Contains(out, "issuer renewed: groups ") {
		t.Fatalf("renew: exit %d\n%s%s", code, out, errs)
	}
	const next = "New groups the issuer issues: labs. Add a machine to them here at once: nfltr machines add <name> --group labs\n" +
		"On another machine of the organisation the same command works once this issuer's service has published the renewal, within 10 seconds while it runs (nfltr org status says whether it does).\n"
	if !strings.HasSuffix(errs, next) {
		t.Errorf("renew names no next step for the new group:\n%s", errs)
	}

	bundle, err := bundleFor(h, "lab-1", "labs")
	if err != nil {
		t.Fatalf("machines add in the group renew just added: %v", err)
	}
	_, _, tok, err := ParseJoinBundle([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := redeemCodeAt(h, h.env.dir, tok, "lab-1")
	if err != nil {
		t.Fatalf("the new machine's join: %v", err)
	}
	if gs := cert.Subject.OrganizationalUnit; !slices.Equal(gs, []string{"labs"}) {
		t.Fatalf("the new machine's groups %v, want labs", gs)
	}

	// A renewal that adds no group says no more than before.
	h.setNow(h.clock().Add(5 * time.Minute))
	if code, _, errs := h.run("", "issuer", "renew"); code != 0 || strings.Contains(errs, "New groups") {
		t.Fatalf("a renewal with the same groups: exit %d\n%s", code, errs)
	}
}

// logBefore is a relay box that keeps showing the member log it held when the
// test took it: the issuer's service has not published since.
type logBefore struct {
	*memBox
	held map[string][]mailboxmsg.Envelope
}

func holdLog(box *memBox) logBefore {
	box.mu.Lock()
	defer box.mu.Unlock()
	b := logBefore{box, map[string][]mailboxmsg.Envelope{}}
	for name, envs := range box.boxes {
		if strings.HasSuffix(name, ".log") {
			b.held[name] = slices.Clone(envs)
		}
	}
	return b
}

func (b logBefore) Pull(ctx context.Context, box string, after uint64, n int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if envs, ok := b.held[box]; ok {
		return envs, "owner", nil
	}
	return b.memBox.Pull(ctx, box, after, n, wait)
}

// On the issuer's machine a code in a group only an admin adds machines in
// is made while the relay still holds the member log from before nfltr org
// init made this machine an admin (init's own issuer stops before that
// entry, the service publishes it on its first round). Before, the owner
// was refused with "only an admin adds a machine in groups labs: ask an
// admin of ...: its owner" when that round came late.
func TestMachinesAddBeforeTheOwnersAdminIsPublished(t *testing.T) {
	t.Parallel()
	h, box, _ := twoGroups(t)
	held := holdLog(box) // init published it; no service ran since
	h.setNow(h.clock().Add(5 * time.Minute))
	h.ok("issuer", "renew", "--groups", "cloud,sites,labs")
	serveIssuer(t, h, box, h.env.dir)
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return held, nil }
	bundle, err := bundleFor(h, "lab-1", "labs")
	if err != nil {
		t.Fatalf("machines add before the relay holds the owner's delegation: %v", err)
	}
	_, _, tok, err := ParseJoinBundle([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	if cert, err := redeemCodeAt(h, h.env.dir, tok, "lab-1"); err != nil || !slices.Equal(cert.Subject.OrganizationalUnit, []string{"labs"}) {
		t.Fatalf("the new machine's join: %v", err)
	}
}

// On another machine of the organisation (an admin's, the issuer far) the
// new group takes a machine once the issuer's service published the
// renewed certificate with its CRL, which it does by itself after the
// renewal; until the relay hands that on, the machine knows the groups of
// its own chain and its refusal names both commands. A renewal that takes
// a group away is read the same way: the newest certificate counts, not
// every group one ever named.
func TestMachinesAddElsewhereReadsThePublishedIssuer(t *testing.T) {
	t.Parallel()
	h, box, root := twoGroups(t)
	far := filepath.Join(t.TempDir(), "org") // the issuer moves away; this machine stays a member
	if err := os.Rename(h.env.dir, far); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.env.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(far, "machine"), filepath.Join(h.env.dir, "machine")); err != nil {
		t.Fatal(err)
	}
	serveIssuer(t, h, box, far)
	awaitPublished(t, h, box, root, "cloud", true)
	held := holdCRL(box, root)
	renew := func(groups string) {
		t.Helper()
		h.setNow(h.clock().Add(5 * time.Minute))
		here := h.env.dir
		h.env.dir = far // on the issuer's machine
		h.ok("issuer", "renew", "--groups", groups)
		h.env.dir = here
	}

	renew("cloud,sites,labs")
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return held, nil }
	if _, err := bundleFor(h, "lab-0", "labs"); err == nil || !strings.Contains(err.Error(), "outside the issuer's groups [cloud sites]") ||
		!strings.Contains(err.Error(), "nfltr org issuer renew --groups cloud,sites,labs") {
		t.Errorf("before the relay hands the renewal on: %v", err)
	}

	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	awaitPublished(t, h, box, root, "labs", true)
	bundle, err := bundleFor(h, "lab-1", "labs")
	if err != nil {
		t.Fatalf("machines add once the renewal is published: %v", err)
	}
	_, _, tok, err := ParseJoinBundle([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := redeemCodeAt(h, far, tok, "lab-1")
	if err != nil {
		t.Fatalf("the new machine's join: %v", err)
	}
	if gs := cert.Subject.OrganizationalUnit; !slices.Equal(gs, []string{"labs"}) {
		t.Fatalf("the new machine's groups %v, want labs", gs)
	}

	renew("cloud,labs")
	awaitPublished(t, h, box, root, "sites", false)
	if _, err := bundleFor(h, "site-9", "sites"); err == nil || !strings.Contains(err.Error(), "groups [sites] are outside the issuer's groups") {
		t.Fatalf("a group the newest issuer certificate no longer names: %v", err)
	}
}
