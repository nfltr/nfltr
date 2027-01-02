// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

// A vendor's engineer:
// this machine asked another organisation, a customer, for access (nfltr
// access request --org), and its sessions to that customer's machines
// present the grants the customer's issuer signed for its key, or the
// direct grants its approvers signed with no issuer in the path. The
// customers it asked are listed in the machine's directory; before the
// process's first session each one is trusted by its id
// (orgenrol.TrustOrg: its root and CRL from the relay, the root pinned by
// the id) and its issuer's answers to this organisation read for the
// grants (orgenrol.CrossGrants, orgid.Identity.TakeCrossOrg).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// CustomersFile, in the machine's organisation directory, lists the
// organisations this machine asked for access (one id a line).
const CustomersFile = "customers"

// Customers are the organisation ids of dir's CustomersFile (none when
// there is no file). A file it cannot read, or one empty or cut short (a
// write a crash tore), is an error: it never reads as no customers.
func Customers(dir string) ([]string, error) {
	path := filepath.Join(dir, CustomersFile)
	data, err := os.ReadFile(path) // #nosec G304 -- the machine's own directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err == nil && (len(data) == 0 || data[len(data)-1] != '\n') {
		err = errors.New("empty or cut short")
	}
	if err != nil {
		return nil, fmt.Errorf("the customers this machine asked, %s: %w; repair it (one organisation id a line) or remove it, then run nfltr access request --org ORG WHERE/SERVICE again for each customer", path, err)
	}
	var ids []string
	for s := bufio.NewScanner(bytes.NewReader(data)); s.Scan(); {
		if id := strings.TrimSpace(s.Text()); id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// AddCustomer lists id in dir's CustomersFile: under a lock, so two
// requests at once keep both, and replaced whole and durably
// (atomicfile.Write), so a crash leaves the old list or the new one.
func AddCustomer(dir, id string) error {
	unlock, err := filelock.Lock(filepath.Join(dir, CustomersFile+".lock"))
	if err != nil {
		return err
	}
	defer unlock()
	ids, err := Customers(dir)
	if err != nil || slices.Contains(ids, id) {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, CustomersFile), []byte(strings.Join(append(ids, id), "\n")+"\n"), 0o600)
}

// catchUpCustomers takes, into m, each customer's verifier and the grants
// its issuer answered this organisation with (TakeCrossOrg); one it
// cannot read is left out, and its sessions are refused by the customer's
// machine.
func catchUpCustomers(m *orgid.Identity, dir string) {
	ids, err := Customers(dir)
	if err != nil {
		slog.Default().Warn("org: no customer organisation's grants are held", "error", err)
	}
	if len(ids) == 0 {
		return
	}
	mc, err := OrgRelay("")
	if err != nil {
		return
	}
	mb := DeclareOrg(mc, mailboxclient.ShareMember)
	for _, id := range ids {
		ctx, cancel := context.WithTimeout(context.Background(), 3*catchUpWait)
		_, err := TakeCustomer(ctx, m, mb, id, dir)
		cancel()
		if err != nil {
			slog.Default().Warn("org: a customer organisation's grants are not held", "org", id, "error", err)
		}
	}
}

// CustomerGrant is a direct grant a customer's approver signed for this
// machine; Revoked is when the customer revoked it, by the CRL the relay
// holds of it (zero: not listed there).
type CustomerGrant struct {
	orgpki.GrantAct
	Revoked time.Time
}

// TakeCustomer reads, of customer organisation id, what the relay gives
// another account: its root and CRL (the verifier), its issuer's answers
// to this machine's organisation, which carry each grant and the issuer's
// certificate, and the direct grants its approvers put in the boxes of
// this machine's requests (dir's CrossRequestsFile), which no issuer
// carried; it returns the direct grants taken, the revoked ones too. With no
// grant, a pass of its member's (orgid TakePass) is what m holds of it. Its status and member log
// are the customer's own and are not read: the relay gives them to no
// other account (docs/guides/org-enrolment.md "The vendor in its own
// relay account").
func TakeCustomer(ctx context.Context, m *orgid.Identity, mb orgenrol.Mailbox, id, dir string) ([]CustomerGrant, error) {
	ver, err := orgenrol.TrustOrg(ctx, mb, m.Partners(), id, catchUpWait, time.Now)
	if err != nil {
		return nil, err
	}
	denied := warnDenied(ctx, slog.Default(), mb, id, m.OrgID())
	iss, grants, err := orgenrol.CrossGrants(ctx, mb, id, m.OrgID())
	if err != nil {
		return nil, err
	}
	var took []CustomerGrant
	asks := CrossAsks(dir)
	grants = slices.DeleteFunc(grants, func(c *x509.Certificate) bool { // given back: held no more
		g, ok := orgid.GrantOf(c)
		return ok && givenBack(asks, id, g.Request)
	})
	for _, r := range crossRequests(dir, id) {
		if givenBack(asks, id, r) {
			continue
		}
		diss, direct, err := orgenrol.CrossDirect(ctx, mb, id, m.OrgID(), r)
		if err != nil {
			return took, err
		}
		for _, g := range direct {
			var sa orgid.SignedAct
			var a orgpki.GrantAct
			if m.TakeDirectGrant(g) == nil && json.Unmarshal(g, &sa) == nil && json.Unmarshal(sa.Body, &a) == nil {
				at, _ := ver.DirectRevoked(a.ID)
				took = append(took, CustomerGrant{GrantAct: a, Revoked: at})
			}
		}
		if iss == nil && len(direct) > 0 {
			iss = diss
		}
	}
	learned := slices.Clone(took)
	for _, c := range grants { // those its issuer signed
		if g, ok := orgid.GrantOf(c); ok && !slices.ContainsFunc(took, func(t CustomerGrant) bool { return t.ID == g.Request }) {
			learned = append(learned, CustomerGrant{GrantAct: orgpki.GrantAct{ID: g.Request, Until: c.NotAfter}})
		}
	}
	if err := recordAnswers(dir, id, denied, learned, time.Now()); err != nil {
		slog.Default().Warn("org: a customer's answer was not recorded: a later refusal says less of it", "org", id, "error", err)
	}
	if iss == nil { // no grant answered yet: nothing to hold but the passes its members gave this machine
		taken, err := m.TakenPasses(time.Now())
		if err != nil || !slices.ContainsFunc(taken, func(p orgid.Pass) bool { return p.Org == id }) {
			return took, err
		}
	}
	return took, m.TakeCrossOrg(id, ver, iss, grants)
}

// warnDenied tells, on log, each request of this machine's organisation
// vendorID that customer id's approvers denied, for as long as the
// customer's issuer's answer is kept (an hour: orgenrol.CrossDenied): no
// grant comes for it, and without this the engineer saw only that the
// customer's machine is unknown. It returns them.
func warnDenied(ctx context.Context, log *slog.Logger, mb orgenrol.Mailbox, id, vendorID string) []string {
	denied, err := orgenrol.CrossDenied(ctx, mb, id, vendorID)
	if err != nil {
		return nil // the grants' read reports the mailbox
	}
	for _, r := range denied {
		log.Warn("org: the customer's approver denied this organisation's access request; no grant comes for it (ask again: nfltr access request --org)", "org", id, "request", r)
	}
	return denied
}

// HoldCross tells n the grants of other organisations that id holds: a
// Dest that names one of them (Dest.Org) is opened there by name, for the
// relay to resolve in that organisation's account (nfnet.Target.Org).
// Every other name resolves in this machine's own organisation.
func (n *Names) HoldCross(id *orgid.Identity) {
	if n == nil || id == nil {
		return
	}
	n.own, n.cross = id.OrgID(), func() []orgid.CrossHeld { return id.CrossHeld(time.Now()) }
}

// CustomerOrgs are the organisations this machine asked for access
// (CustomersFile), for a hint: none when the file cannot be read.
func CustomerOrgs() []string {
	ids, _ := Customers(orgDir())
	return ids
}

// AsksCustomers is whether this machine asked another organisation for
// access (CustomersFile): its sessions read its identity before the open,
// which names the customer's organisation (ClientOrgLoader's is read
// beside it). A file it cannot read counts: the session's catch-up then
// warns of it (catchUpCustomers).
func AsksCustomers() bool {
	ids, err := Customers(orgDir())
	return err != nil || len(ids) > 0
}
