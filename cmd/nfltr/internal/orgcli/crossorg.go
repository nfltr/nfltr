// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// Vendor access: a
// vendor's engineer, a machine of the vendor's own organisation, asks a
// customer's organisation for one service of one machine (nfltr access
// request --org); the customer's approver approves it as any request, and
// its approval also names the vendor's organisation (its member log's
// genesis id), the start, and that every session is recorded. The
// customer's machine admits the engineer's key only as the vendor's log
// says, records each session before its first byte, and ends it at the
// grant's end, the customer's revoke or the vendor's removal.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// crossRequest asks organisation cid's approvers for service at its
// machine where, signed by this machine's key, carrying this machine's
// organisation (its log's genesis entry and id). approver is whom the
// customer's invite names ("" without one), for this machine's own record.
func crossRequest(ctx context.Context, e env, v memberView, cid, where, service, group string, dur time.Duration, reason, approver string, wait time.Duration) error {
	if cid == v.pins.OrgID {
		return usageError{errors.New("--org names this machine's own organisation: drop it")}
	}
	where = strings.TrimPrefix(where, orgid.KindMachine+":")
	if strings.Contains(where, ":") {
		return usageError{fmt.Errorf("--org: WHERE is one machine of the customer's organisation, not %s", where)}
	}
	g, lines := v.id.Gossip(), v.id.GossipLines("", 0)
	if g.Org == "" || len(lines) == 0 {
		return fmt.Errorf("this machine holds no member log of its organisation, which a request to another organisation names: %w", orgid.ErrNoMemberLog)
	}
	if _, err := orgid.VendorOrgID(lines[0], g.Org); err != nil {
		return fmt.Errorf("this machine's member log: %w", err)
	}
	mb := transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember)
	if _, err := orgenrol.TrustOrg(ctx, mb, v.id.Partners(), cid, wait, e.now); err != nil {
		return fmt.Errorf("organisation %s: %w", cid, err)
	}
	id := make([]byte, 12)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	cert, err := v.id.Certificate()
	if err != nil {
		return err
	}
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("this machine's organisation key cannot sign")
	}
	// Whom the grant names: this key's person in this organisation's log,
	// which the customer's machine checks it against.
	if len(cert.Certificate) < 2 || cert.Leaf == nil {
		return errors.New("this machine holds no organisation certificate and issuer")
	}
	iss, err := x509.ParseCertificate(cert.Certificate[1])
	if err != nil {
		return err
	}
	self, err := v.id.Verifier().Check(cert.Leaf, iss, orgid.Peer{}, e.now())
	if err != nil {
		return fmt.Errorf("this machine's own organisation does not admit it: %w", err)
	}
	who := orgid.PrincipalOf(self)
	if group != "" { // the engineer asks for its group; the customer's machine checks it is in it (relay client/orgid CheckCrossGrant)
		if !slices.Contains(self.Groups, group) {
			return usageError{fmt.Errorf("this machine is not in group %s of its organisation (it is in %s)", group, strings.Join(self.Groups, ","))}
		}
		who = orgid.KindGroup + ":" + group
	}
	a := orgpki.GrantAct{OrgID: cid, Act: orgpki.GrantAsk, ID: "r-" + base64.RawURLEncoding.EncodeToString(id), Who: who,
		Where: orgid.KindMachine + ":" + where, Service: service, ForS: int64(dur / time.Second), Reason: reason, VOrg: g.Org, Genesis: string(lines[0])}
	r, err := orgpki.SignGrant(a, key, cert.Certificate[0], e.now())
	if err != nil {
		return err
	}
	// Recorded before the customer is told, so its answer is always looked
	// for (nfltr access grants); a record that fails sends nothing.
	if err := transportcli.AddCustomer(v.dir, cid); err != nil {
		return fmt.Errorf("nothing was sent: %w", err)
	}
	asked := transportcli.CrossAsk{Org: cid, ID: a.ID, Where: where, Service: service, ForS: a.ForS, Reason: reason, Approver: approver, At: e.now().UTC()}
	if err := transportcli.AddCrossRequest(v.dir, asked); err != nil { // where an approver's direct grant reaches it
		return fmt.Errorf("nothing was sent: request %s not recorded (%w); run nfltr access request --org %s %s/%s again", a.ID, err, cid, where, service)
	}
	ans, err := orgenrol.SendCrossGrant(ctx, mb, cid, v.pins.OrgID, r, wait)
	posted := errors.Is(err, orgenrol.ErrNoAnswer) // the issuer off: the customer's approvers read it in the request box
	if err != nil && !posted {
		if errors.Is(err, orgenrol.ErrIssuerRefused) || strings.Contains(err.Error(), "post the request: ") { // nobody will answer it: it is not said to wait
			asked.Unsent = true
			if rerr := transportcli.AddCrossRequest(v.dir, asked); rerr != nil {
				return fmt.Errorf("%w (and nfltr access grants shows request %s as waiting, which it is not: %v)", err, a.ID, rerr)
			}
		}
		return err
	}
	if posted {
		ans.Request = a.ID
	}
	reach := transportcli.GrantedCommand(svcname.Name{Where: where, Service: service}, cid)
	atMost := ""
	if dur > orgpki.MachineLife { // a grant to another organisation ends with a machine certificate's life
		atMost = " (another organisation gets a day at most)"
	}
	if posted {
		fmt.Fprintf(e.stdout, "request %s: %s/%s of organisation %s for %s%s; no issuer of organisation %s answered within %s: the request waits in its request box until %s\n",
			ans.Request, where, service, cid, dur, atMost, cid, wait, e.now().Add(orgpki.OrderLife).UTC().Format(time.RFC3339))
		fmt.Fprintf(e.stdout, "next: ask an approver of organisation %s to run nfltr access approve %s, then run nfltr access grants here; once approved, reach it with: %s\n",
			cid, ans.Request, reach)
		fmt.Fprint(e.stdout, transportcli.SendApprover(asked.Approve()))
		return nil
	}
	fmt.Fprintf(e.stdout, "request %s: %s/%s of organisation %s for %s%s; its approver answers with nfltr access approve %s; once approved, reach it with: %s\n",
		ans.Request, where, service, cid, dur, atMost, ans.Request, reach)
	fmt.Fprint(e.stdout, transportcli.SendApprover("nfltr access approve "+ans.Request))
	return nil
}

// askedRow is one of this machine's requests to another organisation as
// nfltr access grants lists it.
type askedRow struct {
	transportcli.CrossAsk
	State   string `json:"state"`             // transportcli.AskWaiting, AskEnded, AskDenied, AskLapsed or AskBack
	Approve string `json:"approve,omitempty"` // while it waits: the line its approver types
}

// askedFor is how long nfltr access grants still lists a request that was
// denied, that nobody answered, that it gave back or whose grant ended.
const askedFor = 24 * time.Hour

// giveBack gives back a, this machine's request to another organisation,
// answered or not (nfltr access revoke REQUEST on the machine that asked):
// this machine forgets its grant first, then tells the organisation's
// issuer (orgpki GiveBack), whose CRL ends the sessions open on it. Run
// again, it tells the issuer again.
func giveBack(ctx context.Context, e env, v memberView, a transportcli.CrossAsk, wait time.Duration) error {
	what := fmt.Sprintf("request %s for %s of organisation %s", a.ID, a.Target(), a.Org)
	switch was := a.State(e.now()); was {
	case transportcli.AskWaiting, transportcli.AskGranted, transportcli.AskBack:
	case transportcli.AskUnsent:
		fmt.Fprintf(e.stdout, "%s was refused when it was made: nothing to give back\n", what)
		return nil
	default:
		fmt.Fprintf(e.stdout, "%s gives no access any more (%s): nothing to give back\n", what, was)
		return nil
	}
	g, lines := v.id.Gossip(), v.id.GossipLines("", 0)
	if g.Org == "" || len(lines) == 0 {
		return fmt.Errorf("this machine holds no member log of its organisation, which it signs as to another organisation: %w", orgid.ErrNoMemberLog)
	}
	cert, err := v.id.Certificate()
	if err != nil {
		return err
	}
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("this machine's organisation key cannot sign")
	}
	r, err := orgpki.SignGrant(orgpki.GiveBack(a.Org, a.ID, g.Org, string(lines[0])), key, cert.Certificate[0], e.now())
	if err != nil {
		return err
	}
	if err := transportcli.GiveBack(v.id, v.dir, a, e.now()); err != nil {
		return fmt.Errorf("%s was not given back (%w): run nfltr access revoke %s again", what, err, a.ID)
	}
	mb := transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember)
	_, err = orgenrol.SendCrossGrant(ctx, mb, a.Org, v.pins.OrgID, r, wait)
	switch {
	case err == nil, errors.Is(err, orgenrol.ErrIssuerRefused) && strings.Contains(err.Error(), "revoked already"):
		fmt.Fprintf(e.stdout, "%s is given back: no approver can grant it any more, this machine uses it no more, and a session still open on it ends when %s takes its organisation's next CRL\n", what, a.Where)
		return nil
	case errors.Is(err, orgenrol.ErrNoAnswer):
		fmt.Fprintf(e.stdout, "%s is given back here: this machine uses it no more. No issuer of organisation %s answered within %s: it learns this from its request box once it runs; until then an approver there ends it with nfltr access revoke %s\n", what, a.Org, wait, a.ID)
		return nil
	}
	return fmt.Errorf("this machine uses %s no more, but organisation %s was not told (%w): run nfltr access revoke %s again, or ask its approver to run the same", what, a.Org, err, a.ID)
}

// asked are this machine's requests to other organisations that wait for
// an answer at now, or that give no access any more since askedFor. A
// grant in force or revoked has its own line (transportcli.TakeCustomer).
func (v memberView) asked(now time.Time) []askedRow {
	var out []askedRow
	for _, a := range transportcli.CrossAsks(v.dir) {
		over := time.Time{}
		switch a.State(now) {
		case transportcli.AskWaiting:
			over = now
		case transportcli.AskEnded:
			over = a.Until
		case transportcli.AskDenied:
			over = a.Denied
		case transportcli.AskLapsed:
			over = a.Void()
		case transportcli.AskBack:
			over = a.Back
		}
		if a.Where != "" && now.Sub(over) < askedFor {
			r := askedRow{CrossAsk: a, State: a.State(now)}
			if r.State == transportcli.AskWaiting {
				r.Approve = a.Approve()
			}
			out = append(out, r)
		}
	}
	return out
}

// line is r's line of nfltr access grants at now: what this machine asked,
// what became of it and the next command.
func (r askedRow) line(now time.Time) string {
	what := fmt.Sprintf("request %s: this machine asked organisation %s for %s:%s for %s (%s): ", r.ID, r.Org, orgid.KindMachine, r.Target(), time.Duration(r.ForS)*time.Second, orDash(r.Reason))
	if r.State == transportcli.AskWaiting {
		return what + r.Waits() + "; once approved, reach it with: " + transportcli.GrantedCommand(svcname.Name{Where: r.Where, Service: r.Service}, r.Org) + "\n" + strings.TrimSuffix(transportcli.SendApprover(r.Approve), "\n")
	}
	return what + r.Refused(now)
}

// checkVendor: the vendor's organisation id a request shows is the one its
// genesis entry names, checked on this machine before it signs (the
// customer's issuer carries the request; only the entry binds the id).
func checkVendor(r orgpki.StatusGrantRequest) error {
	if r.VOrg == "" {
		return nil
	}
	id, err := orgid.VendorOrgID([]byte(r.Genesis), r.VOrg)
	if err != nil || id != r.VID {
		return fmt.Errorf("request %s names organisation %s, but its genesis entry does not (%v); nothing was signed", r.ID, r.VID, err)
	}
	return nil
}

// boxRequest is a vendor's request read in the organisation's request
// drop box that the status does not list (its issuer off): why is not
// nil when it is refused before anything is signed.
type boxRequest struct {
	r   orgpki.StatusGrantRequest
	why error
}

// boxRequests are the vendors' requests in the organisation's request
// drop box that the status does not list, read as an approver reads them
// (relay orgenrol CrossRequests: the relay admits the pull to the
// machines its status names approvers). Nothing the relay says is
// trusted: each is refused unless the relay's stamp org:<V> is the
// organisation the request names (checkVendor: as its genesis entry
// names it) and its requester's signature verifies (requesterKey).
func (v memberView) boxRequests(ctx context.Context) ([]boxRequest, error) {
	got, err := orgenrol.CrossRequests(ctx, v.mb, v.pins.OrgID)
	if err != nil {
		return nil, err
	}
	var out []boxRequest
	for _, c := range got {
		r := c.Request
		if slices.ContainsFunc(v.st.Requests, func(s orgpki.StatusGrantRequest) bool { return s.ID == r.ID }) ||
			slices.ContainsFunc(out, func(b boxRequest) bool { return b.r.ID == r.ID }) {
			continue
		}
		why := checkVendor(r)
		if why == nil && c.Stamp != r.VID {
			why = fmt.Errorf("request %s names organisation %s, but the relay received it from the account of organisation %s; nothing was signed", r.ID, r.VID, c.Stamp)
		}
		if why == nil {
			if _, err := requesterKey(r); err != nil {
				why = fmt.Errorf("request %s: %w; nothing was signed", r.ID, err)
			}
		}
		if why == nil && c.GivenBack {
			why = fmt.Errorf("the machine that made request %s gave it back: there is nothing to answer; nothing was signed", r.ID)
		}
		out = append(out, boxRequest{r: r, why: why})
	}
	return out, nil
}
