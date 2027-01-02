// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// ImportHint names the command that takes a rotation's record a person
// carried: every refusal of another organisation's root ends with it.
const ImportHint = "nfltr org partner FILE takes the record file that organisation's owner sends (nfltr org rotate writes it), with no relay"

// TrustOrg is Trust of another organisation by its id (a vendor's
// engineer reaching a customer's machine on a cross-organisation grant),
// followed across its root's rotations (spec/partnerroot/PartnerRoot.tla
// Deliver, Open on a vendor's machine). The relay's root message carries
// the rotation's record (orgpki.RootMessage.Record): its genesis entry,
// signed by the key orgID is the hash of (taken on first use, as an SSH
// host key is, RFC 4251 4.1, and kept in ps), and its newest rotate
// entry, signed by a recovery key that genesis names. ps takes it only
// above the position it holds (orgid.Partners.Take, written before it is
// used), and the root the relay shows must be the one ps holds then: a
// relay that replays an older root, or shows another, is refused, also
// after a restart. A machine shown two member logs under one id refuses
// the organisation until a person imports the record by hand. The
// verifier is made from the root and the issuer's CRL, the two things the
// relay gives an account that is not the organisation's, and never reads
// its member log (orgid.Verifier.Foreign).
func TrustOrg(ctx context.Context, mb Mailbox, ps *orgid.Partners, orgID string, wait time.Duration, now func() time.Time) (*orgid.Verifier, error) {
	data, err := latest(ctx, member(mb), orgpki.RootMailbox(orgID), min(pollWait, wait))
	if err == nil && data == nil {
		err = ErrNoMessage
	}
	if err != nil {
		return nil, fmt.Errorf("organisation %s's root: %w (nfltr org status on that organisation's machine names its id and says whether its issuer serves)", orgID, err)
	}
	var rm orgpki.RootMessage
	if err := json.Unmarshal(data, &rm); err != nil {
		return nil, err
	}
	root, err := x509.ParseCertificate(rm.Root)
	if err != nil {
		return nil, err
	}
	rec, err := x509.ParseCertificate(rm.Recovery)
	if err != nil {
		return nil, err
	}
	var shown error
	if rm.Record != nil {
		// Whatever the relay shows is offered; what this machine holds
		// afterwards is what counts (a replay, a second genesis and a
		// record no recovery key signed leave it as it was, and the checks
		// below refuse the relay's root).
		_, _, shown = ps.Take(orgid.Pin{ID: orgID}, *rm.Record, now())
	}
	held, ok := ps.Held(orgID)
	if !ok && shown != nil {
		return nil, fmt.Errorf("the relay's record of organisation %s's root: %w", orgID, shown)
	}
	if !ok {
		return nil, fmt.Errorf("the relay's root for organisation %s comes with no record of its member log (its genesis entry), so nothing ties that root to the id: its issuer publishes the record when it runs (nfltr org status on that organisation's machine says whether it serves)", orgID)
	}
	if err := ps.Refused(orgID); err != nil {
		return nil, fmt.Errorf("%w: someone holding that organisation's first root key signed a second member log, and this machine cannot tell which is its owner's. Check with the owner, then: %s", err, ImportHint)
	}
	if err := ps.CheckCerts(orgID, root, rec); err != nil {
		return nil, fmt.Errorf("the relay's root for organisation %s: %w. This machine holds rotate position %d of it (last confirmed %s): the relay shows an older root, or one its recovery key did not certify. %s", orgID, err, held.N, held.At.UTC().Format(time.RFC3339), ImportHint)
	}
	ver, _, _, _, err := trust(ctx, mb, orgID, Pins{Root: orgid.Fingerprint(root), Recovery: orgid.Fingerprint(rec)}, time.Time{}, wait, now)
	if err != nil {
		return nil, fmt.Errorf("organisation %s under the root this machine holds (rotate position %d, last confirmed %s): %w. If it rotated its root since, the relay keeps the rotation from this machine: %s", orgID, held.N, held.At.UTC().Format(time.RFC3339), err, ImportHint)
	}
	ver.Foreign()
	ps.Confirm(orgID, held.Root, ver.Stated())
	return ver, nil
}

// crossPoll is one long-poll of another organisation's answers to this
// one. Short: the issuer makes that mailbox with its first answer, and
// until it exists the relay serves the read in this machine's own
// account, where nothing arrives (it tells a caller nothing of an
// organisation's mailboxes that an unknown id would not).
const crossPoll = time.Second

// SendCrossGrant is SendGrant of this machine's request to orgID, another
// organisation, as a machine of organisation vendorID (orgid.VendorOrgID
// of its member log): the request goes on orgID's enrol drop box, the one
// mailbox of it another account appends to, for as long as an approval may
// answer it (orgpki.OrderLife: its approvers read it there while no issuer
// runs), and its answer is read in
// orgpki.VendorAnswersMailbox(orgID, vendorID), the one this
// organisation's account reads.
func SendCrossGrant(ctx context.Context, mb Mailbox, orgID, vendorID string, g orgpki.GrantRequest, wait time.Duration) (orgpki.GrantAnswer, error) {
	a, err := exchangeIn(ctx, mb, orgID, orgpki.VendorAnswersMailbox(orgID, vendorID), crossPoll, orgpki.Request{ID: randomID(), Grant: &g}, orgpki.OrderLife, wait)
	if err != nil {
		return orgpki.GrantAnswer{}, err
	}
	if a.Grant == nil {
		return orgpki.GrantAnswer{}, fmt.Errorf("the issuer's answer names no grant act")
	}
	return *a.Grant, nil
}

// CrossGrants are the grants orgID's issuer signed for organisation
// vendorID's requests and holds in its answers to it
// (orgpki.VendorAnswersMailbox), with the issuer certificate beside the
// newest: what orgid.Identity.TakeCrossOrg takes (it checks both under
// orgID's root). None yet is no error. The organisation's status, which
// lists every vendor's grants and its people, is not read.
func CrossGrants(ctx context.Context, mb Mailbox, orgID, vendorID string) (issuer *x509.Certificate, grants []*x509.Certificate, err error) {
	var cursor uint64
	for {
		envs, _, err := member(mb).Pull(ctx, orgpki.VendorAnswersMailbox(orgID, vendorID), cursor, 0, 0)
		if err != nil {
			return nil, nil, fmt.Errorf("organisation %s's answers to organisation %s: %w", orgID, vendorID, err)
		}
		if len(envs) == 0 {
			return issuer, grants, nil
		}
		for _, e := range envs {
			cursor = e.Seq
			var a orgpki.Answer
			if json.Unmarshal(e.Payload, &a) != nil || a.Cert == nil {
				continue
			}
			g, gerr := x509.ParseCertificate(a.Cert)
			iss, ierr := x509.ParseCertificate(a.Issuer)
			if gerr != nil || ierr != nil {
				continue
			}
			issuer, grants = iss, append(grants, g)
		}
	}
}

// CrossDenied are the ids of organisation vendorID's requests that
// orgID's approvers denied, as orgID's issuer's answers to vendorID still
// hold them (an answer is kept an hour): what tells a vendor's machine
// that a request of its organisation will get no grant. None is no error.
func CrossDenied(ctx context.Context, mb Mailbox, orgID, vendorID string) ([]string, error) {
	var ids []string
	var cursor uint64
	for {
		envs, _, err := member(mb).Pull(ctx, orgpki.VendorAnswersMailbox(orgID, vendorID), cursor, 0, 0)
		if err != nil {
			return nil, fmt.Errorf("organisation %s's answers to organisation %s: %w", orgID, vendorID, err)
		}
		if len(envs) == 0 {
			return ids, nil
		}
		for _, e := range envs {
			cursor = e.Seq
			var a orgpki.Answer
			if json.Unmarshal(e.Payload, &a) == nil && a.Grant != nil && a.Grant.Denied && a.Grant.Request != "" {
				ids = append(ids, a.Grant.Request)
			}
		}
	}
}

// CrossRequest is a request of another organisation's machine read in an
// organisation's request drop box (CrossRequests): Stamp is the
// organisation the relay stamped its envelope with (orgpki.OrgSenderPrefix),
// Request the request as the issuer would list it (orgpki.CrossAskOf).
type CrossRequest struct {
	Stamp   string
	Request orgpki.StatusGrantRequest
	// GivenBack: the machine that made it withdrew it since (orgpki
	// GiveBack): there is nothing to answer.
	GivenBack bool
}

// CrossRequests are the requests of other organisations' machines in
// orgID's request drop box (orgpki.EnrolMailbox), as one of orgID's
// approvers reads them while no issuer lists them in the status (the
// issuer off): the relay admits that pull to the machines its latest
// verified status names approvers (the relay model Reach.tla
// ApproverRead). The whole box is read and never acknowledged: it stays
// the issuer's, which alone takes from it. Envelopes of this account
// and requests whose signature does not verify are passed over. The
// stamp is the relay's word: the caller checks it against Request.VID
// before it signs anything.
func CrossRequests(ctx context.Context, mb Mailbox, orgID string) ([]CrossRequest, error) {
	mb = declared(mb, "") // a drop box: read undeclared, as the issuer reads it
	now := time.Now()
	var out []CrossRequest
	var cursor uint64
	for {
		envs, _, err := mb.Pull(ctx, orgpki.EnrolMailbox(orgID), cursor, 0, 0)
		if err != nil {
			return nil, fmt.Errorf("organisation %s's request box: %w", orgID, err)
		}
		if len(envs) == 0 {
			return out, nil
		}
		for _, e := range envs {
			cursor = e.Seq
			var req orgpki.Request
			stamp := stampedOrg(e.Sender)
			if stamp == "" || json.Unmarshal(e.Payload, &req) != nil || req.Grant == nil {
				continue
			}
			if r, err := orgpki.CrossAskOf(orgID, *req.Grant, now); err == nil {
				out = append(out, CrossRequest{Stamp: stamp, Request: r})
				continue
			}
			for i, c := range out { // after the request, as its machine sent them
				if id, ok := orgpki.GivenBack(orgID, *req.Grant, c.Request.Req, now); ok && id == c.Request.ID {
					out[i].GivenBack = true
				}
			}
		}
	}
}
