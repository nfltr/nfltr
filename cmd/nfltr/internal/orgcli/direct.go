// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// Direct grants (relay client/orgid direct.go): nfltr access approve signs
// the grant with this machine's key for the requester's key and puts it
// in the request's drop box, which the requester's machine holds; nfltr
// access grants there takes it; nfltr access revoke keeps a revoke that
// this machine's sessions carry to serving machines. No issuer signs or
// carries any of it (the issuer still gets the approval and the revoke:
// machines of an older nfltr read grants from its status, and its CRL is
// the revocations' fallback).

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// requesterKey is the key that signed request r (its Req, checked against
// its Digest): the key a direct grant names.
func requesterKey(r orgpki.StatusGrantRequest) (string, error) {
	var rs orgid.SignedAct
	if json.Unmarshal([]byte(r.Req), &rs) != nil {
		return "", errors.New("the request carries no request its requester signed")
	}
	c, err := x509.ParseCertificate(rs.Cert)
	sum := sha256.Sum256(rs.Body)
	if err != nil || hex.EncodeToString(sum[:]) != r.Digest || !orgid.RootSigned(c, append([]byte(orgid.GrantActPrefix), rs.Body...), rs.Sig) {
		return "", errors.New("the request is not the one its requester signed")
	}
	return orglog.KeyID(c.PublicKey)
}

// mayApprove: the member log this machine holds names it an approver of
// r, not r's requester.
func (v memberView) mayApprove(r orgpki.StatusGrantRequest) error {
	cert, err := v.id.Certificate()
	if err != nil {
		return err
	}
	return v.id.Verifier().CheckApprover(cert.Leaf, r.Where, r.Service, r.Who)
}

// mayApproveCross is mayApprove for a request of another organisation:
// the root's approvers rule names this machine's person, an admin alone
// does not (CheckCrossApprover).
func (v memberView) mayApproveCross(r orgpki.StatusGrantRequest) error {
	cert, err := v.id.Certificate()
	if err != nil {
		return err
	}
	return v.id.Verifier().CheckCrossApprover(cert.Leaf, r.Where, r.Service, r.Who)
}

// signed is a signed with this machine's key, as JSON.
func (v memberView) signed(e env, a orgpki.GrantAct) (orgpki.GrantRequest, error) {
	cert, err := v.id.Certificate()
	if err != nil {
		return orgpki.GrantRequest{}, err
	}
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return orgpki.GrantRequest{}, errors.New("this machine's organisation key cannot sign")
	}
	a.OrgID = v.pins.OrgID
	return orgpki.SignGrant(a, key, cert.Certificate[0], e.now())
}

// sendDirect signs a, the direct grant answering r, and puts it in r's
// drop box.
func (v memberView) sendDirect(ctx context.Context, e env, a orgpki.GrantAct, r orgpki.StatusGrantRequest) error {
	sa, err := v.signed(e, a)
	if err != nil {
		return err
	}
	sa.Req = []byte(r.Req)
	raw, err := json.Marshal(sa)
	if err != nil {
		return err
	}
	if err := orgenrol.SendDirectGrant(ctx, v.mb, v.pins.OrgID, r.ID, raw, time.Until(a.Until)); err != nil {
		return fmt.Errorf("the grant's drop box: %w; the requester holds no grant", err)
	}
	return nil
}

// sendCrossDirect signs a, the direct grant answering r, a request of
// another organisation (r.VID), and puts it, with this machine's issuer
// beside it, in the box of r that the vendor's machine reads
// (orgenrol.SendCrossDirect).
func (v memberView) sendCrossDirect(ctx context.Context, e env, a orgpki.GrantAct, r orgpki.StatusGrantRequest) error {
	sa, err := v.signed(e, a)
	if err != nil {
		return err
	}
	sa.Req = []byte(r.Req)
	raw, err := json.Marshal(sa)
	if err != nil {
		return err
	}
	cert, err := v.id.Certificate()
	if err != nil || len(cert.Certificate) < 2 {
		return errors.New("this machine holds no issuer certificate to send beside the grant; nothing was sent")
	}
	if err := orgenrol.SendCrossDirect(ctx, v.mb, v.pins.OrgID, r.VID, r.ID, raw, cert.Certificate[1], time.Until(a.Until)); err != nil {
		return fmt.Errorf("the vendor's grant box: %w; the vendor holds no grant", err)
	}
	return nil
}

// takeDirect takes the direct grants in the drop boxes of this machine's
// open requests (the status lists them) and returns them.
func (v memberView) takeDirect(ctx context.Context) ([]orgpki.GrantAct, error) {
	cert, err := v.id.Certificate()
	if err != nil {
		return nil, err
	}
	own, err := orglog.KeyID(cert.Leaf.PublicKey)
	if err != nil {
		return nil, err
	}
	var took []orgpki.GrantAct
	for _, r := range v.st.Requests {
		if k, err := requesterKey(r); err != nil || k != own {
			continue
		}
		grants, err := orgenrol.DirectGrants(ctx, v.mb, v.pins.OrgID, r.ID, 0)
		if err != nil {
			return took, fmt.Errorf("request %s's drop box: %w", r.ID, err)
		}
		for _, g := range grants {
			var sa orgid.SignedAct
			var a orgpki.GrantAct
			if v.id.TakeDirectGrant(g) == nil && json.Unmarshal(g, &sa) == nil && json.Unmarshal(sa.Body, &a) == nil {
				took = append(took, a)
			}
		}
	}
	return took, nil
}

// revokeDirect signs a revoke of request (or grant) id with this
// machine's key, keeps it, and publishes every revoke this key signed in
// its revoke mailbox on the relay (orgenrol.PublishRevokes): the serving
// machines holding a grant this key signed read it there with no issuer
// running (relay spec/crossgrant DeliverM), and this machine's sessions
// carry it too in their head exchange (orggossip Gossip.Revokes); each
// refuses every grant of id this machine signed. Run again, it publishes
// the same revokes again.
func (v memberView) revokeDirect(ctx context.Context, e env, id string) error {
	sa, err := v.signed(e, orgpki.GrantAct{Act: orgpki.GrantRevoke, ID: id})
	if err != nil {
		return err
	}
	raw, err := json.Marshal(sa)
	if err != nil {
		return err
	}
	if _, err := v.id.TakeRevokes([][]byte{raw}); err != nil {
		return fmt.Errorf("this machine kept no revoke (%w): nothing was published; run nfltr access revoke %s again", err, id)
	}
	cert, err := v.id.Certificate()
	if err != nil {
		return err
	}
	key, err := orglog.KeyID(cert.Leaf.PublicKey)
	if err != nil {
		return err
	}
	if err := orgenrol.PublishRevokes(ctx, v.mb, v.pins.OrgID, key, withRevoke(v.id.RevokesBy(key), id, raw)); err != nil {
		return fmt.Errorf("the relay took no revoke for the serving machines (%w): this machine holds it and its own sessions carry it; run nfltr access revoke %s again once the relay answers", err, id)
	}
	return nil
}

// withRevoke is rm with raw, this machine's revoke of request id, when rm
// holds none of id: a machine keeps no revoke of a key its member log
// names no approver yet (orgid KeepRevokes), nor past its bound, and the
// serving machines' logs may be ahead of this one's.
func withRevoke(rm orgid.RevokeMessage, id string, raw []byte) orgid.RevokeMessage {
	for _, r := range rm.Revokes {
		var sa orgid.SignedAct
		var a orgpki.GrantAct
		if json.Unmarshal(r, &sa) == nil && json.Unmarshal(sa.Body, &a) == nil && a.ID == id {
			return rm
		}
	}
	rm.Revokes = append(rm.Revokes, raw)
	return rm
}

// sentDirect is where this machine records the direct grant it put in
// request id's drop box (dir: the organisation's config directory). The
// box only appends: a re-run of the approve (its issuer still off, the
// request still open) takes the recorded grant again, never a second one
// with a later end.
func sentDirect(dir, id string) string {
	sum := sha256.Sum256([]byte(id)) // the id is the relay's: never a path
	return filepath.Join(dir, "direct-sent", hex.EncodeToString(sum[:16])+".json")
}

// loadSentDirect is the direct grant recorded for r, while it lasts.
func loadSentDirect(dir string, r orgpki.StatusGrantRequest) (orgpki.GrantAct, bool) {
	var a orgpki.GrantAct
	b, err := os.ReadFile(sentDirect(dir, r.ID))
	if err != nil || json.Unmarshal(b, &a) != nil || a.ID != r.ID || a.Digest != r.Digest || !time.Now().Before(a.Until) {
		return orgpki.GrantAct{}, false
	}
	return a, true
}

// saveSentDirect records a, sent to its request's drop box, and drops the
// records whose grant has ended.
func saveSentDirect(dir string, a orgpki.GrantAct) error {
	d := filepath.Dir(sentDirect(dir, a.ID))
	if err := os.MkdirAll(d, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		return err
	}
	old, _ := filepath.Glob(filepath.Join(d, "*.json"))
	for _, p := range old {
		var o orgpki.GrantAct
		if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &o) == nil && time.Now().After(o.Until) { // #nosec G304 -- this machine's own organisation directory
			_ = os.Remove(p)
		}
	}
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return atomicfile.Write(sentDirect(dir, a.ID), b, 0o600)
}
