// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// Giving access back across organisations: the machine that made a
// request of another organisation withdraws it, answered or not. It is
// the holder's revoke of Grant.tla (Revoke), signed by a machine the
// customer's log does not hold, so only the key that signed the request
// counts: it narrows that request's access and nothing else.

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// GiveBack is the act that gives back request id, made of the customer's
// organisation orgID by a machine of organisation vorg, whose genesis
// entry is genesis: signed (SignGrant) by the key that signed the request
// and sent as the request was (orgenrol SendCrossGrant).
func GiveBack(orgID, id, vorg, genesis string) GrantAct {
	return GrantAct{OrgID: orgID, Act: GrantRevoke, ID: id, VOrg: vorg, Genesis: genesis}
}

// crossAct reads r's act into a: true when a machine of another
// organisation signed it as such, a request or its giving back.
func crossAct(r GrantRequest, a *GrantAct) bool {
	return json.Unmarshal(r.Body, a) == nil && (a.Act == GrantAsk || a.Act == GrantRevoke) && a.VOrg != "" && r.Cert != nil
}

// GivenBack is the request that r gives back, when r is signed as GiveBack
// is, for organisation orgID and not void at now, by the key that signed
// the request req (its GrantRequest, JSON): what an approver's machine
// reads beside the request in the request box while no issuer runs.
func GivenBack(orgID string, r GrantRequest, req string, now time.Time) (id string, ok bool) {
	var a GrantAct
	if !crossAct(r, &a) || a.Act != GrantRevoke || a.OrgID != orgID || actVoid(a.NotAfter, now) {
		return "", false
	}
	_, _, cert, why := crossAskSigner(r, now)
	return a.ID, why == "" && signedRequest(cert, req) == nil
}

// signedRequest: cert's key signed the request req (its GrantRequest,
// JSON).
func signedRequest(cert *x509.Certificate, req string) error {
	var r GrantRequest
	if err := json.Unmarshal([]byte(req), &r); err != nil {
		return fmt.Errorf("the request: %w", err)
	}
	asked, err := x509.ParseCertificate(r.Cert)
	if err != nil {
		return fmt.Errorf("the request's certificate: %w", err)
	}
	if !bytes.Equal(asked.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo) {
		return errors.New("another key made that request")
	}
	return nil
}

// crossGiveBack revokes the request a gives back (requestRevoke), as its
// holder. The log names the signer with its organisation: its certificate,
// which this organisation did not issue, may state any person. Callers
// hold mu.
func (i *Issuer) crossGiveBack(a GrantAct, name, person string, cert *x509.Certificate, now time.Time) (GrantAnswer, error) {
	e := Entry{Time: now, Act: ActGrantRevoke, Name: name, Actor: person, Grant: &GrantEntry{ID: a.ID}}
	req := i.grants.reqs[a.ID]
	if req == nil || req.VOrg != a.VOrg { // one answer for both: it says nothing of the customer's own requests
		return GrantAnswer{}, i.refuseStranger(e, "no such request of that organisation")
	}
	if err := signedRequest(cert, req.Req); err != nil {
		return GrantAnswer{}, i.refuseStranger(e, fmt.Sprintf("request %s is given back by the machine that made it: %v", a.ID, err))
	}
	if why := i.overOf(req, now); why != "" { // as a stranger's: the certificate may state another name each time
		return GrantAnswer{}, i.refuseStranger(e, why)
	}
	return i.requestRevoke(req, cmp.Or(person, name)+" of organisation "+req.VID, false, true, now)
}
