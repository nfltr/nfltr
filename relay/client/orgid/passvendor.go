// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// A pass to another organisation's key (spec/passon/PassVendor.tla,
// spec/proverif/passvendor.pv). A step names that organisation by its member
// log's genesis id (passStep.VOrg), which pins its root, as an approval of a
// cross-organisation request does (crossgrant.go), and the serving machine
// checks the key as it checks a cross-organisation grant's: by the verifier
// it holds of exactly that organisation. That organisation's people never
// become this one's: no rule applies to them.

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
)

var errHostedOutside = errors.New("the relay renewed this machine's certificate while its organisation's issuer was off, and no other organisation can check such a one: have the issuer run (nfltr up on its machine), then try again")

// checkOutside fills f.members with the keys p names of another
// organisation, once everything this organisation says of p stands: the
// session's (leaf, issued by vissuer) and those that signed a step for the
// next one. vid is that organisation's id. The error wraps
// orggossip.ErrVendorUnheld where the client's head exchange may bring what
// this machine lacks; only then is the organisation wanted (KeepVendor
// takes up no other: PassVendor.tla takes-up-any). Callers hold mu.
func (v *Verifier) checkOutside(p pass, leaf, vissuer *x509.Certificate, f passFacts, now time.Time) (vid string, err error) {
	out := p.out()
	vorg, end := p.steps[out].VOrg, p.steps[out].end()
	for _, s := range p.steps {
		end = minTime(end, s.end())
	}
	switch {
	case v.log.Org() == vorg:
		return "", errPassOwnKey
	case vissuer == nil || Hosted(leaf):
		return "", errHostedOutside
	}
	vd := v.heldVendor(vorg)
	if vd == nil || vd.logOrg() != vorg {
		v.want(vorg, end)
		return "", fmt.Errorf("%w: this machine holds no member log of organisation %s, the pass's", orggossip.ErrVendorUnheld, idHead(vorg))
	}
	refused := func(c *x509.Certificate, err error) error {
		v.want(vorg, end)
		return fmt.Errorf("%w: its organisation does not admit %s: %v", orggossip.ErrVendorUnheld, c.Subject.CommonName, err)
	}
	id, err := vd.Check(leaf, vissuer, Peer{}, now) // PassVendor.tla org-unchecked, holder-loss-ignored, root-ignored, vendor-no-lapse
	if err != nil {
		return "", refused(leaf, err)
	}
	f.members[f.holder] = passMember{who: vd.grantPrincipal(id), until: id.Until}
	for i := out + 1; i < len(p.steps); i++ {
		// Whoever signed the step below: by the certificate they signed it
		// under alone. This machine reads no status of theirs that would name
		// them once it ended, so what they passed on ends with it
		// (middle-certificate-ignored).
		c, key := p.certs[i], p.signers[i]
		by, err := vd.Check(c, vd.passIssuer(c), Peer{}, now) // signer-org-unchecked, engineer-loss-ignored, middle-root-ignored
		switch {
		case !now.Before(c.NotAfter):
			return "", fmt.Errorf("%w (%s signed it under a certificate that ended %s)", errPassEnded, p.steps[i-1].Who, c.NotAfter.UTC().Format(time.RFC3339))
		case err != nil:
			return "", refused(c, err)
		}
		if m, ok := f.members[key]; ok { // the session's own key signed it: both certificates count
			by.Until = minTime(by.Until, m.until)
		}
		f.members[key] = passMember{who: vd.grantPrincipal(by), until: by.Until}
	}
	v.want(vorg, end) // its list is followed while the pass may run (HeldVendors)
	if v.partners != nil {
		if h, ok := v.partners.HeldGenesis(vorg); ok {
			return h.ID, nil
		}
	}
	return OrgIDOfRoot(vd.Root())
}

// OutsideCaller reports whether certs, a chain that AdmitClient let in, is
// another organisation's machine: on a grant, or on a pass that names it. The
// names in its certificate are then that organisation's word, and may be the
// very names of this one's members.
func OutsideCaller(certs []*x509.Certificate) bool {
	if len(certs) == 0 {
		return false
	}
	last := certs[len(certs)-1]
	if len(certs) > 3 || !isPass(last) {
		return len(certs) > 3
	}
	raw, err := base64.RawURLEncoding.DecodeString(last.URIs[0].Query().Get("chain"))
	if err != nil {
		return true
	}
	p, err := readPass(raw, PassOrg(raw))
	return err != nil || p.out() >= 0
}

// OutsidePass is a pass to another organisation's machine as this
// organisation's issuer reads it: the step out, and who signed what it
// stands on.
type OutsidePass struct {
	ID, Who, Where, Service string
	VOrg                    string    // the other organisation's member log, by its genesis id
	Signed                  time.Time // the last of its steps
	Until                   time.Time
	Steps                   []string // the steps' ids, the first giver's first, the step out last
	Signers                 []string // who signed each (orglog.KeyID)
}

// ReadOutsidePass reads the pass chain of organisation orgID, whose last step
// is the one out of it: the signatures and the links are checked, nothing
// else.
func ReadOutsidePass(chain []byte, orgID string) (OutsidePass, error) {
	p, err := readPass(chain, orgID)
	if err != nil {
		return OutsidePass{}, err
	}
	last := len(p.steps) - 1
	if p.out() != last {
		return OutsidePass{}, errPassForm
	}
	s := p.steps[last]
	o := OutsidePass{ID: s.ID, Who: s.Who, Where: s.Where, Service: s.Service, VOrg: s.VOrg, Until: s.end(), Signers: p.signers}
	for i, x := range p.steps {
		o.Steps = append(o.Steps, x.ID)
		if x.At.After(o.Signed) {
			o.Signed = x.At
		}
		if o.Until = minTime(o.Until, x.end()); last-i > x.More {
			return OutsidePass{}, errPassSteps
		}
	}
	return o, nil
}

// StandsOn reports whether chain, a pass of organisation orgID, holds step id,
// signed by key, below the very step out that listed ends with: what an
// issuer asks of a revoke that a machine of another organisation signs. end is
// the step's.
func StandsOn(chain, listed []byte, orgID, id, key string) (end time.Time, ok bool) {
	p, err := readPass(chain, orgID)
	if err != nil {
		return time.Time{}, false
	}
	l, err := readPass(listed, orgID)
	out := p.out()
	if err != nil || out < 0 || l.out() != out || len(l.steps) != out+1 || l.ups[out] != p.ups[out] {
		return time.Time{}, false
	}
	for i, s := range p.steps {
		if len(p.steps)-1-i > s.More { // passed on more often than allowed: it opens nothing, so nothing of it is to end
			return time.Time{}, false
		}
	}
	for i := out + 1; i < len(p.steps); i++ {
		if p.steps[i].ID == id && p.signers[i] == key {
			return p.steps[i].end(), true
		}
	}
	return time.Time{}, false
}
