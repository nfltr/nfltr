// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The hosted issuer's delegation, the peer's side (the relay server's
// spec/HostedIssuer/HostedIssuer.tla Admits): the version's checks are
// client/orghosted's (the hosted signer on the relay runs the same);
// here a hosted certificate becomes a Checked peer and the version's rules
// the root's Policy.

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/nfltr/nfltr/relay/client/orghosted"
)

// HostedVerifier is a peer's check of hosted certificates: the newest
// version it took (orghosted.Verifier), persisted in a file.
type HostedVerifier struct {
	*orghosted.Verifier
	root  *x509.Certificate
	orgID string
}

// NewHostedVerifier is the verifier of organisation root, holding the
// version persisted at path (none when the file does not exist).
func NewHostedVerifier(root *x509.Certificate, path string) (*HostedVerifier, error) {
	orgID, err := OrgIDOfRoot(root)
	if err != nil {
		return nil, err
	}
	v, err := orghosted.NewVerifier(root, orgID, path)
	if err != nil {
		return nil, err
	}
	return &HostedVerifier{Verifier: v, root: root, orgID: orgID}, nil
}

// Policy is the rules of the version held: the root's, never a stamp's
// (HostedIssuer.tla OnlyRootGrants). Nil for none.
func (v *HostedVerifier) Policy() (*Policy, error) {
	h := v.Held()
	if h == nil || len(h.Delegation.Policy) == 0 {
		return nil, nil
	}
	var sp SignedPolicy
	if err := json.Unmarshal(h.Delegation.Policy, &sp); err != nil {
		return nil, fmt.Errorf("%w: %v", orghosted.ErrDelegation, err)
	}
	p, err := VerifyPolicy(sp, v.root, v.orgID)
	return &p, err
}

// Check is the peer's check of a hosted certificate at now against the
// version held (orghosted.Verifier.Check). Until is the earlier of the
// certificate's and the version's ends.
func (v *HostedVerifier) Check(leaf *x509.Certificate, now time.Time) (Checked, error) {
	id, _, err := v.check(leaf, now)
	return id, err
}

// check is Check and the version it checked against (the trace's issuer:
// OrgHosted.tla DelegationBound bounds an admission by its end).
func (v *HostedVerifier) check(leaf *x509.Certificate, now time.Time) (Checked, orghosted.Held, error) {
	h, until, err := v.Verifier.Check(leaf, now)
	if err != nil {
		return Checked{}, orghosted.Held{}, err
	}
	return Checked{Name: leaf.Subject.CommonName, Groups: slices.Clone(leaf.Subject.OrganizationalUnit), MachineID: MachineID(leaf),
		Person: PersonOf(leaf), App: AppOf(leaf), Serial: leaf.SerialNumber, Until: until}, h, nil
}

// hostedRules are the rules a hosted member is admitted by, also while the
// issuer, and its status, are off: those of the delegation v checks hosted
// certificates against, or of the status this machine took (status) when
// the root numbered them higher (HostedRules.tla Rules: both are the root's
// own signature, never a stamp's word). They stand for RulesLife after the
// stamp that says the delegation is the newest, by the delegation's end,
// and admit no one while v was shown newer ones (fresh).
// None held, or no stamp that says so: rules that admit no one.
func (v *Verifier) hostedRules(status *Rules, now time.Time) *Rules {
	v.mu.Lock()
	h, root := v.hosted, v.root
	if h == nil || h.Held() == nil {
		v.mu.Unlock()
		return &Rules{}
	}
	held := h.Held()
	s, err := v.stampOK(now)
	v.mu.Unlock()
	if err != nil {
		return &Rules{none: err}
	}
	p, err := h.Policy()
	if err != nil {
		return &Rules{none: err}
	}
	var pol Policy // number 0: the version carries no rules
	if p != nil {
		pol = *p
	}
	if p := status.under(root); p != nil && p.Number > pol.Number {
		pol = *p
	}
	return &Rules{held: &heldPolicy{at: s.At, until: minTime(held.Until, s.At.Add(RulesLife)), policy: pol, root: root, stamped: true}}
}

// Hosted reports whether leaf is a hosted renewal's: signed Ed25519 (the
// delegate key) and carrying an entry salt. An issuer's leaf of a hosted
// organisation carries a salt too, signed by its issuer.
func Hosted(leaf *x509.Certificate) bool {
	return leaf.SignatureAlgorithm == x509.PureEd25519 && orghosted.URIValue(leaf, orghosted.SaltURIPath) != "" && !leaf.IsCA &&
		leaf.Issuer.CommonName == HostedSignerName
}

// HostedSignerName is the issuer name of a hosted renewal (the relay
// server's hosted signer).
const HostedSignerName = "nfltr hosted signer"

// HostedSigned is the delegation v checks hosted certificates against, as
// the root signed it.
func (v *Verifier) HostedSigned() (*orghosted.SignedDelegation, error) {
	v.mu.Lock()
	h := v.hosted
	v.mu.Unlock()
	if h == nil || h.Held() == nil {
		return nil, errors.New("org: this machine holds no delegation of the hosted issuer")
	}
	var sd orghosted.SignedDelegation
	if err := json.Unmarshal(h.Signed(), &sd); err != nil {
		return nil, err
	}
	return &sd, nil
}
