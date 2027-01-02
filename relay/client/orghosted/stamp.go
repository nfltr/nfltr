// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orghosted

// The hosted signer's stamp over the issuer's CRL (the relay server's
// spec/HostedIssuer/HostedRemove.tla Stamp, PeerTake, Admit): with the
// root's machine off the issuer's CRL lapses, so its freshness comes from
// the hosted signer instead. The hosted signer signs (organisation, CRL
// number, CRL hash, time) with its delegate key over the newest issuer
// CRL it holds, never authoring or editing one; a member admits a hosted
// certificate only under a stamp at most StampLife old, signed by the
// delegate key of the live version it holds, over a CRL it holds whose
// number is not lower than the highest it has seen. The stamp also names
// the version of the root's the signer holds (HostedRules.tla): a member
// that holds an older one admits no hosted certificate until it has it, so
// a relay that keeps the next version back keeps no removed rule working.
// Prior art: TUF's timestamp role, which names the snapshot's version; RFC
// 6960's delegated OCSP responder.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"
)

// StampPrefix is what the delegate key's signature of a stamp covers
// before the body. v2: it names the root's version. A member that reads v1
// would ignore that, so it must refuse the whole stamp.
const StampPrefix = "nfltr-org-crlstamp-v2\x00"

// StampLife is how long a stamp stands for a certificate; the access rules
// of a version stand for less (relay orgid.RulesLife, an hour). StampEvery
// is how often the hosted signer stamps again when asked: well inside that
// hour with the member's own interval (10 minutes) added.
const (
	StampLife  = 24 * time.Hour
	StampEvery = 10 * time.Minute
)

// Stamp is the hosted signer's statement that the issuer CRL numbered
// Number, with SHA-256 CRLHash of its DER, and the root's version numbered
// Version (Delegation.Number: its rules, member list and delegate key are
// one signed body) are the newest it holds at At.
type Stamp struct {
	OrgID   string    `json:"org_id"`
	Number  int64     `json:"number"`
	CRLHash []byte    `json:"crl_hash"`
	Version int64     `json:"version"`
	At      time.Time `json:"at"`
}

// SignedStamp is a stamp's body (JSON) and the delegate key's signature.
type SignedStamp struct {
	Body []byte `json:"body"`
	Sig  []byte `json:"sig"`
}

// StampAnswer is the hosted signer's stamp with the CRL it covers and
// that CRL's issuer certificate (DER each): what a member takes
// (orgid.Verifier.TakeStamp). StampAsk asks for a stamp over CRL number
// Number or newer (0: the newest held).
type (
	StampAnswer struct {
		Stamp  SignedStamp `json:"stamp"`
		CRL    []byte      `json:"crl"`
		Issuer []byte      `json:"issuer"`
	}
	StampAsk struct {
		Number int64 `json:"number"`
	}
)

// CRLHash is the hash a stamp carries of a CRL's DER.
func CRLHash(crl []byte) []byte {
	s := sha256.Sum256(crl)
	return s[:]
}

// SignStamp is delegate's signature of s.
func SignStamp(delegate ed25519.PrivateKey, s Stamp) (SignedStamp, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return SignedStamp{}, err
	}
	return SignedStamp{Body: b, Sig: ed25519.Sign(delegate, append([]byte(StampPrefix), b...))}, nil
}

// VerifyStamp is the stamp ss carries when h's delegate key signed it for
// h's organisation, at now inside h's life and inside StampLife of the
// stamp's time (and not ahead of now by more than skew).
func (h Held) VerifyStamp(ss SignedStamp, now time.Time, skew time.Duration) (Stamp, error) {
	if !ed25519.Verify(h.Delegate, append([]byte(StampPrefix), ss.Body...), ss.Sig) {
		return Stamp{}, fmt.Errorf("%w: the CRL stamp is not signed by the delegate key of version %d in the form this nfltr reads (a relay older than v2.1.139 signs another: it must be updated)", ErrDelegation, h.Number)
	}
	var s Stamp
	if err := json.Unmarshal(ss.Body, &s); err != nil {
		return Stamp{}, fmt.Errorf("%w: the CRL stamp: %v", ErrDelegation, err)
	}
	switch {
	case s.OrgID != h.OrgID || s.Number < 1 || s.Version < 1 || len(s.CRLHash) != sha256.Size:
		return Stamp{}, fmt.Errorf("%w: the CRL stamp names another organisation, no number, no version or no hash", ErrDelegation)
	case !now.Before(h.Until):
		return Stamp{}, fmt.Errorf("%w: the delegation that signed the CRL stamp ended at %s", ErrDelegation, h.Until.UTC().Format(time.RFC3339))
	case s.At.After(now.Add(skew)):
		return Stamp{}, fmt.Errorf("%w: the CRL stamp is dated %s, ahead of this machine's clock", ErrDelegation, s.At.UTC().Format(time.RFC3339))
	case !now.Before(s.At.Add(StampLife)):
		return Stamp{}, fmt.Errorf("%w: the newest CRL stamp (%s) is over %v old", ErrDelegation, s.At.UTC().Format(time.RFC3339), StampLife)
	}
	return s, nil
}
