// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package orgcrl is what an organisation's issuer publishes of its CRL: the
// message, and the signed mark that stands on the relay's copy for a CRL too
// long for it. The relay reads both and links no more of a member than this:
// standard library only.
package orgcrl

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Message is the issuer's CRL and its certificate (a verifier needs the
// issuer to check it, and a machine still under the previous issuer has
// not got the new one).
type Message struct {
	CRL    []byte `json:"crl"`
	Issuer []byte `json:"issuer"`
	// Incomplete, on the relay's copy alone: the CRL is too long for the copy
	// and is not here; the mailbox has it (orgid.WholeCRL).
	Incomplete *SignedMark `json:"incomplete,omitempty"`
}

// MaxCopy is the longest Message the relay's own copy takes (the relay's
// own bound). The mailbox takes a longer one. A CRL is one signed list, so a
// part of it would be another list, which a machine would take as the whole:
// the issuer never cuts it. Past MaxCopy it puts a message with no CRL and
// a SignedMark on the copy, "incomplete: read the mailbox", and a machine
// that reads the mark does so (spec/enrol/CrlCarriers.tla FullFrom).
const MaxCopy = 64 << 10

// markPrefix precedes the signed bytes of a CRL mark.
const markPrefix = "nfltr-org-crl-incomplete-v1\x00"

// Mark says of the organisation's CRL Number, signed at This and good
// until Next, that the relay's copy does not hold it.
type Mark struct {
	OrgID  string    `json:"org"`
	Number int64     `json:"number"`
	This   time.Time `json:"this"`
	Next   time.Time `json:"next"`
}

// SignedMark is a Mark (its JSON) signed with the issuer's key.
type SignedMark struct {
	Body []byte `json:"body"`
	Sig  []byte `json:"sig"`
}

// Sign is the mark of crl, organisation orgID's, signed with its
// issuer's key.
func Sign(key ed25519.PrivateKey, orgID string, crl *x509.RevocationList) (SignedMark, error) {
	if crl.Number == nil || !crl.Number.IsInt64() {
		return SignedMark{}, errors.New("the CRL has no number")
	}
	b, err := json.Marshal(Mark{OrgID: orgID, Number: crl.Number.Int64(), This: crl.ThisUpdate.UTC(), Next: crl.NextUpdate.UTC()})
	if err != nil {
		return SignedMark{}, err
	}
	return SignedMark{Body: b, Sig: ed25519.Sign(key, append([]byte(markPrefix), b...))}, nil
}

// Verify is the mark s holds when issuer signed it for organisation orgID.
// It says nothing of issuer itself: a machine that reads a mark reads the
// mailbox, whoever made it.
func (s SignedMark) Verify(issuer *x509.Certificate, orgID string) (Mark, error) {
	var m Mark
	pub, ok := issuer.PublicKey.(ed25519.PublicKey)
	if !ok || !ed25519.Verify(pub, append([]byte(markPrefix), s.Body...), s.Sig) {
		return m, errors.New("the mark of an incomplete CRL copy is not signed by the issuer beside it")
	}
	if err := json.Unmarshal(s.Body, &m); err != nil {
		return m, fmt.Errorf("the mark of an incomplete CRL copy: %w", err)
	}
	if m.OrgID != orgID || m.Number <= 0 {
		return m, fmt.Errorf("the mark of an incomplete CRL copy names CRL %d of organisation %q", m.Number, m.OrgID)
	}
	return m, nil
}
