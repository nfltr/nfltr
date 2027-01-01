// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/nfltr/nfltr/relay/client/orgcrl"
)

// The CRL message and its mark are orgcrl's, which the relay links alone.
type (
	CRLMessage    = orgcrl.Message
	CRLMark       = orgcrl.Mark
	SignedCRLMark = orgcrl.SignedMark
)

// MaxCRLCopy is the longest CRLMessage the relay's own copy takes.
const MaxCRLCopy = orgcrl.MaxCopy

// SignCRLMark is orgcrl.Sign.
func SignCRLMark(key ed25519.PrivateKey, orgID string, crl *x509.RevocationList) (SignedCRLMark, error) {
	return orgcrl.Sign(key, orgID, crl)
}

// WholeCRL is the CRL message of p, what the relay's copy of organisation
// orgID's CRL gave: p's own, or where p says it is incomplete the newest one
// in the mailbox.
func WholeCRL(ctx context.Context, mb Mailbox, orgID string, p []byte) (CRLMessage, error) {
	var cm CRLMessage
	if err := json.Unmarshal(p, &cm); err != nil || cm.Incomplete == nil {
		return cm, err
	}
	return pullCRL(ctx, mb, orgID)
}

// pullCRL is the newest CRL message in orgID's mailbox.
func pullCRL(ctx context.Context, mb Mailbox, orgID string) (CRLMessage, error) {
	const incomplete = "the relay's copy of the CRL is incomplete (the list is too long for it), and the mailbox "
	var cm CRLMessage
	envs, _, err := mb.Pull(ctx, CRLMailbox(orgID), 0, 0, 0)
	if err != nil {
		return cm, fmt.Errorf(incomplete+"was not read: %w", err)
	}
	if len(envs) == 0 {
		return cm, errors.New(incomplete + "holds none")
	}
	return cm, json.Unmarshal(envs[len(envs)-1].Payload, &cm)
}
