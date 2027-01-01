// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
)

// The claim as the apps in the stores send it, from before the claim opened
// the carrier (claim.go): POST claim and POST chain, a request of its own,
// answered with the end's token, which the app's carrier then brings. Only a
// relay serves it, on the one claim state and budget (Rendezvous.claim,
// spec/ClaimCarrier.tla TakeOld); no client here sends it.
//
// Delete this file, and what no longer compiles without it, in the commit
// that moves store-engine.pin (make smoke-test-share-skew) to an app that
// claims as claim.go does. The routes then answer a POST with ErrUpdate.

// OldClaim reads the old claim r brings (a POST; old false: r is none); c
// nil: it answered r itself.
func OldClaim(w http.ResponseWriter, r *http.Request, kind Kind) (c *Claim, old bool) {
	if r.Method != http.MethodPost {
		return nil, false
	}
	c = new(Claim)
	if json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(c) != nil || !c.names(kind) {
		writeRequestErr(w)
		return nil, true
	}
	if c.V != RecordVersion {
		WriteError(w, ErrUpdate)
		return nil, true
	}
	c.ID = nil // it never asks for an end again
	return c, true
}

// AnswerOldClaim claims c, an OldClaim, at this relay: {sid, token, w[,
// signal][, quic][, drain]}. claimed is ServeClaim's.
func AnswerOldClaim(w http.ResponseWriter, rv *Rendezvous, kind Kind, c *Claim, ip netip.Addr, claimed func()) {
	e, _, err := rv.ClaimEnd(kind, c, ip)
	if err != nil {
		WriteError(w, err)
		return
	}
	if claimed != nil {
		claimed()
	}
	writeJSON(w, e.claimAnswer())
}
