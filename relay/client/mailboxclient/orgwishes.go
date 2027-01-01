// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package mailboxclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// The owner's wishes from the dashboard (the relay's /api/v1/org-wishes/<org
// id>), waiting for the root's machine (nfltr access approve), which reads
// each as a claim, says what it changes from the organisation it verified
// itself, and signs only what the owner approves there. The relay can make
// any wish: a wish commits nothing.
//
// Any wish but a renewal of the issuer is a change of people or machines: it
// lives RequestLife from At (the machine refuses it after), and the machine
// reports its result once (ReportOrgWish), which the dashboard shows.

// ActRenew is a renewal's Act.
const ActRenew = "renew"

// OrgWish is one pending wish.
type OrgWish struct {
	ID     string   `json:"id"`
	Act    string   `json:"act"`              // ActRenew, or a change's: Changes says it
	Groups []string `json:"groups,omitempty"` // a renewal's groups (widen), none: the issuer's
	// Changes is what a change asks, a list, as the relay gave it: the root's
	// machine reads all of it or refuses it.
	Changes json.RawMessage `json:"changes,omitempty"`
	At      time.Time       `json:"at"`
}

// RequestLife is a change's life from its At (5 min, not queued; the relay
// marks a request no result reached a minute after it expired).
const RequestLife = 5 * time.Minute

// The results a machine reports (ReportOrgWish).
const (
	ResultDone   = "done"
	ResultFailed = "failed"
)

// OrgWishesPath is the wishes' route for orgID.
func OrgWishesPath(orgID string) string { return "/api/v1/org-wishes/" + url.PathEscape(orgID) }

// OrgWishes is the relay's pending wishes for orgID.
func (c Client) OrgWishes(ctx context.Context, orgID string) ([]OrgWish, error) {
	data, err := c.orgCopy(ctx, OrgWishesPath(orgID), maxOrgCRL)
	if err != nil || data == nil {
		return nil, err
	}
	var out struct {
		Wishes []OrgWish `json:"wishes"`
	}
	return out.Wishes, json.Unmarshal(data, &out)
}

// DropOrgWish removes wish id of orgID (approved or declined).
func (c Client) DropOrgWish(ctx context.Context, orgID, id string) error {
	code, data, err := c.raw(ctx, http.MethodDelete, OrgWishesPath(orgID)+"/"+url.PathEscape(id), nil, maxOrgCRL)
	if err == nil && code/100 != 2 && code != http.StatusNotFound {
		err = decodeError(code, data)
	}
	return err
}

// ReportOrgWish reports the result of request id of orgID once: ResultDone,
// or ResultFailed with why (nothing signed, or the issuer refused). The
// relay keeps the first result of a request still pending; a request
// unknown, reported or expired is an *Error with HTTPStatus 404.
func (c Client) ReportOrgWish(ctx context.Context, orgID, id, state, why string) error {
	body, err := json.Marshal(struct {
		State string `json:"state"`
		Error string `json:"error,omitempty"`
	}{state, why})
	if err != nil {
		return err
	}
	code, data, err := c.raw(ctx, http.MethodPost, OrgWishesPath(orgID)+"/"+url.PathEscape(id), body, maxOrgCRL)
	if err == nil && code/100 != 2 {
		err = decodeError(code, data)
	}
	return err
}
