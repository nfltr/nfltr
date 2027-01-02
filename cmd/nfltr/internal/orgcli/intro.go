// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/nfltr/internal/platform/lazyregexp"
)

// introPrefix starts the text of the QR an approver's phone shows (connect
// by QR; spec/phoneapprove ShowQr):
// nfltr-intro:v1?org=ID&fp=FINGERPRINT&n=NONCE&exp=UNIX&relay=HOST. An
// introduction, never an identity: public material and a single-use nonce.
const introPrefix = "nfltr-intro:v1?"

// intro is a scanned QR: the approver's organisation, its approver key's
// fingerprint, the nonce, when the QR ends (the phone's own claim: this
// machine refuses an ended one early; the phone checks again) and the
// relay the phone uses.
type intro struct {
	Org, FP, Nonce, Relay string
	End                   time.Time
}

var introNonce = lazyregexp.New(`^[A-Za-z0-9_-]{22}$`)

// parseIntro reads the QR's text; an ended QR is refused, naming the next step.
func parseIntro(s string, now time.Time) (intro, error) {
	bad := errors.New("--qr: not an approver's QR (its text starts with " + introPrefix + "): scan the QR the approver's phone shows (nfltr app, Approve, Show QR) again")
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), introPrefix)
	if !ok {
		return intro{}, bad
	}
	q, err := url.ParseQuery(rest)
	if err != nil || len(q) != 5 {
		return intro{}, bad
	}
	for _, k := range []string{"org", "fp", "n", "exp", "relay"} {
		if len(q[k]) != 1 || q.Get(k) == "" {
			return intro{}, bad
		}
	}
	exp, err := strconv.ParseInt(q.Get("exp"), 10, 64)
	if err != nil || !introNonce.MatchString(q.Get("n")) {
		return intro{}, bad
	}
	in := intro{Org: q.Get("org"), FP: q.Get("fp"), Nonce: q.Get("n"), Relay: q.Get("relay"), End: time.Unix(exp, 0)}
	if !now.Before(in.End) {
		return intro{}, fmt.Errorf("--qr: this QR ended at %s (a QR works 15 minutes, once): ask the approver to show a new one (Approve, Show QR) and scan it", in.End.Local().Format("15:04"))
	}
	return in, nil
}
