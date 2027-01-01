// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// errEnrolled: join keeps this machine's enrolment (JoinLogin says so).
var errEnrolled = errors.New("this machine is enrolled already")

// setAsideDead moves the enrolment in dir to dir.expired-<serial> when
// its certificate has expired (a machine its owner reissued), or when outOfLog says its
// organisation's member log does not admit its key (one the log started
// without: its issuer renews it never), and returns that path; "" when
// it stays, which join refuses. outOfLog nil: expiry alone.
func setAsideDead(dir string, now time.Time, outOfLog func(*orgmachine.Machine) bool) (string, error) {
	m, err := orgmachine.Open(dir)
	if err != nil {
		return "", err
	}
	cur, _ := m.Current()
	if now.Before(cur.NotAfter) && (outOfLog == nil || !outOfLog(m)) {
		return "", nil
	}
	aside := dir + ".expired-" + hex.EncodeToString(cur.SerialNumber.Bytes())
	return aside, moveDurably(dir, aside)
}

// codeOutOfLog is setAsideDead's check for a code of organisation orgID:
// m is of that organisation and its member log, read through the relay
// and checked under m's root (as linkOf reads it), does not admit m's
// key. Unread (the relay or issuer away): false, the enrolment kept.
func codeOutOfLog(orgID string, e env, wait time.Duration) func(*orgmachine.Machine) bool {
	return func(m *orgmachine.Machine) bool {
		if m.OrgID() != orgID {
			return false
		}
		root, err := m.Root()
		if err != nil {
			return false
		}
		cert, _ := m.Current()
		id, err := orglog.KeyID(cert.PublicKey)
		if err != nil {
			return false
		}
		mb, err := e.mailbox()
		if err != nil {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		l, err := orgenrol.ReadLog(ctx, transportcli.DeclareOrg(mb, mailboxclient.ShareMember), orgID, root.PublicKey, wait)
		if err != nil || l == nil {
			return false
		}
		mergeHeld(l, m) // the published log can end before m's own entry (linkOf)
		_, ok := l.State().Admits(id)
		return !ok
	}
}
