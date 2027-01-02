// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"testing"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
)

// The organisation's mailboxes are shared ones (nfltr-relay's
// shared holds): the issuer's service
// declares holder, a member (join, KeepOrgMachine's Keeper) member, on
// every call; without it a member outside the groups of whichever machine
// touched a mailbox first is refused its answer.
func TestOrgMailboxesDeclareShare(t *testing.T) {
	mb := mailboxclient.Client{ProxyURL: "http://relay.invalid"}
	svc := OrgIssuer(t.TempDir(), mb, nil, nil)
	// The issuer declares holder; relay org v0.1.8+ reads every broadcast
	// (the root included) as a member itself.
	if c, ok := svc.Mailbox.(mailboxclient.Client); !ok || c.Share != mailboxclient.ShareHolder {
		t.Fatalf("issuer's mailbox %#v, want a client declaring holder", svc.Mailbox)
	}
	if c := DeclareOrg(mb, mailboxclient.ShareMember).(mailboxclient.Client); c.Share != mailboxclient.ShareMember {
		t.Fatalf("member's mailbox declares %q", c.Share)
	}
	if mb.Share != "" {
		t.Fatal("DeclareOrg changed the caller's client")
	}
}
