// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/nfltr/nfltr/relay/client/orghosted"
)

// signsBetween is a hosted relay that takes the root's next version between
// any two answers.
type signsBetween struct {
	Mailbox
	n int64
}

func (s *signsBetween) version() int64 { s.n++; return s.n }

func (s *signsBetween) OrgHostedStamp(context.Context, string) ([]byte, error) {
	b, _ := json.Marshal(orghosted.Stamp{Version: s.version()})
	return json.Marshal(orghosted.StampAnswer{Stamp: orghosted.SignedStamp{Body: b}})
}

func (s *signsBetween) OrgHostedVersion(context.Context, string) ([]byte, error) {
	b, _ := json.Marshal(orghosted.Delegation{Number: s.version()})
	return json.Marshal(orghosted.SignedDelegation{Body: b})
}

func (s *signsBetween) OrgHostedRenew(context.Context, string, []byte) ([]byte, error) {
	return nil, nil
}

// version-first (the relay server's spec/HostedIssuer/HostedRules.tla
// NoGap): the stamp is asked for before the version, so a version the root
// signs between the answers never leaves a machine behind its own stamp,
// refusing the members it lists until it asks again.
func TestTheStampIsAskedForBeforeTheVersion(t *testing.T) {
	t.Parallel()
	r := &signsBetween{}
	sd, st, err := askHosted(t.Context(), r, r, "org")
	check(t, err)
	check(t, st.err)
	var a orghosted.StampAnswer
	var s orghosted.Stamp
	var d orghosted.Delegation
	check(t, json.Unmarshal(st.body, &a))
	check(t, json.Unmarshal(a.Stamp.Body, &s))
	check(t, json.Unmarshal(sd.Body, &d))
	if s.Version > d.Number {
		t.Fatalf("the stamp names version %d, the answer's version is %d", s.Version, d.Number)
	}
}
