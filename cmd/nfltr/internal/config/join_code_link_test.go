// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// As TestJoinAgainLinksWhenTheOrganisationRefuses, refused by the code's
// signed entry (spent, cancelled, expired): the enrolment is kept too.
func TestJoinAgainLinksWhenTheCodeIsRefused(t *testing.T) {
	//serial: the link and the join steps are package variables
	_, gotCode, code := joinCodeSetup(t)
	orig, links := linkEnrolled, 0
	linkEnrolled = func(io.Writer, io.Writer) error { links++; return nil }
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin; loginAccountOrg = orgcli.AccountOrg; linkEnrolled = orig })
	tok := "token nfltr-org-code-v1.o-aaaaaaaaaaaaaaaaaaaaaaaaaa.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.laptop"
	joinLogin = func([]byte, io.Writer, io.Writer) error { return nil }
	_ = JoinMachineCode(code(testRoot, testRecovery, tok), false, "", io.Discard, io.Discard)
	loginAccountOrg = func() (string, error) {
		return "", fleetapi.NewStatusError(http.StatusUnauthorized, errors.New("unknown machine certificate"))
	}
	joinLogin = func([]byte, io.Writer, io.Writer) error { return &orglog.CodeError{Why: orglog.CodeMakerGone} }
	*gotCode = ""
	if err := JoinMachineCode(code(testRoot, testRecovery, tok), false, "", io.Discard, io.Discard); err == nil || *gotCode != "enr_test" {
		t.Fatalf("setup: %v, relay sent %q", err, *gotCode)
	}
	if links == 0 {
		t.Error("the relay enrolled this machine again, the code was refused, and the new enrolment was not linked")
	}
}
