// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
)

// nfltr join with a machine code on a machine whose relay credential was
// revoked but which is still in the organisation: the relay enrols it
// again and the organisation's join fails. The enrolment is kept, so it is
// linked to the person of the organisation the machine is in: a removal
// ends it.
func TestJoinAgainLinksWhenTheOrganisationRefuses(t *testing.T) {
	//serial: the link and the join steps are package variables
	_, gotCode, code := joinCodeSetup(t)
	orig := linkEnrolled
	links := 0
	linkEnrolled = func(io.Writer, io.Writer) error { links++; return nil }
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin; loginAccountOrg = orgcli.AccountOrg; linkEnrolled = orig })
	tok := "token nfltr-org-code-v1.o-aaaaaaaaaaaaaaaaaaaaaaaaaa.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.laptop"
	joinLogin = func([]byte, io.Writer, io.Writer) error { return nil }
	_ = JoinMachineCode(code(testRoot, testRecovery, tok), false, "", io.Discard, io.Discard)
	loginAccountOrg = func() (string, error) {
		return "", fleetapi.NewStatusError(http.StatusUnauthorized, errors.New("unknown machine certificate"))
	}
	joinLogin = func([]byte, io.Writer, io.Writer) error { return errors.New("this machine is enrolled already") }
	*gotCode = ""
	var stderr bytes.Buffer
	err := JoinMachineCode(code(testRoot, testRecovery, tok), false, "", io.Discard, &stderr)
	if err == nil || *gotCode != "enr_test" {
		t.Fatalf("setup: %v, relay sent %q", err, *gotCode)
	}
	if links == 0 {
		t.Error("the relay enrolled this machine again, the join failed, and the new enrolment was not linked")
	}
}
