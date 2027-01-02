// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"strings"
	"testing"
)

// The relay gets the code and nothing else of an enrolment bundle: the
// token and the fingerprints are the organisation's (enrol.pv
// token-in-request); a bare code is what it was. A failed join keeps the
// relay enrolment and says how to finish.
func TestLoginBundleSendsTheRelayOnlyTheCode(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", t.TempDir()+"/nfltr.json")
	var sent []string
	enrol := func(code, _ string, _ []byte) int { sent = append(sent, code); return 0 }
	var out, errb bytes.Buffer
	if rc := enrolCodeFile("-", strings.NewReader("enr_bare\n"), &out, &errb, enrol); rc != 0 || len(sent) != 1 || sent[0] != "enr_bare" {
		t.Fatalf("bare code: exit %d, sent %q: %s", rc, sent, errb.String())
	}
	bundle := "code enr_one\nroot sha256:aa\nrecovery sha256:bb\ntoken secret-token\n"
	rc := enrolCodeFile("-", strings.NewReader(bundle), &out, &errb, enrol)
	if len(sent) != 2 || sent[1] != "enr_one" {
		t.Fatalf("the relay got %q, want the code alone", sent)
	}
	if rc != 1 || !strings.Contains(errb.String(), "The relay enrolment is kept") {
		t.Fatalf("a join with no relay: exit %d: %s", rc, errb.String())
	}
	if rc := enrolCodeFile("-", strings.NewReader("root sha256:aa\ntoken t\n"), &out, &errb, enrol); rc != 1 || len(sent) != 2 {
		t.Fatalf("a malformed bundle: exit %d, sent %q", rc, sent)
	}
}

// set-relay --code-file takes a relay code (nfltr-relay machines code) too: its code, at the relay the flags name.
func TestEnrolCodeFileTakesARelayCode(t *testing.T) {
	var sent []string
	enrol := func(c, name string, _ []byte) int { sent = append(sent, c+" "+name); return 0 }
	var out, errb bytes.Buffer
	rc := orgcli.FormatMachineCode(orgcli.MachineCode{Code: "enr_relay", Name: "eng-1", Relay: "relay.lan:8443", Proxy: "https://relay.lan:8444", Pin: "ab12"})
	if got := enrolCodeFile("-", strings.NewReader(rc+"\n"), &out, &errb, enrol); got != 0 || len(sent) != 1 || sent[0] != "enr_relay eng-1" {
		t.Fatalf("relay code: %d %q %s", got, sent, errb.String())
	}
}
