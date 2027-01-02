// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// A refusal that waits on two requests gives the approver's line of each,
// alone on its line for a person and in approve for a program; one that
// waits on none gives none.
func TestRefusalGivesTheApproversLines(t *testing.T) {
	//serial: replaces the package's crossAsk and crossApprovals for the test
	defer func(f func(string, string, time.Time) (transportcli.CrossAsk, bool), g func(transportcli.CrossAsk, time.Time) []string) {
		crossAsk, crossApprovals = f, g
	}(crossAsk, crossApprovals)
	ask := transportcli.CrossAsk{Org: "o-cust", ID: "r-2", Where: "web", Service: "svc", At: time.Now()}
	crossAsk = func(string, string, time.Time) (transportcli.CrossAsk, bool) { return ask, true }
	lines := []string{"nfltr access approve r-1", "nfltr access approve r-2"}
	crossApprovals = func(transportcli.CrossAsk, time.Time) []string { return lines }
	event := func(org string, code nfnet.Code) Event {
		o := SessionOptions{Target: transportcli.Dest{Org: org, Name: svcname.Name{Where: "web", Service: "svc"}}}
		return o.errorEvent(&nfnet.Error{Code: code, Message: "no"}, code)
	}
	for _, code := range []nfnet.Code{nfnet.CodeNotFound, nfnet.CodeE2EEClientRefused} {
		ev := event("o-cust", code)
		for _, format := range []string{FormatNone, FormatSSH, FormatText} {
			var b bytes.Buffer
			(&Events{W: &b, Format: format}).Emit(ev)
			if !strings.HasSuffix(b.String(), "\n  "+lines[0]+"\n  "+lines[1]+"\n") {
				t.Errorf("%v as %s: %q, want each approver's line alone", code, format, b.String())
			}
		}
		var b bytes.Buffer
		(&Events{W: &b, Format: FormatJSON}).Emit(ev)
		var got struct{ Approve []string }
		if err := json.Unmarshal(b.Bytes(), &got); err != nil || !slices.Equal(got.Approve, lines) || strings.Count(b.String(), "\n") != 1 {
			t.Errorf("%v as JSON: %v %s", code, err, b.String())
		}
	}
	if ev := event("", nfnet.CodeE2EEClientRefused); ev.Approve != nil {
		t.Errorf("the own organisation's refusal: %q", ev.Approve)
	}
	ask.Denied = time.Now()
	if ev := event("o-cust", nfnet.CodeNotFound); ev.Approve != nil {
		t.Errorf("after the denial: %q", ev.Approve)
	}
}
