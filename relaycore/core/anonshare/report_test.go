// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"testing"
)

// TestReportWords: a report inside the enums reads back as sent; one
// outside them (an unknown word, a direct path with a reason, a relayed
// one without, a speed or switch count out of bounds, a long body) reads
// as nothing.
func TestReportWords(t *testing.T) {
	t.Parallel()
	for _, r := range []Report{
		{Platform: "android", Path: "direct-lan", Reason: ReportNone, DirectBps: 9e6},
		{Platform: "web", Path: "relay", Reason: "relay-faster", DirectBps: 1e6, RelayBps: 3e6, Switches: 3},
	} {
		if got, ok := parseReport(r.encode()); !ok || got != r {
			t.Errorf("%+v read back as %+v %v", r, got, ok)
		}
	}
	for _, b := range []string{
		"toaster relay no-route 0 0 0", "cli relay none 0 0 0", "cli direct-lan no-route 0 0 0",
		"cli relay sideways 0 0 0", "cli relay no-route -1 0 0", "cli relay no-route 0 99999999999999 0",
		"cli relay no-route 0 0 4", "cli relay no-route 0 0", "cli relay no-route 0 0 0 extra",
		"cli relay no-route 0 0 0" + string(make([]byte, maxReport)),
	} {
		if r, ok := parseReport([]byte(b)); ok {
			t.Errorf("%q read as %+v", b, r)
		}
	}
}

// TestReportCountsAfterThePeersClose: each end's REPORT is counted once
// whichever the relay reads first, that REPORT or the other end's CLOSE
// (the two leave at the share's last byte, on two carriers), with the
// bounds a live share's REPORT has; the end that closed sends no more.
func TestReportCountsAfterThePeersClose(t *testing.T) {
	t.Parallel()
	bg := context.Background()
	body := Report{Platform: "cli", Path: "relay", Reason: "no-route", RelayBps: 1e6}.encode()
	for _, read := range []bool{false, true} { // the receiver read the CLOSE before its REPORT went
		r := NewRendezvous(testLimits, newClock().now)
		var roles []string
		r.OnReport = func(c Counted) { roles = append(roles, c.Role) }
		s, rv := paired(t, r)
		if err := s.Send(bg, Frame{FrameReport, body}); err != nil {
			t.Fatal(err)
		}
		if err := s.Send(bg, Frame{Kind: FrameClose}); err != nil {
			t.Fatal(err)
		}
		if read {
			if f, err := rv.Recv(bg); err != nil || f.Kind != FrameClose {
				t.Fatalf("the receiver reads %v %v, want the CLOSE", f.Kind, err)
			}
		}
		for i := range maxReports + 2 { // counted once; past the bound nothing more is taken
			if err := rv.Send(bg, Frame{FrameReport, body}); err == nil {
				t.Fatalf("REPORT %d on the ended share: no error, want its end", i)
			}
		}
		if err := s.Send(bg, Frame{FrameReport, body}); err == nil {
			t.Fatal("the closer's REPORT after its CLOSE: no error")
		}
		if len(roles) != 2 || roles[0] != "send" || roles[1] != "recv" {
			t.Fatalf("CLOSE read %v: counted %v, want one a side", read, roles)
		}
	}
}
