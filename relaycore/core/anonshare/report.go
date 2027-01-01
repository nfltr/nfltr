// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// FrameReport is a party's end-of-share report of how its transfer
// travelled (Report): read by the relay into running totals, never
// forwarded, never stored per share. Each end sends at most one, best
// effort, on a claimed box; the relay drops one it cannot use (unclaimed,
// a second one, a value outside the enums) without ending the box, but
// for one no app sends: over 96 bytes, or past 4 an end.
const FrameReport FrameKind = "REPORT"

// The report's enums: the kind of app, where the bytes finished, and why
// when they finished relayed.
var (
	ReportPlatforms = []string{"android", "ios", "desktop", "web", "cli"}
	ReportPaths     = []string{"direct-lan", "direct-internet", "direct-webrtc", "relay"}
	ReportReasons   = []string{"relay-only", "peer-relay-only", "no-route", "udp-blocked", "direct-lost", "finished-early", "relay-faster"}
)

// ReportNone is a direct path's reason.
const ReportNone = "none"

// maxBps is the largest speed a report carries (100 Gbit/s).
const maxBps = 12_500_000_000

// MaxSwitches is the most voluntary path switches a report carries.
const MaxSwitches = 3

// Report is one end's report of its share's transfer. It holds no code,
// name, size, duration or address: an app kind, a path, a reason, the
// measured speed of each path (link-acked bytes a second, 0 when not
// measured) and the voluntary path switches.
type Report struct {
	Platform, Path, Reason string
	DirectBps, RelayBps    int64
	Switches               int
	// Used, of the sender's, is its word that the transfer used up the
	// share's Plus pass (spec/PlusPass.tla EndShare): it finished, by the
	// relay. The issuer spends the pass for good; without it, not.
	Used bool
}

// Counted is a report as the relay counts it: the sender's or the
// receiver's, and whether both of the share's nf1 peers came from one
// public address (computed by the relay, never sent).
type Counted struct {
	Report
	Kind    Kind
	Role    string // send | recv
	SameNet bool
}

// reportUsed is the seventh word of a REPORT with Used.
const reportUsed = "used"

// encode is r's REPORT body: its six words, and reportUsed, space-separated.
func (r Report) encode() []byte {
	w := []string{r.Platform, r.Path, r.Reason,
		strconv.FormatInt(r.DirectBps, 10), strconv.FormatInt(r.RelayBps, 10), strconv.Itoa(r.Switches)}
	if r.Used {
		w = append(w, reportUsed)
	}
	return []byte(strings.Join(w, " "))
}

// parseReport is a REPORT body's report, false for one outside the enums
// (a direct path carries reason none, a relayed one a reason) or bounds.
func parseReport(b []byte) (Report, bool) {
	w := strings.Split(string(b), " ")
	used := len(w) == 7 && w[6] == reportUsed
	if used {
		w = w[:6]
	}
	if len(b) > maxReport || len(w) != 6 || !slices.Contains(ReportPlatforms, w[0]) || !slices.Contains(ReportPaths, w[1]) {
		return Report{}, false
	}
	if (w[1] == "relay") != slices.Contains(ReportReasons, w[2]) || w[1] != "relay" && w[2] != ReportNone {
		return Report{}, false
	}
	d, err1 := strconv.ParseInt(w[3], 10, 64)
	rl, err2 := strconv.ParseInt(w[4], 10, 64)
	s, err3 := strconv.Atoi(w[5])
	if err1 != nil || err2 != nil || err3 != nil || d < 0 || d > maxBps || rl < 0 || rl > maxBps || s < 0 || s > MaxSwitches {
		return Report{}, false
	}
	return Report{Platform: w[0], Path: w[1], Reason: w[2], DirectBps: d, RelayBps: rl, Switches: s, Used: used}, true
}

// Report sends r as this end's REPORT, best effort: it never waits for an
// answer, and an error (r outside the enums, the box gone) changes
// nothing about the share.
func (m *HTTPMailbox) Report(ctx context.Context, r Report) error {
	return m.Send(ctx, Frame{Kind: FrameReport, Body: r.encode()})
}

// reportAfterClose: an end's REPORT counts on a share its peer's CLOSE
// already ended (RelayEnd.send), within the same bounds as on a live one.
// Both ends send their REPORT and the sender its CLOSE at the share's last
// byte, each on its own carrier, so the relay may read the sender's CLOSE
// before the receiver's REPORT: dropping that one left the share counted
// one-sided, by the relay's order of two reads
// (TestReportCountsAfterThePeersClose). Nothing but the count changes:
// the share stays ended, and the REPORT's sender reads its end.
//
// report counts end me's REPORT body into OnReport, once per end, on a
// claimed box; anything else is dropped and the box goes on. r.mu held.
func (r *Rendezvous) report(b *box, me int, body []byte) {
	b.reports[me]++
	if b.claimed.IsZero() || b.reported[me] {
		return
	}
	b.reported[me] = true
	rep, ok := parseReport(body)
	if ok && me == 0 && rep.Used {
		b.used = true
	}
	if !ok || r.OnReport == nil {
		return
	}
	role := "send"
	if me == 1 {
		role = "recv"
	}
	r.OnReport(Counted{Report: rep, Kind: b.kind, Role: role, SameNet: b.peers[0].IsValid() && b.peers[0] == b.peers[1]})
}

// Peers sets the public sources of the share's two nf1 peers (the bound
// agent's registration and the dialer's open, each an IPv4 address or an
// IPv6 /64), the first time both are known: only REPORT's same_net reads
// them, and they go with the box.
func (s BoundShare) Peers(agent, dialer netip.Addr) {
	r, b := s.r, s.b
	r.mu.Lock()
	defer r.mu.Unlock()
	if !b.peers[0].IsValid() && agent.IsValid() && dialer.IsValid() {
		b.peers = [2]netip.Addr{agent, dialer}
	}
}
