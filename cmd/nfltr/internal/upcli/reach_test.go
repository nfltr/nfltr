// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// The "from another computer" line of each tcp or udp service: the forward command with a local port picked from the
// target's, then what to open, by the target's well-known port.
func TestReachLineByPort(t *testing.T) {
	fwd := "nfltr forward m1/%s --listen 127.0.0.1:<local-port>"
	for _, c := range []struct {
		typ  string
		port int
		want string
	}{
		{"tcp", 80, "  dvr: nfltr forward m1/dvr --listen 127.0.0.1:8080, then open http://127.0.0.1:8080/ in a browser"},
		{"tcp", 554, "  dvr: nfltr forward m1/dvr --listen 127.0.0.1:8554, then open rtsp://127.0.0.1:8554/<path> in a video player such as VLC"},
		{"tcp", 22, "  dvr: nfltr forward m1/dvr --listen 127.0.0.1:8022, then ssh -p 8022 <user>@127.0.0.1"},
		{"tcp", 5432, "  dvr: nfltr forward m1/dvr --listen 127.0.0.1:5432, then psql -h 127.0.0.1 -p 5432"},
		{"tcp", 7000, "  dvr: nfltr forward m1/dvr --listen 127.0.0.1:7000, then point your app at 127.0.0.1:7000"},
		{"udp", 53, "  dvr: nfltr forward m1/dvr --listen 127.0.0.1:8053, then point your app at udp 127.0.0.1:8053"},
		{"tcp", 0, ""}, // a queue or a perf sink: no target port, no line
	} {
		r := Status{Service: "dvr", Type: c.typ, Port: c.port, Access: strings.Replace(fwd, "%s", "dvr", 1)}
		if got := reachLine(r); got != c.want {
			t.Errorf("%s %d:\n got %q\nwant %q", c.typ, c.port, got, c.want)
		}
	}
	if got := reachLine(Status{Service: "web", Type: "http", Access: "https://x.nfltr.xyz/"}); got != "" {
		t.Errorf("an http row has no forward line: %q", got)
	}
}

// agentRows takes each tcp or udp service's target port, which the line needs.
func TestAgentRowsCarryTargetPort(t *testing.T) {
	cfg := &tunnelcli.Config{Services: []tunnelcli.ServiceSpec{{Name: "dvr", Kind: agentservices.TCP, Target: "192.168.1.20:80"}}}
	rows, err := agentRows(cfg, "m1-home", "m1", nil)
	if err != nil || len(rows) != 1 || rows[0].Port != 80 {
		t.Fatalf("rows %+v, %v: want one row with port 80", rows, err)
	}
	if !strings.Contains(reachLine(rows[0]), "--listen 127.0.0.1:8080, then open http://127.0.0.1:8080/") {
		t.Fatalf("line %q", reachLine(rows[0]))
	}
}

// The lines follow the table after a blank line, so the table stays one block.
func TestWriteReachFollowsTheTable(t *testing.T) {
	var b strings.Builder
	rows := []Status{{Service: "dvr", Type: "tcp", AgentID: "m1/dvr", Port: 80, Access: "nfltr forward m1/dvr --listen 127.0.0.1:<local-port>"}, {Service: "web", Type: "http", AgentID: "m1/web", Access: "https://x/"}}
	writeSummary(&b, rows)
	writeReach(&b, rows)
	want := "\nFrom another computer (on this machine's own network the target is reachable directly):\n  dvr: nfltr forward m1/dvr --listen 127.0.0.1:8080, then open http://127.0.0.1:8080/ in a browser\n"
	if !strings.HasSuffix(b.String(), want) || parseSummary(b.String())["dvr"].Type != "tcp" {
		t.Fatalf("output %q", b.String())
	}
}

type writes int

func (w *writes) Write(b []byte) (int, error) { *w++; return len(b), nil }

// TestSummaryIsOneWrite: a log line of the same terminal cannot land in a
// row of the table (docs's share URL was cut from its name).
func TestSummaryIsOneWrite(t *testing.T) {
	t.Parallel()
	var n writes
	writeSummary(&n, []Status{{Service: "docs", Type: "http", AgentID: "a/docs"}, {Service: "admin", Type: "http", AgentID: "a/admin"}})
	if n != 1 {
		t.Errorf("the table took %d writes, want 1", n)
	}
}
