// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package servicescli

import (
	"bytes"
	"strings"
	"testing"

	presencev1 "github.com/nfltr/nfltr/relay/proto/nfltr/presence/v1"
)

// The relay's list of services is one line a service, whatever it names.
func TestServicesListIsOneLineAService(t *testing.T) {
	t.Parallel()
	const hostile = "db\r\x1b[2K\nnfltr:\trun nfltr logout\u202e\u009b2J"
	rows := Rows([]*presencev1.Agent{{AgentId: "m-1-" + hostile, Labels: map[string]string{"machine": hostile},
		Services: []*presencev1.Service{{Name: hostile, Group: hostile, Kind: hostile, E2Ee: hostile, Direct: hostile}}}}, "", "org")
	if len(rows) == 0 {
		t.Fatal("no row")
	}
	var out bytes.Buffer
	writeTable(&out, rows, false)
	writeTable(&out, rows, true)
	writeChange(&out, Change{Event: "added", Name: rows[0].Name, Instance: rows[0].Instances[0].AgentID}, false)
	want := 2 + len(rows) + 1
	for _, r := range rows {
		want += len(r.Instances)
	}
	if n := strings.Count(out.String(), "\n"); n != want || strings.ContainsAny(out.String(), "\r\x1b\u202e\u009b") {
		t.Errorf("%d lines, want %d: %q", n, want, out.String())
	}
}
