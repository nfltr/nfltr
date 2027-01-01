// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// TestAgentRowsSayWhoCanRead: every row of the nfltr up table says one of
// the two statements. An http
// service is read by the relay whatever it shares: /browse/ and a share
// link in a browser end TLS on the relay or on a name the relay holds a
// certificate for.
func TestAgentRowsSayWhoCanRead(t *testing.T) {
	cfg := &tunnelcli.Config{Services: []tunnelcli.ServiceSpec{
		{Name: "db", Kind: agentservices.TCP, E2EEOn: true},
		{Name: "cache", Kind: agentservices.TCP},
		{Name: "web", Kind: agentservices.HTTP, Share: true},
		{Name: "admin", Kind: agentservices.HTTP, Share: true},
		{Name: "cam", Kind: agentservices.HTTP},
	}}
	shares := map[string]tunnelcli.ShareIssueResult{
		"web":   {URL: "https://abc.relay.test/"},
		"admin": {URL: "https://def.relay.test/", Protected: true, AccessLabel: "password"},
	}
	rows, err := agentRows(cfg, "home", "web-1", shares)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"db":    "end to end: the relay can't read this",
		"cache": "the relay can read this",
		"web":   "the relay can read this",
		"admin": "protected: password; the relay can read this",
		"cam":   "no share URL; the relay can read this",
	}
	for _, r := range rows {
		if r.Note != want[r.Service] {
			t.Errorf("%s note = %q, want %q", r.Service, r.Note, want[r.Service])
		}
	}
}

// TestServiceNoteSaysWhoCanRead: the per-service rows (no agent: in the
// file) say the same as the agent's rows.
func TestServiceNoteSaysWhoCanRead(t *testing.T) {
	for _, tc := range []struct {
		note string
		e2e  bool
		want string
	}{
		{"", true, "end to end: the relay can't read this"},
		{"", false, "the relay can read this"},
		{"no share URL", false, "no share URL; the relay can read this"},
	} {
		if got := whoReads(tc.note, tc.e2e); got != tc.want {
			t.Errorf("whoReads(%q, %v) = %q, want %q", tc.note, tc.e2e, got, tc.want)
		}
	}
}

// TestAgentRowsAccessNamesPublishedService: a service published under a
// group shows the name clients dial (db/pg, any instance); one that is
// not shows its agent's.
func TestAgentRowsAccessNamesPublishedService(t *testing.T) {
	cfg := &tunnelcli.Config{Services: []tunnelcli.ServiceSpec{
		{Name: "pg", Kind: agentservices.TCP, E2EEOn: true, Group: "db"},
		{Name: "vault", Kind: agentservices.TCP, E2EEOn: true},
	}}
	rows, err := agentRows(cfg, "web-1-home", "web-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"pg":    "nfltr forward db/pg --listen 127.0.0.1:<local-port>",
		"vault": "nfltr forward web-1/vault --listen 127.0.0.1:<local-port>",
	}
	for _, r := range rows {
		if r.Access != want[r.Service] {
			t.Errorf("%s access = %q, want %q", r.Service, r.Access, want[r.Service])
		}
	}
}

// TestAgentRowsAddressService: a service under a capability address shows
// how an address holder connects, --address-file naming the address by its
// redacted label (never its text, which only --show-address prints, and
// never on argv, which cat refuses), not the account path
// <agent>/<svc>, which an address holder cannot use.
func TestAgentRowsAddressService(t *testing.T) {
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	// The relay's id of an anonymous agent is nf1:<rid> (nf1-anon); the
	// address file is kept under the name asked for, which the note names.
	cfg := &tunnelcli.Config{AgentID: "home", Services: []tunnelcli.ServiceSpec{{Name: "echo", Kind: agentservices.TCP, E2EEOn: true, NF1: l}}}
	rows, err := agentRows(cfg, "nf1:00ff", "web-1", nil)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %+v, %v", rows, err)
	}
	r := rows[0]
	label := nfnet.Target{Kind: nfnet.AddressTarget, Address: l.Address()}.String()
	if want := "nfltr forward --address-file <file holding " + label + "> --listen 127.0.0.1:<local-port>"; r.Access != want {
		t.Errorf("access = %q, want %q", r.Access, want)
	}
	if want := "address holders, no account (nfltr serve echo --agent home --show-address); end to end: the relay can't read this"; r.Note != want {
		t.Errorf("note = %q, want %q", r.Note, want)
	}
	if full := l.Address().String(); strings.Contains(r.Access+r.Note, full) {
		t.Errorf("row holds the full address")
	}
}
