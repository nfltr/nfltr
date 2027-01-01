// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"bytes"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// TestHTTPBannerSaysWhoCanRead: an http agent's banner says one of the two
// statements per path: /browse/
// and share links are read by the relay (pinned sessions are gone). It used to say "Verified / Blind relay is active" for every
// agent with a certificate, though /browse/ is the relay's to read.
func TestHTTPBannerSaysWhoCanRead(t *testing.T) {
	want := []string{"/browse/ and share links: the relay can read this"}
	if got := e2eeLines(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("banner %q, want %q", got, want)
	}
	var b bytes.Buffer
	printE2EEBanner(&b, routeMap{"": &url.URL{Scheme: "http", Host: "localhost:3000"}})
	for _, gone := range []string{"Verified", "Blind relay", "Tunnel Mode"} {
		if strings.Contains(b.String(), gone) {
			t.Errorf("banner %q still says %q", b.String(), gone)
		}
	}
}

// A share's host name is under the relay's domain, where an agent gets no
// certificate (by design: custom domains only), so the
// relay ends its TLS. Without a certificate of its own the agent then
// declares no fingerprint (no "ACME:pending" placeholder) and no surface
// says Verified (the banner claimed a blind relay while
// the relay's wildcard certificate served the share).
func TestShareWithoutAgentCertificateIsRelayTerminated(t *testing.T) {
	for name, cfg := range map[string]*Config{
		"http share": {AgentID: "home", E2EE: true, Share: true},
		"up share":   {AgentID: "home", E2EE: true, Services: []ServiceSpec{{Name: "web", Kind: agentservices.HTTP, Target: "http://localhost:8080", Share: true}}},
	} {
		t.Run(name, func(t *testing.T) {
			run, err := newTunnelRun(cfg, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer run.close()
			if md := strings.Join(run.metadata(), " "); strings.Contains(md, "x-tls-fingerprint") {
				t.Errorf("metadata %q declares a fingerprint the agent does not hold", md)
			}
		})
	}
}

// The agent's fingerprint line shows a fingerprint only: an ACME
// certificate not yet issued has none.
func TestFingerprintLine(t *testing.T) {
	if got := fingerprintLine("ACME:pending"); strings.Contains(got, "ACME:pending") || !strings.Contains(got, "not issued yet") {
		t.Errorf("placeholder: %q", got)
	}
	fp := strings.TrimSuffix(strings.Repeat("ab:", 32), ":")
	if got := fingerprintLine(fp); !strings.Contains(got, fp) {
		t.Errorf("fingerprint: %q", got)
	}
}

// TestACMEPendingDeclaresNoFingerprint: an --acme-domain certificate not
// issued yet has no fingerprint, and the agent declares none in its place
// (the dashboard showed "ACME:pending" as one).
func TestACMEPendingDeclaresNoFingerprint(t *testing.T) {
	e2ee, err := agent.NewACMEE2EESetup("home", []string{"app.example.com"}, t.TempDir(), "", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	run := &tunnelRun{cfg: &Config{}, e2ee: e2ee}
	if md := strings.Join(run.metadata(), " "); strings.Contains(md, "x-tls-fingerprint") {
		t.Errorf("metadata %q declares a fingerprint before the certificate is issued", md)
	}
}

// Every banner value starts in the share lines' column (walk-through
// 2026-11-21 W2: "Forwardinghttps://...", Auth and Encryption each in
// another column).
func TestBannerValuesShareOneColumn(t *testing.T) {
	var b bytes.Buffer
	u, _ := url.Parse("http://localhost:3000")
	printE2EEBanner(&b, routeMap{"": u})
	printForwardingBanner(&b, "https://relay.example/browse/a/", routeMap{"": u, "api": u})
	printShareIssueDetails(&b, ShareIssueResult{URL: "https://s.example/", Expires: "in 1h"})
	b.WriteString(bannerLabel("Auth") + "m-1\n")
	for _, line := range strings.Split(strings.TrimRight(b.String(), "\n"), "\n") {
		if len(line) <= bannerColumn || line[bannerColumn-1] != ' ' || line[bannerColumn] == ' ' {
			t.Errorf("value not at column %d: %q", bannerColumn, line)
		}
	}
}

// A services agent (nfltr serve --forward: no http route, so no /browse/
// path and no share link) says nothing about /browse/ and share links:
// its banner said the relay can read them over its service table's "end
// to end: the relay can't read this" (a walk-through).
func TestServicesBannerClaimsNoBrowsePath(t *testing.T) {
	var b bytes.Buffer
	printE2EEBanner(&b, nil)
	if b.Len() != 0 {
		t.Errorf("a services agent's banner says %q", b.String())
	}
}
