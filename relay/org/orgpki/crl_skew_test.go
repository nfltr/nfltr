// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/x509"
	"os"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
)

// slowClocks are a verifier's clocks behind the issuer's, up to the most
// orgid takes (its clockSkew: further behind it refuses every list).
var slowClocks = []time.Duration{time.Second, 4 * time.Minute, ClockSkew}

// A verifier's clock may run ClockSkew behind the issuer's, so the CRL the
// issuer signs at a revoked certificate's end still lists it: dropped
// there, that machine was admitted again for the rest of its certificate
// on the slow clock (Enrol.tla ListedToEnd, mutant crl-drops-at-end).
func TestRevokedSerialStaysListedForASlowClock(t *testing.T) {
	t.Parallel()
	for _, behind := range slowClocks {
		o := newOrg(t)
		cert, _ := o.enrol(t, "web-1", "web")
		revokedAt := t0.Add(time.Hour)
		if err := o.iss.Revoke("web-1", revokedAt); err != nil {
			t.Fatal(err)
		}
		o.takeCRL(t, revokedAt)
		// The last instant the certificate is valid on the slow clock.
		slow := cert.NotAfter.Add(-time.Second)
		der, err := o.iss.CRL(slow.Add(behind))
		if err != nil {
			t.Fatal(err)
		}
		if err := o.ver.TakeCRL(der, o.iss.Cert(), slow); err != nil {
			t.Fatalf("%s behind: the verifier refuses the CRL: %v", behind, err)
		}
		if id, err := o.ver.Check(cert, o.iss.Cert(), orgid.Peer{}, slow); err == nil {
			t.Errorf("%s behind: web-1, revoked and refused since, is admitted again until %s", behind, id.Until)
		}
		if crlLists(t, o, cert.NotAfter.Add(ClockSkew), cert) {
			t.Error("the CRL lists a serial that ended at every verifier")
		}
	}
}

// The same for a revoked access grant, which a serving machine takes until
// its end on its own clock.
func TestRevokedGrantStaysListedForASlowClock(t *testing.T) {
	t.Parallel()
	for _, behind := range slowClocks {
		o := newGrantOrg(t)
		at := t0.Add(time.Minute)
		r := o.ask(t, "req-00000001", time.Hour, at)
		ans, err := o.act(t, &o.alice, GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest}, at)
		if err != nil {
			t.Fatal(err)
		}
		g := o.grantCert(t, ans.Serial, at)
		if _, err := o.admit(t, o.bob, g, "web", at); err != nil {
			t.Fatalf("setup: the grant is not admitted: %v", err)
		}
		if _, err := o.act(t, &o.alice, GrantAct{Act: GrantRevoke, ID: ans.Serial}, at.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		slow := g.NotAfter.Add(-time.Second)
		der, err := o.iss.CRL(slow.Add(behind))
		if err != nil {
			t.Fatal(err)
		}
		if err := o.ver.TakeCRL(der, o.iss.Cert(), slow); err != nil {
			t.Fatalf("%s behind: the verifier refuses the CRL: %v", behind, err)
		}
		if _, err := o.admit(t, o.bob, g, "web", slow); err == nil {
			t.Errorf("%s behind: the revoked grant is admitted again", behind)
		}
		if crlLists(t, o.org, g.NotAfter.Add(ClockSkew), &x509.Certificate{SerialNumber: g.SerialNumber}) {
			t.Error("the CRL lists a grant that ended at every serving machine")
		}
	}
}

// TestTraceClockSkewIsOrgpkis: the trace specs check how long a recorded
// CRL lists a revoked serial against ClockSkew in seconds.
func TestTraceClockSkewIsOrgpkis(t *testing.T) {
	t.Parallel()
	for _, f := range []string{"../../spec/enrol/TraceEnrol.tla", "../../spec/grant/TraceGrant.tla"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(`(?m)^ClockSkew == (\d+)$`).FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s: no ClockSkew == <seconds> line", f)
		}
		if got, _ := strconv.Atoi(string(m[1])); got != int(ClockSkew.Seconds()) {
			t.Errorf("%s: ClockSkew = %d s, orgpki.ClockSkew = %d s", f, got, int(ClockSkew.Seconds()))
		}
		if m := regexp.MustCompile(`(?m)^MaxLive == (\d+)$`).FindSubmatch(b); m != nil && string(m[1]) != strconv.Itoa(maxLive) {
			t.Errorf("%s: MaxLive = %s, orgpki's maxLive = %d", f, m[1], maxLive)
		}
	}
}
