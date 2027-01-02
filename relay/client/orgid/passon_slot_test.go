// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

// laterCarrier is the certificate a later release appends to its client
// certificate to present what its holder was passed:
// signed by the session's own key, as DirectCarrier is, with a chain of n
// bytes in a URI under path.
func laterCarrier(t *testing.T, orgID, path string, leaf *x509.Certificate, key crypto.Signer, n int) *x509.Certificate {
	t.Helper()
	chain := make([]byte, n)
	_, _ = rand.Read(chain)
	u := &url.URL{Scheme: "nfltr", Host: Domain(orgID), Path: path, RawQuery: url.Values{"chain": {base64.RawURLEncoding.EncodeToString(chain)}}.Encode()}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: t0.Add(-time.Minute), NotAfter: t0.Add(time.Hour), URIs: []*url.URL{u}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, leaf.PublicKey, key)
	check(t, err)
	c, err := x509.ParseCertificate(der)
	check(t, err)
	return c
}

// A serving machine of this release refuses, in the handshake, a client
// whose only right is one a later release's chain gives it, whoever the
// client is, and the chain reaches its check whole: a later release carries
// it after the client's own certificates, where a grant is today, with no
// change of the session's opening. It is never passed over: a client that
// presents one is admitted here by a rule of its own or not at all.
func TestPassedOnAccessFitsTheClientCertificates(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	x := newXGOrg(t)
	bk, _ := leafKeys.Load(string(g.bob.Raw))
	bob := bk.(ed25519.PrivateKey)
	ek, _ := leafKeys.Load(string(x.eng.Raw))
	eng := ek.(ed25519.PrivateKey)
	pub, key, err := ed25519.GenerateKey(rand.Reader) // a program's key, in no organisation
	check(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(8), Subject: pkix.Name{CommonName: "agent"}, NotBefore: t0.Add(-time.Minute), NotAfter: t0.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	check(t, err)
	own, err := x509.ParseCertificate(der)
	check(t, err)

	rules := func(rs ...Rule) *Rules {
		r := &Rules{}
		sp := g.o.policy(t, Policy{Rules: rs})
		_, err := r.Take(g.o.status(t, g.at, g.at.Add(time.Hour), &sp), g.o.ver, g.at)
		check(t, err)
		return r
	}
	const steps = 4 * 4 << 10 // four steps of 4 KiB, more than any signed act has
	for _, path := range []string{"/pass/p-1", grantURIPath + "p-1"} {
		for name, c := range map[string]struct {
			org   *testOrg
			rules *Rules
			certs []*x509.Certificate
			key   crypto.Signer
			admit bool
		}{
			"a member with no rule": {g.o, rules(), []*x509.Certificate{g.bob, g.o.iss, laterCarrier(t, g.o.orgID, path, g.bob, bob, steps)}, bob, false},
			"a member with a rule of its own": {g.o, rules(Rule{Who: "person:bob@acme.com", Where: "machine:db-1", Service: "pg"}),
				[]*x509.Certificate{g.bob, g.o.iss, laterCarrier(t, g.o.orgID, path, g.bob, bob, steps)}, bob, true},
			"a member with no issuer to show": {g.o, rules(), []*x509.Certificate{g.bob, laterCarrier(t, g.o.orgID, path, g.bob, bob, steps)}, bob, false},
			"another organisation's engineer": {x.c, &Rules{}, []*x509.Certificate{x.eng, x.v.iss, laterCarrier(t, x.c.orgID, path, x.eng, eng, steps), x.c.iss}, eng, false},
			"a key of no organisation":        {g.o, rules(), []*x509.Certificate{own, laterCarrier(t, g.o.orgID, path, own, key, steps)}, key, false},
		} {
			t.Run(name+" "+path, func(t *testing.T) {
				t.Parallel()
				var seen []*x509.Certificate
				var checked error
				server := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert,
					Certificates: []tls.Certificate{{Certificate: [][]byte{own.Raw}, PrivateKey: key}},
					VerifyConnection: func(cs tls.ConnectionState) error {
						seen = cs.PeerCertificates
						_, checked = AdmitClient(c.org.ver, c.rules, seen, g.self, []string{"pg"}, g.at)
						return checked
					}}
				chain := tls.Certificate{PrivateKey: c.key}
				for _, x := range c.certs {
					chain.Certificate = append(chain.Certificate, x.Raw)
				}
				a, b := net.Pipe()
				done := make(chan error, 1)
				go func() {
					cli := tls.Client(a, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, Certificates: []tls.Certificate{chain}}) // #nosec G402 -- the client's check of the server is not this test's
					err := cli.Handshake()
					if err == nil {
						_, err = cli.Read(make([]byte, 1)) // TLS 1.3 tells a client of its refusal after its handshake
					}
					done <- err
				}()
				ss := tls.Server(b, server)
				err := ss.Handshake()
				_ = ss.Close()
				cerr := <-done
				_ = a.Close()
				if len(seen) != len(c.certs) || !seen[len(seen)-1].Equal(c.certs[len(c.certs)-1]) {
					t.Fatalf("the check saw %d certificates of %d (%v)", len(seen), len(c.certs), err)
				}
				if (checked == nil) != c.admit || (err == nil) != c.admit {
					t.Fatalf("admitted: %v (check %v, handshake %v), want %v", err == nil, checked, err, c.admit)
				}
				if !c.admit && cerr == nil {
					t.Fatal("the client was told of no refusal")
				}
			})
		}
	}
}
