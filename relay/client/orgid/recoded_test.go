// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

// recoded is c with the other valid form of its ECDSA P-256 signature
// (s to n-s): anyone can make it, it verifies, and its bytes and their
// hash differ from c's.
func recoded(t *testing.T, c, parent *x509.Certificate) *x509.Certificate {
	t.Helper()
	var outer struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	_, err := asn1.Unmarshal(c.Raw, &outer)
	check(t, err)
	var sig struct{ R, S *big.Int }
	_, err = asn1.Unmarshal(outer.Sig.Bytes, &sig)
	check(t, err)
	sig.S.Sub(elliptic.P256().Params().N, sig.S)
	b, err := asn1.Marshal(sig)
	check(t, err)
	outer.Sig = asn1.BitString{Bytes: b, BitLength: 8 * len(b)}
	der, err := asn1.Marshal(outer)
	check(t, err)
	r, err := x509.ParseCertificate(der)
	check(t, err)
	check(t, r.CheckSignatureFrom(parent))
	if bytes.Equal(r.Raw, c.Raw) {
		t.Fatal("the certificate's bytes did not change")
	}
	return r
}

// A revoked certificate whose bytes were changed without breaking its
// signature stays revoked: the lists name serials, which are signed, not
// hashes of the certificate. So with a machine's certificate and with its
// issuer's (mutants recoded-leaf-escapes, recoded-issuer-escapes).
func TestARecodedCertificateStaysRevoked(t *testing.T) {
	t.Parallel()
	at := t0.Add(time.Minute)
	t.Run("machine", func(t *testing.T) {
		o := newTestOrg(t, t0)
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		check(t, err)
		tmpl := caTemplate(t, rootCNPrefix+o.orgID+" issuer", t0, 30*24*time.Hour)
		tmpl.Subject.OrganizationalUnit = o.groups
		iss := mint(t, tmpl, o.root, k.Public(), o.rootKey)
		leaf := o.logged(t, mint(t, leafTemplate(t, o.orgID, "lost", []string{"db"}, t0), iss, newKey(t).Public(), k))
		again := recoded(t, leaf, iss)
		crl := func(n int64, revoked ...*x509.Certificate) {
			l := &x509.RevocationList{Number: big.NewInt(n), ThisUpdate: t0, NextUpdate: t0.Add(crlLife)}
			for _, c := range revoked {
				l.RevokedCertificateEntries = append(l.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: t0})
			}
			der, err := x509.CreateRevocationList(rand.Reader, l, iss, k)
			check(t, err)
			check(t, o.ver.TakeCRL(der, iss, at))
		}
		crl(1)
		_, err = o.ver.Check(again, iss, Peer{Name: "lost"}, at)
		check(t, err) // only the revocation refuses it below
		crl(2, leaf)
		_, err = o.ver.Check(again, iss, Peer{Name: "lost"}, at)
		refused(t, "the revoked certificate in other bytes", err)
		if _, ok := o.ver.revokedBy([]*x509.Certificate{again, iss}); !ok {
			t.Error("a live session of the certificate in other bytes is not ended")
		}
	})
	t.Run("issuer", func(t *testing.T) {
		o := newTestOrg(t, t0)
		web, _ := o.enrol(t, "web-1", "web")
		o.takeCRL(t, t0)
		again := recoded(t, o.iss, o.root)
		_, err := o.ver.Check(web, again, Peer{Name: "web-1"}, at)
		check(t, err)
		check(t, o.ver.TakeIssuerCRL(o.issuersCRL(t, 1, t0, nil, o.iss)))
		_, err = o.ver.Check(web, again, Peer{Name: "web-1"}, at)
		refused(t, "a machine under the revoked issuer in other bytes", err)
	})
}
