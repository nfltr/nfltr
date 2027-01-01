// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// must is v, or a panic (a broken fixture) for err.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// orgOf is a throwaway organisation of the machines named, each loaded
// from a directory as nfltr org join writes it; every machine may use
// every service of every other. It is client nfnet's test fixture, for
// machines all known at the start.
func orgOf(t *testing.T, machines ...string) map[string]*orgid.Identity {
	t.Helper()
	now := time.Now()
	serial := func() *big.Int { return must(rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))) }
	rootKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	sum := sha256.Sum256(must(x509.MarshalPKIXPublicKey(rootKey.Public())))
	orgID := fmt.Sprintf("o-%x", sum[:13])
	mint := func(tmpl, parent *x509.Certificate, pub, signer any) *x509.Certificate {
		if parent == nil {
			parent = tmpl
		}
		return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer))))
	}
	ca := func(cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1}
	}
	key := func() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(must(randomSeed())) }
	root := mint(ca("nfltr org "+orgID), nil, rootKey.Public(), rootKey)
	recKey := key()
	rt := ca("nfltr org " + orgID + " recovery")
	rt.KeyUsage = x509.KeyUsageCertSign
	rec := mint(rt, nil, recKey.Public(), recKey)
	issKey := key()
	it := ca("nfltr org " + orgID + " issuer")
	it.Subject.OrganizationalUnit = []string{"all"}
	it.MaxPathLen, it.MaxPathLenZero = 0, true
	it.PermittedDNSDomainsCritical, it.PermittedDNSDomains = true, []string{orgid.Domain(orgID)}
	iss := mint(it, root, issKey.Public(), rootKey)

	at := now.UTC().Format(time.RFC3339)
	log := orglog.New(orglog.ZeroID)
	add := func(op string, body any) {
		e := orglog.Entry{V: 1, N: 1, Prev: orglog.ZeroID, Op: op, At: at, Body: must(orglog.Body(body))}
		if op == orglog.OpGenesis {
			line := must(orglog.Sign(rootKey, e))
			log = orglog.New(must(orglog.Parse(line)).ID())
			must(0, log.Merge(line))
			return
		}
		h, n := log.Head()
		e.Org, e.N, e.Prev = must(orglog.Parse(log.Chain()[0])).ID(), n+1, h
		must(0, log.Append(must(orglog.Sign(rootKey, e)), now))
	}
	add(orglog.OpGenesis, orglog.Genesis{Name: "test", Root: must(orglog.EncodeKey(rootKey.Public())),
		Recovery: []string{must(orglog.EncodeKey(key().Public())), must(orglog.EncodeKey(key().Public()))}, Domains: []string{orgid.Domain(orgID)}})
	add(orglog.OpPersonAdd, orglog.PersonAdd{Email: "owner@example.com"})

	block := func(kind string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}) }
	var rules []orgid.Rule
	files := map[string]map[string][]byte{}
	for _, name := range machines {
		k := key()
		c := mint(&x509.Certificate{
			SerialNumber: serial(), Subject: pkix.Name{CommonName: name, OrganizationalUnit: []string{"all"}},
			DNSNames:  []string{orgid.MachineDNS(name, orgID)},
			URIs:      []*url.URL{{Scheme: "nfltr", Host: orgid.Domain(orgID), Path: "/machine/m-" + name}},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}, iss, k.Public(), issKey)
		add(orglog.OpMachineAdd, orglog.MachineAdd{Key: must(orglog.EncodeKey(k.Public())), Machine: name, Person: "owner@example.com", Groups: []string{"all"}})
		rules = append(rules, orgid.Rule{Who: "group:all", Where: "machine:" + name, Service: orgid.AnyService})
		files[name] = map[string][]byte{
			orgid.CertFile: slices.Concat(block("CERTIFICATE", c.Raw), block("CERTIFICATE", iss.Raw)),
			orgid.KeyFile:  block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(k)))}
	}
	var lines []byte
	for _, l := range log.Lines() {
		lines = append(append(lines, l...), '\n')
	}
	common := map[string][]byte{
		orgid.RootFile: block("CERTIFICATE", root.Raw), orgid.RecoveryFile: block("CERTIFICATE", rec.Raw), orgid.LogFile: lines,
		orgid.CheckpointFile: must(orglog.SignCheckpoint(rootKey, orglog.NewCheckpoint(log, nil, orglog.Numbers{}, now.Add(-time.Hour).Truncate(time.Second)))),
		orgid.CRLFile: must(x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
			ThisUpdate: now.Add(-time.Second), NextUpdate: now.Add(time.Hour)}, iss, issKey))}
	policy := must(json.Marshal(orgid.Policy{OrgID: orgID, Number: 1, Rules: rules}))
	psum := sha256.Sum256(append([]byte(orgid.PolicyPrefix), policy...))
	st := must(json.Marshal(map[string]any{"org_id": orgID, "at": now.UTC(), "issuer": iss.Raw,
		"crl":    map[string]any{"next_update": now.Add(time.Hour).UTC()},
		"policy": orgid.SignedPolicy{Body: policy, Sig: must(ecdsa.SignASN1(rand.Reader, rootKey, psum[:]))}}))
	msg := must(json.Marshal(map[string][]byte{"body": st, "sig": ed25519.Sign(issKey, append([]byte("nfltr-org-status-v1\x00"), st...))}))

	ids := map[string]*orgid.Identity{}
	base := t.TempDir()
	for name, own := range files {
		dir := filepath.Join(base, name)
		must(0, os.MkdirAll(dir, 0o700)) // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		for _, fs := range []map[string][]byte{common, own} {
			for file, b := range fs {
				must(0, os.WriteFile(filepath.Join(dir, file), b, 0o600))
			}
		}
		ids[name] = must(orgid.Load(dir))
		must(ids[name].TakeStatus(msg, now))
	}
	return ids
}

func randomSeed() ([]byte, error) {
	b := make([]byte, ed25519.SeedSize)
	_, err := rand.Read(b)
	return b, err
}
