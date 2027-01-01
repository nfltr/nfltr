// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package machinetest enrols a test's machine: it writes a machine
// certificate and key the way `nfltr login` saves them.
package machinetest

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/machinecert/machinecerttest"
)

// MachineID is the machine Enrolled's certificate names.
const MachineID = machinecerttest.MachineID

// Enrolled points NFLTR_CONFIG at a temp dir and saves a machine
// certificate for relayHost there (signed by a throwaway CA); it returns
// the leaf.
func Enrolled(t testing.TB, relayHost string) *x509.Certificate {
	t.Helper()
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	return machinecerttest.Save(t, filepath.Dir(machinecli.CertPath()), relayHost)
}

// EnrolledGuard is Enrolled for the relay NFLTR_SERVER names: in a test
// binary the agentcliguard's trap, a random 127/8 address on Linux, so a
// command run with no --server is past its credential check and never
// dials.
func EnrolledGuard(t testing.TB) *x509.Certificate {
	t.Helper()
	return Enrolled(t, machinecert.RelayHost(os.Getenv("NFLTR_SERVER")))
}

// Age re-signs the machine certificate in dir (machine.json, machine.key)
// with the relay's machine CA (caCertFile, caKeyFile: PEM, the key PKCS#8):
// the same key and machine id, a 24 h life that ended past ago (negative:
// still valid for -past). It is what the relay sees of a machine that was
// off past its certificate's life (the relay has no
// lifetime setting).
func Age(t testing.TB, dir, caCertFile, caKeyFile string, past time.Duration) {
	t.Helper()
	s, key, err := machinecert.LoadPair(dir)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(caCertFile) // #nosec G304 -- the test's own CA
	if err != nil {
		t.Fatal(err)
	}
	caKeyPEM, err := os.ReadFile(caKeyFile) // #nosec G304 -- the test's own CA
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(caPEM)
	k, _ := pem.Decode(caKeyPEM)
	if b == nil || k == nil {
		t.Fatal("machine CA files are not PEM")
	}
	ca, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := x509.ParsePKCS8PrivateKey(k.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(-past).Truncate(time.Second)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial, NotBefore: notAfter.Add(-24*time.Hour - 5*time.Minute), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: s.Leaf.URIs, BasicConstraintsValid: true,
	}, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := machinecert.ParseCert(append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caPEM...))
	if err != nil {
		t.Fatal(err)
	}
	c.MachineID, c.Name, c.Group = s.MachineID, s.Name, s.Group
	s.Cert = *c
	if err := machinecert.SavePair(dir, s, key); err != nil {
		t.Fatal(err)
	}
}
