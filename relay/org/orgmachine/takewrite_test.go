// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgmachine_test

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// unwritable makes path a non-empty directory, so a write of the file
// (rename over it) fails, also as root; the returned func undoes it.
func unwritable(t *testing.T, path string) func() {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
}

// A CRL, status or root whose write fails is not taken: the error is the
// caller's and the machine holds what it held, so the retry is taken and
// written (before, the retry was "not newer" and the file never written,
// and a restart reloaded the older CRL: the revocation lost).
func TestTakeWritesBeforeItTakes(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	d := t.TempDir()
	dir := filepath.Join(d, "web")
	o.Enrol(t, dir, "web", now, "web")
	lost := o.Enrol(t, filepath.Join(d, "lost"), "lost", now, "db")
	allowDB(t, o, now)
	web := open(t, dir)
	crt, _ := web.Certificate()
	issDER := crt.Certificate[1]
	iss, _ := x509.ParseCertificate(issDER)
	admitted := func(m *orgmachine.Machine) bool {
		_, err := m.CheckClient([]*x509.Certificate{lost, iss}, []string{"db"}, time.Now())
		return err == nil
	}
	if !admitted(web) {
		t.Fatal("lost is refused before its revocation")
	}

	// The CRL: o.Revoke writes it into dir; take those bytes from the relay.
	o.Revoke(t, "lost", now.Add(time.Second))
	path := filepath.Join(dir, orgmachine.CRLFile)
	crl, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	status, err := os.ReadFile(filepath.Join(dir, orgmachine.StatusFile))
	if err != nil {
		t.Fatal(err)
	}
	undo := unwritable(t, path)
	if took, err := web.TakeCRL(crl, issDER, time.Now()); err == nil {
		t.Fatalf("TakeCRL with %s unwritable: took %v, no error", orgmachine.CRLFile, took)
	}
	if !admitted(web) {
		t.Fatal("a CRL not written was taken: memory ahead of disk")
	}
	undo()
	if took, err := web.TakeCRL(crl, issDER, time.Now()); !took || err != nil {
		t.Fatalf("TakeCRL retried: took %v, %v; want taken", took, err)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, crl) {
		t.Fatalf("%s after the retry does not hold the CRL taken", orgmachine.CRLFile)
	}
	if admitted(open(t, dir)) {
		t.Fatal("a restart admits the revoked client")
	}

	// The status (rules): written before taken too.
	path = filepath.Join(dir, orgmachine.StatusFile)
	undo = unwritable(t, path)
	if took, err := web.TakeStatus(status, time.Now()); err == nil {
		t.Fatalf("TakeStatus with %s unwritable: took %v, no error", orgmachine.StatusFile, took)
	}
	undo()
	if took, err := web.TakeStatus(status, time.Now()); !took || err != nil {
		t.Fatalf("TakeStatus retried: took %v, %v; want taken", took, err)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, status) {
		t.Fatalf("%s after the retry does not hold the status taken", orgmachine.StatusFile)
	}

	// The root: a rotation not written is not taken.
	root := o.Rotate(t, now.Add(time.Minute)).Raw
	if _, err := web.Verifier().TakeLog(o.Issuer.MemberLog()); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, orgmachine.RootFile)
	undo = unwritable(t, path)
	if took, err := web.TakeRotation(root); err == nil {
		t.Fatalf("TakeRotation with %s unwritable: took %v, no error", orgmachine.RootFile, took)
	}
	undo()
	if took, err := web.TakeRotation(root); !took || err != nil {
		t.Fatalf("TakeRotation retried: took %v, %v; want taken", took, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("%s after the retry: %v", orgmachine.RootFile, err)
	}
}
