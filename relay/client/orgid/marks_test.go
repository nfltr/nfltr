// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A fresh process holds the newest CRL number, rules number and status
// time a machine took, and the clock's floor (MarksFile): the relay's older list or status is refused after a
// restart, also once crl.der lapsed, and a clock set back before the
// newest list taken admits no one and takes no list.
func TestMarksHoldAcrossARestart(t *testing.T) {
	base := time.Now().Add(-3 * crlLife) // crl.der lapses before the restarts (Load reads at time.Now)
	o := newTestOrg(t, base)
	d := t.TempDir()
	dir := filepath.Join(d, "cli")
	o.enrolDir(t, dir, "cli", base, "db")
	web := o.enrolDir(t, filepath.Join(d, "web"), "web", base, "web")
	cli := load(t, dir)
	// An older list a relay kept, of a longer life than the newest.
	old, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: base, NextUpdate: base.Add(6 * crlLife)}, o.iss, o.issKey)
	check(t, err)
	o.crlNum = 10
	seen := base.Add(30 * time.Minute)
	newest := o.crl(t, seen)
	if took, err := cli.TakeCRL(newest, o.iss.Raw, seen); err != nil || !took {
		t.Fatalf("TakeCRL: %v %v", took, err)
	}
	if _, err := cli.CheckServer([]*x509.Certificate{web, o.iss}, "web", seen.Add(-20*time.Minute)); err == nil {
		t.Error("a clock 20 minutes before the newest list taken admits")
	}
	five := o.policy(t, Policy{Number: 5, Rules: []Rule{{Who: "group:db", Where: "machine:cli", Service: AnyService}}})
	three := o.policy(t, Policy{Number: 3, Rules: []Rule{{Who: "group:web", Where: "machine:cli", Service: AnyService}}})
	now := time.Now()
	if _, err := cli.TakeStatus(o.status(t, now.Add(2*time.Second), now.Add(crlLife), &five), now); err != nil {
		t.Fatal(err)
	}

	again := load(t, dir) // crl.der lapsed: the verifier holds none
	if _, err := again.TakeStatus(o.status(t, now.Add(3*time.Second), now.Add(crlLife), &three), now); err == nil {
		t.Error("a fresh process took rules older than the newest taken")
	}
	if took, _ := again.TakeStatus(o.status(t, now.Add(time.Second), now.Add(crlLife), &five), now); took {
		t.Error("a fresh process took a status older than the newest taken")
	}
	if err := again.Verifier().TakeCRL(old, o.iss, now); err == nil {
		t.Error("a fresh process with a lapsed crl.der took an older list")
	}
	if err := again.Verifier().TakeCRL(newest, o.iss, base.Add(10*time.Minute)); err == nil {
		t.Error("a fresh process took a list at a clock before that list")
	}
	if took, err := again.TakeCRL(o.crl(t, now), o.iss.Raw, now); err != nil || !took {
		t.Errorf("the issuer's next list: %v %v", took, err)
	}
}

// A list the issuer signed while its clock ran 20 days ahead fails a machine
// that took it closed, also after a restart, until the issuer signs its next
// list with the clock set right: by its number, that is the newest.
func TestListDatedAheadEndsWithTheNext(t *testing.T) {
	t.Parallel()
	now := time.Now()
	o := newTestOrg(t, now)
	d := t.TempDir()
	dir := filepath.Join(d, "cli")
	o.enrolDir(t, dir, "cli", now, "db")
	web := []*x509.Certificate{o.enrolDir(t, filepath.Join(d, "web"), "web", now, "web"), o.iss}
	for _, restart := range []bool{false, true} {
		cli := load(t, dir)
		if took, err := cli.TakeCRL(o.crl(t, now.Add(20*24*time.Hour)), o.iss.Raw, now); err != nil || !took {
			t.Fatalf("a list dated ahead: %v %v", took, err)
		}
		if restart {
			cli = load(t, dir)
		}
		if _, err := cli.CheckServer(web, "web", now); err == nil {
			t.Fatal("a clock 20 days before the newest list admits")
		}
		next := o.crl(t, now)
		cli.Verifier().mu.Lock()
		cli.Verifier().floorCRL = o.crlNum // a checkpoint that names the next list came before it (TakeCheckpoint)
		cli.Verifier().mu.Unlock()
		if took, err := cli.TakeCRL(next, o.iss.Raw, now); err != nil || !took {
			t.Fatalf("the issuer's next list, its clock right (restart %v): %v %v", restart, took, err)
		}
		if _, err := cli.CheckServer(web, "web", now); err != nil {
			t.Fatalf("after the issuer's next list (restart %v): %v", restart, err)
		}
		if _, err := load(t, dir).CheckServer(web, "web", now); err != nil {
			t.Fatalf("a fresh process after it: %v", err)
		}
	}
}

// A fresh process's Load of a directory whose marks hold what it takes
// writes nothing: the marks file is rewritten (and fsynced) only when a
// floor moves. Every organisation-mode client open loads the identity, and
// that fsync was its largest cost (nfltr cat's first byte).
func TestLoadOfUnchangedMarksWritesNothing(t *testing.T) {
	now := time.Now()
	o := newTestOrg(t, now)
	dir := filepath.Join(t.TempDir(), "cli")
	o.enrolDir(t, dir, "cli", now, "db")
	load(t, dir) // the first process of the enrolment keeps the marks
	before, err := os.Stat(filepath.Join(dir, MarksFile))
	check(t, err)
	load(t, dir)
	after, err := os.Stat(filepath.Join(dir, MarksFile))
	check(t, err)
	if !os.SameFile(before, after) {
		t.Error("a Load that moved no floor rewrote the marks file")
	}
}
