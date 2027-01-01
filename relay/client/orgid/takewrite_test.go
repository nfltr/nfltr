// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// unwritable makes path a non-empty directory, so a write of the file
// (rename over it) fails, also as root; the returned func undoes it.
func unwritable(t *testing.T, path string) func() {
	t.Helper()
	check(t, os.RemoveAll(path))
	check(t, os.MkdirAll(filepath.Join(path, "x"), 0o700))
	return func() { check(t, os.RemoveAll(path)) }
}

// A CRL whose write fails is not taken: the error is the caller's, the
// peer still checks, and the retry is taken and written (before, the
// retry was "not newer", crl.der was never written, and a restart
// reloaded the older CRL: the revocation lost).
func TestTakeCRLWritesBeforeItTakes(t *testing.T) {
	now := time.Now()
	o := newTestOrg(t, now)
	d := t.TempDir()
	o.enrolDir(t, filepath.Join(d, "cli"), "cli", now, "db")
	web := o.enrolDir(t, filepath.Join(d, "web"), "web", now, "web")
	cli := load(t, filepath.Join(d, "cli"))
	o.revoke(web)
	newer := o.crl(t, now.Add(time.Second))
	path := filepath.Join(d, "cli", CRLFile)
	undo := unwritable(t, path)
	if took, err := cli.TakeCRL(newer, o.iss.Raw, time.Now()); err == nil {
		t.Fatalf("TakeCRL with crl.der unwritable: took %v, no error", took)
	}
	if _, err := cli.CheckServer([]*x509.Certificate{web, o.iss}, "web", time.Now()); err != nil {
		t.Fatalf("a CRL not written was taken (memory ahead of disk): %v", err)
	}
	undo()
	if took, err := cli.TakeCRL(newer, o.iss.Raw, time.Now()); err != nil || !took {
		t.Fatalf("TakeCRL retried: %v, %v; want taken", took, err)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, newer) {
		t.Fatal("crl.der after the retry is not the CRL taken")
	}
	if _, err := load(t, filepath.Join(d, "cli")).CheckServer([]*x509.Certificate{web, o.iss}, "web", time.Now()); err == nil {
		t.Fatal("after a restart the revoked peer checks")
	}
}

// Gossip: a CRL of issuers whose write fails is not taken, so the next
// gossip takes and writes it; member-log lines taken but not written are
// written at the next gossip.
func TestGossipWritesBeforeItTakes(t *testing.T) {
	f := newGossipFleet(t)
	crl := f.o.issuersCRL(t, 1, time.Now(), nil)
	path := filepath.Join(f.dir("web"), IssuersFile)
	undo := unwritable(t, path)
	if _, err := f.web.TakeGossip(nil, crl, nil); !errors.Is(err, orggossip.ErrNotKept) {
		t.Fatalf("TakeGossip with issuers.crl unwritable: %v, want ErrNotKept (ExchangeHeads reports it)", err)
	}
	undo()
	if _, err := f.web.TakeGossip(nil, crl, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, crl) {
		t.Fatal("the gossip retry did not write the CRL of issuers")
	}

	f.l.remove(f.bobCert)
	path = filepath.Join(f.dir("web"), LogFile)
	undo = unwritable(t, path)
	if _, err := f.web.TakeGossip(f.l.lines(), nil, nil); !errors.Is(err, orggossip.ErrNotKept) {
		t.Fatalf("TakeGossip with log.jsonl unwritable: %v, want ErrNotKept", err)
	}
	undo()
	if _, err := f.web.TakeGossip(f.l.lines(), nil, nil); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	check(t, err)
	if seq, peers := orglog.SplitFile(b); len(seq)+len(peers) != len(f.l.lines()) || len(peers) != 1 {
		t.Fatalf("the gossip retry did not write the removal to log.jsonl, as a peer's line:\n%s", b)
	}
}
