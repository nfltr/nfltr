// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgissuer

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// A restore from a backup (spec/orgmove/OrgMove.tla Revive): the copy,
// behind the CRL its lost machine published, takes that CRL, and the move
// it then sends arrives above it; a fenced copy takes none.
func TestRestoreThenMoveResumesAboveThePublishedCRL(t *testing.T) {
	copyConf, pin := newOrgConfig(t)
	lostConf := filepath.Join(t.TempDir(), "lost")
	if err := os.CopyFS(lostConf, os.DirFS(copyConf)); err != nil {
		t.Fatal(err)
	}
	// The lost machine signs two CRLs after the copy; the second is the
	// one the relay holds.
	s, err := Lock(Dir(lostConf))
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	var published orgpki.Published
	for _, at := range []time.Time{t0, t0.Add(20 * time.Minute)} {
		published = holds(t, iss, at)
	}
	s.Unlock()
	at := t0.Add(3 * time.Hour)
	if _, err := Restore(copyConf, published, t0.Add(30*time.Minute)); !errors.Is(err, orgpki.ErrNotQuiet) {
		t.Fatalf("a restore over a CRL signed less than RestoreQuiet ago: %v", err)
	}
	if _, err := Restore(copyConf, published, at); err != nil {
		t.Fatal(err)
	}
	conf, keyPath, rk := receiver(t)
	sealed, err := Send(copyConf, rk, at)
	if err != nil {
		t.Fatal(err)
	}
	im, err := Import(conf, keyPath, sealed, pin, at)
	if err != nil {
		t.Fatal(err)
	}
	if im.CRL != 3 {
		t.Fatalf("CRL #%d imported after a restore over #2, want #3", im.CRL)
	}
	if _, err := Restore(copyConf, published, at); !errors.Is(err, orgpki.ErrMoved) {
		t.Fatalf("a restore of a fenced copy: %v", err)
	}
}

// holds is what a carrier holds of iss after it signs its next CRL at at.
func holds(t *testing.T, iss *orgpki.Issuer, at time.Time) orgpki.Published {
	t.Helper()
	crl, err := iss.CRL(at)
	if err != nil {
		t.Fatal(err)
	}
	s, err := iss.SignedStatus(at)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return orgpki.Published{CRL: crl, Status: b, Log: iss.MemberLog()}
}

// A member's log.jsonl holds the entries only session peers handed it after
// orglog.PeersMark: a restore is given the sequenced ones, as the issuer
// published them, never a peer's.
func TestMemberPublishedLeavesOutThePeersEntries(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for file, want := range map[string]string{
		"one\ntwo\n": "one two",
		"one\ntwo\n" + orglog.PeersMark + "\nthree\n": "one two",
		"": "",
	} {
		if err := os.WriteFile(filepath.Join(dir, orgid.LogFile), []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := MemberPublished(dir)
		if got := string(bytes.Join(p.Log, []byte(" "))); err != nil || got != want {
			t.Errorf("log.jsonl %q: %q, %v; want %q", file, got, err, want)
		}
	}
}

// This machine's own member CRL (orgid.Dir's crl.der) outvotes an older
// CRL the relay hands the restore (OrgMove.tla OfferAny, mutant
// restore-older-crl there); one of another
// issuer is not taken.
func TestRestoreTakesThisMachinesNewerMemberCRL(t *testing.T) {
	copyConf, _ := newOrgConfig(t)
	lostConf := filepath.Join(t.TempDir(), "lost")
	if err := os.CopyFS(lostConf, os.DirFS(copyConf)); err != nil {
		t.Fatal(err)
	}
	s, err := Lock(Dir(lostConf))
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	var crls []orgpki.Published
	for _, at := range []time.Time{t0, t0.Add(20 * time.Minute)} {
		crls = append(crls, holds(t, iss, at))
	}
	s.Unlock()
	member := orgid.Dir(copyConf)
	if err := os.MkdirAll(member, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{orgid.CRLFile: crls[1].CRL, orgid.StatusFile: crls[1].Status} {
		if err := os.WriteFile(filepath.Join(member, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := Restore(copyConf, crls[0], t0.Add(3*time.Hour)); err != nil || r.CRL != 2 {
		t.Fatalf("restored at CRL #%d (%v), want the member's #2 over the relay's #1", r.CRL, err)
	}
}
