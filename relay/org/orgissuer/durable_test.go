// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgissuer

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// The line that creates the member log fsyncs its directory (the file's
// entry survives a machine crash); a line appended to it does not, and a
// failed directory sync is the line's error.
func TestMemberSinkSyncsTheDirectoryOnCreate(t *testing.T) {
	s := &Store{dir: t.TempDir()}
	var synced []string
	rec := func(d string) error { synced = append(synced, d); return nil }
	if err := s.memberSink([]byte(`{"n":1}`), rec); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(synced, []string{s.dir}) {
		t.Fatalf("create synced %v, want [%s]", synced, s.dir)
	}
	if err := s.memberSink([]byte(`{"n":2}`), rec); err != nil || len(synced) != 1 {
		t.Fatalf("append: %v, synced %v; want no directory sync", err, synced)
	}
	fresh := &Store{dir: t.TempDir()}
	eio := errors.New("EIO")
	if err := fresh.memberSink([]byte(`{"n":1}`), func(string) error { return eio }); !errors.Is(err, eio) {
		t.Fatalf("failed directory sync: %v, want EIO", err)
	}
}

// A move back sets the tombstone aside durably before it imports over it:
// the aside directory, its parent and the organisation directory are
// fsynced before the log is written; a failed sync stops the import before
// the log, and importing again then succeeds.
func TestMoveBackSetsTheTombstoneAsideDurably(t *testing.T) {
	// moveBack: an organisation moved from old to another machine, and the
	// bundle that brings it back to old (the tombstone's machine).
	moveBack := func() (old, back, pin string, sealed []byte) {
		old, pin = newOrgConfig(t)
		conf, keyPath, rk := receiver(t)
		sealed, err := Send(old, rk, t0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Import(conf, keyPath, sealed, pin, t0); err != nil {
			t.Fatal(err)
		}
		back = filepath.Join(old, ReceiveKeyFile)
		bk, err := LoadReceiveKey(back)
		if err != nil {
			t.Fatal(err)
		}
		if sealed, err = Send(conf, ReceiveKey{Pub: bk.PublicKey()}, t0.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		return old, back, pin, sealed
	}

	old, back, pin, sealed := moveBack()
	dir := Dir(old)
	var synced []string
	rec := func(d string) error {
		if Exists(dir) {
			t.Errorf("sync of %s after the log was written", d)
		}
		synced = append(synced, d)
		return nil
	}
	if _, err := importBundle(old, back, sealed, pin, t0.Add(time.Minute), rec); err != nil {
		t.Fatalf("the move back: %v", err)
	}
	if _, err := openStore(t, old); err != nil {
		t.Fatalf("the organisation back: %v", err)
	}
	aside, _ := filepath.Glob(dir + ".moved-*")
	if len(aside) != 1 {
		t.Fatalf("set aside: %v, want one directory", aside)
	}
	if want := []string{aside[0], filepath.Dir(aside[0]), dir}; !slices.Equal(synced, want) {
		t.Errorf("synced %v, want %v", synced, want)
	}

	old, back, pin, sealed = moveBack()
	eio := errors.New("EIO")
	if _, err := importBundle(old, back, sealed, pin, t0.Add(time.Minute), func(string) error { return eio }); !errors.Is(err, eio) {
		t.Fatalf("a failed directory sync: %v, want EIO", err)
	}
	if Exists(Dir(old)) {
		t.Fatal("a log was written after the failed sync")
	}
	if _, err := Import(old, back, sealed, pin, t0.Add(time.Minute)); err != nil {
		t.Fatalf("importing again after the failed sync: %v", err)
	}
}
