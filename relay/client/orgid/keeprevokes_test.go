// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// heldRevokes is how many direct revokes v holds in memory.
func heldRevokes(v *Verifier) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.grantRevs)
}

// port sets v's revokes.jsonl write (nil: the file's own).
func port(v *Verifier, write func(dir string, lines []byte) error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.writeRevokes = write
}

// A crash between the write of a revoke and its taking: the restart reads
// only revokes.jsonl, so the revoke must be there, and nothing the file
// lacks was taken before it (CrossGrant.tla TakeD, mutant
// apply-before-write).
func TestKeepRevokesCrashBetweenWriteAndApply(t *testing.T) {
	f, chain, carol, carolKey, _ := carolsGrant(t)
	takenFirst := false
	port(f.web.ver, func(dir string, lines []byte) error {
		takenFirst = heldRevokes(f.web.ver) > 0
		if err := appendRevokes(dir, lines); err != nil {
			return err
		}
		panic("crash")
	})
	func() {
		defer func() { _ = recover() }()
		_, _ = f.web.TakeRevokes([][]byte{revokeAct(t, f.o.orgID, "r-1", carol, carolKey)})
	}()
	if takenFirst {
		t.Fatal("the revoke was taken before revokes.jsonl held it: a crash between them loses it")
	}
	if _, err := load(t, f.dir("web")).CheckClient(chain, []string{"pg"}, time.Now()); err == nil {
		t.Fatal("web, restarted after the crash, admits the grant: the revoke was not on disk")
	}
}

// A failed write of revokes.jsonl takes nothing and is the caller's error
// (mutant write-error-ignored); taken again, the revoke is kept.
func TestKeepRevokesWriteErrorTakesNothing(t *testing.T) {
	f, chain, carol, carolKey, _ := carolsGrant(t)
	full := errors.New("no space left on device")
	port(f.web.ver, func(string, []byte) error { return full })
	rev := revokeAct(t, f.o.orgID, "r-1", carol, carolKey)
	if changed, err := f.web.TakeRevokes([][]byte{rev}); changed || !errors.Is(err, full) {
		t.Fatalf("a failed write: changed %v, err %v; want false and the write's error", changed, err)
	}
	if n := heldRevokes(f.web.ver); n != 0 {
		t.Fatalf("a revoke not kept was taken (%d held): a restart would admit the grant again", n)
	}
	port(f.web.ver, nil)
	if changed, err := f.web.TakeRevokes([][]byte{rev}); !changed || err != nil {
		t.Fatalf("the revoke taken again: changed %v, err %v", changed, err)
	}
	now := time.Now()
	if _, err := f.web.CheckClient(chain, []string{"pg"}, now); err == nil {
		t.Fatal("web admits the grant after its revoke was kept")
	}
	if _, err := load(t, f.dir("web")).CheckClient(chain, []string{"pg"}, now); err == nil {
		t.Fatal("web, restarted, admits the grant again")
	}
}

// tornRevokes leaves dir's revokes.jsonl as a crash inside a write leaves
// it: one whole line, then a line cut short.
func tornRevokes(t *testing.T, dir string) {
	t.Helper()
	check(t, os.WriteFile(filepath.Join(dir, RevokesFile), []byte("{\"whole\":1}\n{\"partial"), 0o600))
}

// A crash cut revokes.jsonl's last line: the next revoke is not glued
// onto the fragment, so the restart still holds it (the
// loaders skip a line that does not parse).
func TestKeepRevokesAfterATornLine(t *testing.T) {
	f, chain, carol, carolKey, _ := carolsGrant(t)
	tornRevokes(t, f.dir("web"))
	if changed, err := f.web.TakeRevokes([][]byte{revokeAct(t, f.o.orgID, "r-1", carol, carolKey)}); !changed || err != nil {
		t.Fatalf("the revoke: changed %v, err %v", changed, err)
	}
	if _, err := load(t, f.dir("web")).CheckClient(chain, []string{"pg"}, time.Now()); err == nil {
		t.Fatal("web, restarted, admits the grant: the revoke was glued onto the torn line")
	}
}

// A write that stopped half way (the process died in it), then a good
// one: the restart holds the good one.
func TestKeepRevokesAfterAShortWrite(t *testing.T) {
	f, chain, carol, carolKey, _ := carolsGrant(t)
	died := errors.New("died in the write")
	port(f.web.ver, func(dir string, lines []byte) error {
		fh, err := os.OpenFile(filepath.Join(dir, RevokesFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		check(t, err)
		_, err = fh.Write(lines[:len(lines)/2])
		check(t, errors.Join(err, fh.Close()))
		return died
	})
	if _, err := f.web.TakeRevokes([][]byte{revokeAct(t, f.o.orgID, "r-0", carol, carolKey)}); !errors.Is(err, died) {
		t.Fatalf("the short write: %v", err)
	}
	port(f.web.ver, nil)
	if changed, err := f.web.TakeRevokes([][]byte{revokeAct(t, f.o.orgID, "r-1", carol, carolKey)}); !changed || err != nil {
		t.Fatalf("the revoke after it: changed %v, err %v", changed, err)
	}
	if _, err := load(t, f.dir("web")).CheckClient(chain, []string{"pg"}, time.Now()); err == nil {
		t.Fatal("web, restarted, admits the grant: the good revoke was glued onto the half one")
	}
}
