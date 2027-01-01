// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package keyfile

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// crashFS gives the key file's writes power-loss semantics under root: a
// crash keeps a file's data only once it was synced, and a name created,
// renamed or removed only once its directory was synced (POSIX fsync(2);
// ext4/APFS do not promise more).
type crashFS struct {
	durable map[string][]byte // file -> what survives a crash
	dirs    map[string]bool   // directories that survive a crash
	synced  map[string][]byte // file -> its data at its last sync
	fail    map[string]error  // "syncFile", "syncDir": the injected error
	root    string
}

var errInjected = errors.New("injected sync error")

func installCrashFS(t *testing.T, root string) *crashFS {
	t.Helper()
	c := &crashFS{durable: map[string][]byte{}, dirs: map[string]bool{}, synced: map[string][]byte{}, fail: map[string]error{}, root: root}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, _ error) error {
		if d.IsDir() {
			c.dirs[p] = true
		} else if b, err := os.ReadFile(p); err == nil {
			c.durable[p] = b
		}
		return nil
	})
	saved := fsys
	t.Cleanup(func() { fsys = saved })
	fsys.syncFile = func(f *os.File) error {
		if err := c.fail["syncFile"]; err != nil {
			return err
		}
		b, err := os.ReadFile(f.Name())
		if err != nil {
			return err
		}
		c.synced[f.Name()] = b
		if _, ok := c.durable[f.Name()]; ok {
			c.durable[f.Name()] = b
		}
		return nil
	}
	fsys.rename = func(o, n string) error {
		if err := os.Rename(o, n); err != nil {
			return err
		}
		if b, ok := c.synced[o]; ok {
			c.synced[n] = b
		} else {
			delete(c.synced, n)
		}
		delete(c.synced, o)
		return nil
	}
	fsys.remove = func(p string) error {
		delete(c.synced, p)
		return os.Remove(p)
	}
	fsys.syncDir = func(dir string) error {
		if err := c.fail["syncDir"]; err != nil {
			return err
		}
		old := map[string][]byte{}
		for p, b := range c.durable {
			if filepath.Dir(p) == dir {
				old[p] = b
				delete(c.durable, p)
			}
		}
		for p := range c.dirs {
			if filepath.Dir(p) == dir {
				delete(c.dirs, p)
			}
		}
		es, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range es {
			p := filepath.Join(dir, e.Name())
			switch b, ok := c.synced[p]; {
			case e.IsDir():
				c.dirs[p] = true
			case ok:
				c.durable[p] = b
			default:
				c.durable[p] = append([]byte{}, old[p]...) // a new name with unsynced data keeps none
			}
		}
		return nil
	}
	return c
}

// crash is a power loss and restart: root holds what was durable.
func (c *crashFS) crash(t *testing.T) {
	t.Helper()
	es, _ := os.ReadDir(c.root)
	for _, e := range es {
		if err := os.RemoveAll(filepath.Join(c.root, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	dirs := slices.Sorted(func(yield func(string) bool) {
		for d := range c.dirs {
			if !yield(d) {
				return
			}
		}
	})
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for p, b := range c.durable {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	clear(c.synced)
}

// restart is the relay starting again on km's file.
func restart(t *testing.T, km *KeyManager, ca *testCA) (*KeyManager, Provider) {
	t.Helper()
	s, err := Load(km.filePath)
	if err != nil {
		t.Fatal(err)
	}
	km2 := NewKeyManager(km.filePath, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return km2, Provider{Store: s, CAs: ca.pool}
}

// TestRevokeSurvivesCrash: a revoke that returned nil holds after a power
// loss (the renamed key file was not durable without a
// directory sync, so the revoked machine came back).
func TestRevokeSurvivesCrash(t *testing.T) {
	km, _, ca := certManager(t)
	east := enrol(t, km, ca, "east", "")
	c := installCrashFS(t, filepath.Dir(km.filePath))
	if err := km.Revoke(east.ID); err != nil {
		t.Fatal(err)
	}
	c.crash(t)
	_, p := restart(t, km, ca)
	if _, err := certPrincipal(p, east.chain); err == nil {
		t.Fatal("after a crash the revoked machine authenticates again")
	}
}

// TestRevokeSyncErrorChangesNothing: a revoke whose write fails returns
// the error and leaves the machine as it was (it still authenticates, its
// connections are not cut), so the caller reports a failure that matches
// the state; the same revoke run again then succeeds.
func TestRevokeSyncErrorChangesNothing(t *testing.T) {
	for _, op := range []string{"syncFile", "syncDir"} {
		t.Run(op, func(t *testing.T) {
			km, p, ca := certManager(t)
			var cut []string
			km.OnRevoke(func(s string) { cut = append(cut, s) })
			east := enrol(t, km, ca, "east", "")
			c := installCrashFS(t, filepath.Dir(km.filePath))
			c.fail[op] = errInjected
			if err := km.Revoke(east.ID); !errors.Is(err, errInjected) {
				t.Fatalf("Revoke: %v, want the sync error", err)
			}
			if _, err := certPrincipal(p, east.chain); err != nil || len(cut) != 0 || len(km.List()) != 1 {
				t.Fatalf("after a failed revoke: auth %v, OnRevoke %v, %d machines; want unchanged", err, cut, len(km.List()))
			}
			delete(c.fail, op)
			if err := km.Revoke(east.ID); err != nil {
				t.Fatalf("revoke again: %v", err)
			}
			if _, err := certPrincipal(p, east.chain); err == nil || len(cut) != 1 {
				t.Fatalf("after the revoke again: auth %v, OnRevoke %v", err, cut)
			}
		})
	}
}

// TestRebindSurvivesCrash: a rotation that returned nil holds after a
// power loss: the rotated-out key admits nothing, the new one its machine.
func TestRebindSurvivesCrash(t *testing.T) {
	km, _, ca := certManager(t)
	east := enrol(t, km, ca, "east", "")
	c := installCrashFS(t, filepath.Dir(km.filePath))
	k := newKey(t)
	if err := km.Rebind(east.ID, &k.PublicKey); err != nil {
		t.Fatal(err)
	}
	c.crash(t)
	_, p := restart(t, km, ca)
	if _, err := certPrincipal(p, east.chain); err == nil {
		t.Fatal("after a crash the rotated-out key authenticates again")
	}
	if _, err := certPrincipal(p, ca.sign(t, east.ID, &k.PublicKey)); err != nil {
		t.Fatalf("after a crash the new key: %v", err)
	}
}

// TestRebindSyncErrorChangesNothing: a rotation whose write fails returns
// the error; the old key still authenticates, the new one does not, and no
// connection is cut.
func TestRebindSyncErrorChangesNothing(t *testing.T) {
	km, p, ca := certManager(t)
	var cut []string
	km.OnRevoke(func(s string) { cut = append(cut, s) })
	east := enrol(t, km, ca, "east", "")
	c := installCrashFS(t, filepath.Dir(km.filePath))
	c.fail["syncFile"] = errInjected
	k := newKey(t)
	if err := km.Rebind(east.ID, &k.PublicKey); !errors.Is(err, errInjected) {
		t.Fatalf("Rebind: %v, want the sync error", err)
	}
	if _, err := certPrincipal(p, east.chain); err != nil || len(cut) != 0 {
		t.Fatalf("old key after a failed rotation: %v, OnRevoke %v", err, cut)
	}
	if _, err := certPrincipal(p, ca.sign(t, east.ID, &k.PublicKey)); err == nil {
		t.Fatal("the new key authenticates after a failed rotation")
	}
}

// TestEnrolCodeSurvivesCrash: a minted code enrols after a power loss,
// and a spent one stays spent, with its machine's line
// kept (C2, and C1 for the appended line).
func TestEnrolCodeSurvivesCrash(t *testing.T) {
	km, _, ca := certManager(t)
	c := installCrashFS(t, filepath.Dir(km.filePath))
	code, err := km.MintCode("east", "", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c.crash(t)
	km, _ = restart(t, km, ca)
	k := newKey(t)
	m, err := km.Enrol(code, &k.PublicKey, time.Now())
	if err != nil {
		t.Fatalf("enrol with a code minted before the crash: %v", err)
	}
	c.crash(t)
	km, p := restart(t, km, ca)
	if _, err := certPrincipal(p, ca.sign(t, m.ID, &k.PublicKey)); err != nil {
		t.Fatalf("the enrolled machine after a crash: %v", err)
	}
	if _, err := km.Enrol(code, &newKey(t).PublicKey, time.Now()); !errors.Is(err, ErrEnrolRefused) {
		t.Fatalf("the spent code after a crash: %v, want ErrEnrolRefused", err)
	}
}

// TestMintEnrolSyncError: a code whose file cannot be synced is not
// handed out and leaves no file; an enrol whose line cannot be synced
// returns the error and adds no machine.
func TestMintEnrolSyncError(t *testing.T) {
	km, _, _ := certManager(t)
	c := installCrashFS(t, filepath.Dir(km.filePath))
	c.fail["syncFile"] = errInjected
	if code, err := km.MintCode("east", "", time.Hour, time.Now()); !errors.Is(err, errInjected) || code != "" {
		t.Fatalf("MintCode: %q, %v; want the sync error", code, err)
	}
	if es, _ := os.ReadDir(km.codesDir()); len(es) != 0 {
		t.Fatalf("a failed mint left %d code files", len(es))
	}
	delete(c.fail, "syncFile")
	code, err := km.MintCode("east", "", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c.fail["syncFile"] = errInjected
	if _, err := km.Enrol(code, &newKey(t).PublicKey, time.Now()); !errors.Is(err, errInjected) {
		t.Fatalf("Enrol: %v, want the sync error", err)
	}
	if n := km.store.Count(); n != 0 || len(km.List()) != 0 {
		t.Fatalf("a failed enrol left %d machines in the store", n)
	}
	if b, _ := os.ReadFile(km.filePath); bytes.Contains(b, []byte("east")) {
		t.Fatal("a failed enrol left its line")
	}
}
