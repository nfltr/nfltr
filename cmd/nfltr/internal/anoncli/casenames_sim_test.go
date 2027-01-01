// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// twoOfOneName makes Photo.jpg and photo.jpg to share, and says how the
// second is called where both land.
func twoOfOneName(t *testing.T) (paths []string, second string) {
	t.Helper()
	paths = []string{filepath.Join(t.TempDir(), "Photo.jpg"), filepath.Join(t.TempDir(), "photo.jpg")}
	for i, p := range paths {
		if err := os.WriteFile(p, []byte{'0' + byte(i)}, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	second = "photo (1).jpg"
	if _, err := os.Stat(filepath.Join(filepath.Dir(paths[0]), "PHOTO.JPG")); err != nil { // this disk keeps case
		second = "photo.jpg"
	}
	return paths, second
}

// TestReceiveOfTwoNamesTheDiskTakesForOne: both files arrive, and the
// person is told which has another name, and only then.
func TestReceiveOfTwoNamesTheDiskTakesForOne(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := simRelay(t, "r1.sim", anonshare.DefaultLimits, nil)
		paths, second := twoOfOneName(t)
		dir := t.TempDir()
		code, recv, send := shareInto(t, f, paths, dir)
		if code != 0 || !strings.Contains(recv, "Received 2 files") {
			t.Fatalf("exit %d, %s\nthe sender: %s", code, recv, send)
		}
		if told := strings.Contains(recv, `"photo.jpg" as "photo (1).jpg"`); told != (second != "photo.jpg") {
			t.Errorf("the receiver was told: %s", recv)
		}
		for i, n := range []string{"Photo.jpg", second} {
			if b, err := os.ReadFile(filepath.Join(dir, n)); err != nil || string(b) != string(rune('0'+i)) {
				t.Errorf("%s: %q, %v", n, b, err)
			}
		}
		if got := listed(t, dir); len(got) != 2 {
			t.Errorf("%q are there", got)
		}
	})
}

// TestNameOfTheSecondFileIsTaken: the name the second file would get is
// there from before: the refusal names it, and it stays.
func TestNameOfTheSecondFileIsTaken(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := simRelay(t, "r1.sim", anonshare.DefaultLimits, nil)
		paths, second := twoOfOneName(t)
		dir := t.TempDir()
		must(t, os.WriteFile(filepath.Join(dir, second), []byte("mine"), 0o600))
		code, recv, _ := shareInto(t, f, paths, dir)
		if code == 0 || !strings.Contains(recv, second+" already exists in "+dir) {
			t.Fatalf("exit %d, %s; want %s refused", code, recv, second)
		}
		if b, err := os.ReadFile(filepath.Join(dir, second)); err != nil || string(b) != "mine" {
			t.Fatalf("%s: %q, %v", second, b, err)
		}
	})
}

// TestCancelAtTheCommitTakesBackBothNames: a cancel after the files were put
// in place and before they were kept leaves none, the renamed one neither.
func TestCancelAtTheCommitTakesBackBothNames(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := simRelay(t, "r1.sim", anonshare.DefaultLimits, nil)
		paths, second := twoOfOneName(t)
		dir := t.TempDir()
		_, code, _, done := startSend(t, append([]string{"--relay", f.Host}, paths...), false)
		r := newTerm(t, "", false)
		var there []string
		tenv(t).savedHook = func() { there = listed(t, dir); r.cancel() }
		if rc := receiveCmd([]string{"--yes", "--relay", f.Host, "--to", dir, code}, r.io); rc == 0 {
			t.Fatalf("exit 0 after the cancel: %s", r.out.String())
		}
		wait(t, done)
		if want := []string{"Photo.jpg", second}; !slices.Equal(there, want) {
			t.Fatalf("%q were in place at the cancel, want %q", there, want)
		}
		if got := listed(t, dir); len(got) != 0 {
			t.Fatalf("%q are left after the cancel", got)
		}
	})
}
