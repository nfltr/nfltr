// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nfltr/nfltr/send/xfer"
)

// TestItemOfTwoNamesTheDiskTakesForOne: the inbox keeps an item's files
// under the names they have on its disk, so a link to the item gives each
// with its own bytes, also when the commit had stopped part way.
func TestItemOfTwoNamesTheDiskTakesForOne(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, true)
	paths := []string{filepath.Join(t.TempDir(), "Photo.jpg"), filepath.Join(t.TempDir(), "photo.jpg")}
	for i, p := range paths {
		if err := os.WriteFile(p, []byte{'0' + byte(i)}, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	second := "photo (1).jpg"
	if _, err := os.Stat(filepath.Join(filepath.Dir(paths[0]), "PHOTO.JPG")); err != nil { // this disk keeps case
		second = "photo.jpg"
	}
	path, dir := inboxLogPath(), t.TempDir()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := xfer.NewSource(paths)
	if err != nil {
		t.Fatal(err)
	}
	if r := serveAll(s, recvOver(t, recvSession(dir, nil, nil, &inboxLog{path: path}), transferOf(t, s, 1)))[0]; !r.a.OK {
		t.Fatalf("receive: %+v", r)
	}
	es, err := readInboxLog(path)
	if err != nil || len(es) != 1 || es[0].Name != "Photo.jpg, "+second {
		t.Fatalf("log %+v %v", es, err)
	}
	var it item
	if err := itemsBeside(path).read(es[0].ID, ".json", &it); err != nil {
		t.Fatal(err)
	}
	src, err := it.source(t.TempDir())
	if err != nil {
		t.Fatalf("the item cannot be sent on: %v", err)
	}
	for i, n := range []string{"Photo.jpg", second} {
		if e := src.Manifest.Entries[i]; e.Path != n || e.BLAKE3 != s.Manifest.Entries[i].BLAKE3 {
			t.Errorf("entry %d is %+v, want %s as it was sent", i, e, n)
		}
	}
}
