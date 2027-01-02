// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/adapters/s3/s3test"
	"github.com/nfltr/nfltr/send/xfer"
)

// One link to files of two transfers that lie in a bucket and of one on disk:
// it gives those alone, and an object that was replaced is named by its item.
func TestChosenFromABucket(t *testing.T) {
	t.Parallel()
	b := newBucketInbox(t)
	dir, _, _ := twoFiles(t)
	for _, n := range []string{"a.bin", "b.bin"} {
		src, err := xfer.NewSource([]string{filepath.Join(dir, n)})
		if err != nil {
			t.Fatal(err)
		}
		if r := b.send(t, src); !r.a.OK {
			t.Fatalf("%+v", r)
		}
	}
	_, id := brought(t, b.log, map[string]string{"a.bin": "on disk", "rest.txt": "r"})
	s := itemsBeside(b.log)
	c, err := s.choose([]pick{{1, ""}, {2, "b.bin"}, {id, "a.bin"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	n, err := (&inboxLog{path: b.log}).keepChoice(c)
	if err != nil {
		t.Fatal(err)
	}
	stop := newRelayOfLinks()
	defer stop.serving(s)()
	x := s.give(n, hereRelay, false)
	if x.Error != "" {
		t.Fatal(x.Error)
	}
	got := t.TempDir()
	if a, err := stop.download(t, x.Address, got); err != nil || !a.OK || a.Files != 3 {
		t.Fatalf("%+v %v", a, err)
	}
	one, _ := os.ReadFile(filepath.Join(dir, "a.bin"))
	two, _ := os.ReadFile(filepath.Join(dir, "b.bin"))
	wantFiles(t, got, map[string]string{"item-1/a.bin": string(one), "b.bin": string(two), "item-3/a.bin": "on disk"})
	b.Damage("b.bin")
	if err := c.check(); err == nil || !strings.Contains(notAsArrived(err, inboxEntry{}, c.item, "").Error(), "item 2: b.bin was changed") {
		t.Fatalf("%v", err)
	}
	// The store is away: which item it is about, and that it is no change.
	b.away(0)
	if err := c.check(); !errors.Is(err, xfer.ErrUnread) || !strings.HasPrefix(notAsArrived(err, inboxEntry{}, c.item, "").Error(), "item 1: ") {
		t.Errorf("a store that is away: %v", err)
	}
}

// What is chosen from items in a bucket goes through the machine, and a file
// that is renamed there to end its own link is found by the choices that have
// it. While one of them is given, a rename would break it: it is refused.
func TestChosenAndRenamed(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	b := newSignedLab(t, fromBucket)
	one, two := b.send(t, false, map[string]string{"a.txt": "a"}), b.send(t, false, map[string]string{"b.txt": "b"})
	if !isSigned(one.Address) || !isSigned(two.Address) {
		t.Fatalf("%+v %+v", one, two)
	}
	l := newInboxLog()
	chosen := func() (int, *xfer.Link) {
		t.Helper()
		c, err := b.s.choose([]pick{{1, ""}, {2, "b.txt"}}, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := c.check(); err != nil {
			t.Fatal(err)
		}
		id, err := l.keepChoice(c)
		if err != nil {
			t.Fatal(err)
		}
		x := b.s.giveUsual(id, hereRelay, false, fromBucket)
		if x.Error != "" || isSigned(x.Address) {
			t.Fatalf("a choice's link: %+v", x)
		}
		return id, x
	}
	id, x := chosen()
	n := strconv.Itoa(id)
	for _, args := range [][]string{{"send", "1", "2", "--link-from", "bucket"}, {"send", "1/a.txt", "--link-from", "bucket"}, {"send", n, "--link-from", "bucket"}} {
		if code, out, errb := inboxRun(args...); code != 1 || out != "" || !strings.Contains(errb, "what you choose from items goes through this machine") {
			t.Errorf("%q: exit %d %q %q", args, code, out, errb)
		}
	}
	changes := func() int { // the server of the links reads the store beside this
		return len(slices.DeleteFunc(b.Requests(), func(op string) bool { return op == "Get" || op == "Head" || op == "List" }))
	}
	changed := changes()
	if code, _, errb := inboxRun("revoke", "1", "--rename"); code != 1 || !strings.Contains(errb, "nfltr inbox revoke "+n) || !strings.Contains(errb, "Nothing was changed") || changes() != changed {
		t.Fatalf("a rename under a live choice: exit %d %q", code, errb)
	}
	if _, out, _ := inboxRun("revoke", "1"); !strings.Contains(out, "nfltr inbox revoke "+n) {
		t.Errorf("the choice that still gives it is not named: %q", out)
	}
	got := t.TempDir()
	if a, err := b.r.download(t, x.Address, got); err != nil || !a.OK {
		t.Fatalf("%+v %v", a, err)
	}
	wantFiles(t, got, map[string]string{"a.txt": "a", "b.txt": "b"})
	if code, _, errb := inboxRun("revoke", n); code != 0 {
		t.Fatal(errb)
	}
	// It stops once the copy is there, and is done again.
	b.OnRequest(func(op, _ string) *s3test.Fault {
		if op == "Delete" {
			return &s3test.Fault{Status: 400, Code: "Odd"}
		}
		return nil
	})
	if code, _, _ := inboxRun("revoke", "1", "--rename"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	b.OnRequest(nil)
	if code, _, errb := inboxRun("revoke", "1", "--rename"); code != 0 {
		t.Fatal(errb)
	}
	if status, _, _ := anybody(t, one.Address); status != 404 {
		t.Errorf("the URL answers %d", status)
	}
	again, x := chosen()
	if again != id {
		t.Errorf("the same choice is item %d, and was %d", again, id)
	}
	got = t.TempDir()
	if a, err := b.r.download(t, x.Address, got); err != nil || !a.OK {
		t.Fatalf("after the rename: %+v %v", a, err)
	}
	wantFiles(t, got, map[string]string{"a.txt": "a", "b.txt": "b"})
	if _, state := b.s.signed(2, time.Now()); state != linkLive {
		t.Errorf("the other item's own link is %q", state)
	}
}
