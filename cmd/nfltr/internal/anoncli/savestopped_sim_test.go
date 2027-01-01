// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/send/xfer"
	"github.com/nfltr/nfltr/send/xfer/xfertest"
)

// threeToShare makes a.txt, the folder photos and z.txt to share.
func threeToShare(t *testing.T) []string {
	d := t.TempDir()
	must(t, os.WriteFile(filepath.Join(d, "a.txt"), []byte("content of a"), 0o644))
	must(t, os.Mkdir(filepath.Join(d, "photos"), 0o755))
	must(t, os.WriteFile(filepath.Join(d, "photos", "1.jpg"), []byte("a photo"), 0o644))
	must(t, os.WriteFile(filepath.Join(d, "z.txt"), []byte("content of z"), 0o644))
	return []string{filepath.Join(d, "a.txt"), filepath.Join(d, "photos"), filepath.Join(d, "z.txt")}
}

// shareInto shares paths by code and receives them into dir: the
// receiver's exit status and what each side printed.
func shareInto(t *testing.T, f *anonrelaytest.Relay, paths []string, dir string) (code int, recv, send string) {
	t.Helper()
	s, c, _, done := startSend(t, append([]string{"--relay", f.Host}, paths...), false)
	r := newTerm(t, "", false)
	code = receiveCmd([]string{"--yes", "--relay", f.Host, "--to", dir, c}, r.io)
	wait(t, done)
	return code, r.out.String() + r.err.String(), s.out.String() + s.err.String()
}

// allSaved: dir holds the three files as they were shared, and extra, and
// no stage.
func allSaved(t *testing.T, paths []string, dir string, extra ...string) {
	t.Helper()
	want := append([]string{"a.txt", "photos", "z.txt"}, extra...)
	slices.Sort(want)
	if got := listed(t, dir); !slices.Equal(got, want) {
		t.Fatalf("%s holds %q, want %q", dir, got, want)
	}
	for _, p := range []string{"a.txt", "photos/1.jpg", "z.txt"} {
		w, err := os.ReadFile(filepath.Join(filepath.Dir(paths[0]), p))
		must(t, err)
		if b, err := os.ReadFile(filepath.Join(dir, p)); err != nil || string(b) != string(w) {
			t.Fatalf("%s: %q, %v; want %q", p, b, err, w)
		}
	}
}

func listed(t *testing.T, dir string) (out []string) {
	t.Helper()
	es, err := os.ReadDir(dir)
	must(t, err)
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// TestSaveKilledPartWayIsFinishedWhenSharedAgain: a receive killed after it
// moved some of the files into place. The same files shared again finish
// it, also when the sender's copies have another time since: the files not
// yet saved are, and the saved ones are not written again.
func TestSaveKilledPartWayIsFinishedWhenSharedAgain(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		moved int
		touch bool
	}{{"none moved", 0, false}, {"one moved", 1, false}, {"two moved", 2, false}, {"all moved", 3, false}, {"another time", 1, true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := simRelay(t, "r1.sim", anonshare.DefaultLimits, nil)
				paths, dir := threeToShare(t), t.TempDir()
				_, err := xfertest.StoppedSave(dir, paths, c.moved)
				must(t, err)
				old := time.Now().Add(-time.Hour)
				if c.moved > 0 {
					must(t, os.Chtimes(filepath.Join(dir, "a.txt"), old, old))
				}
				if c.touch {
					later := time.Now().Add(time.Hour)
					must(t, os.Chtimes(paths[2], later, later))
				}
				if code, recv, send := shareInto(t, f, paths, dir); code != 0 || !strings.Contains(recv, "Received 3 files") {
					t.Fatalf("shared again: exit %d, %s\nthe sender: %s", code, recv, send)
				}
				allSaved(t, paths, dir)
				if fi, err := os.Stat(filepath.Join(dir, "a.txt")); c.moved > 0 && (err != nil || !fi.ModTime().Equal(old)) {
					t.Fatalf("a.txt was written again: %v, %v", fi, err)
				}
			})
		})
	}
}

// TestSaveThatOneFileRefusesIsFinishedWhenSharedAgain: one folder cannot be
// moved into place. The person is told what is saved and what is not, what
// is not saved stays, and the same files shared again finish it once the
// cause is gone.
func TestSaveThatOneFileRefusesIsFinishedWhenSharedAgain(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		t.Skip("needs a folder this user may not move: Linux, not as root")
	}
	synctest.Test(t, func(t *testing.T) {
		f := simRelay(t, "r1.sim", anonshare.DefaultLimits, nil)
		paths, dir := threeToShare(t), t.TempDir()
		var photos string
		tenv(t).busyHook = func() { // before the save: moving a folder writes to it
			if m, _ := filepath.Glob(filepath.Join(dir, xfer.StagePrefix+"*", "photos")); len(m) == 1 {
				photos = m[0]
				must(t, os.Chmod(photos, 0o555))
			}
		}
		code, recv, send := shareInto(t, f, paths, dir)
		tenv(t).busyHook = nil
		if code != 1 || photos == "" {
			t.Fatalf("the save with a folder it may not move: exit %d, %s", code, recv)
		}
		for _, p := range []string{photos, filepath.Join(filepath.Dir(photos), "z.txt")} {
			if _, err := os.Stat(p); err != nil {
				t.Errorf("a file not saved is gone: %v (%s holds %q)", err, dir, listed(t, dir))
			}
		}
		if !strings.Contains(send, "could not save them all") || strings.Contains(send, "nothing was sent") {
			t.Errorf("the sender is told %q", send)
		}
		for _, want := range []string{"could be saved in " + dir + ": saved: a.txt", "not saved: photos, z.txt", "permission denied", "share the same files again"} {
			if !strings.Contains(recv, want) {
				t.Errorf("the person is told %q, want it to say %q", recv, want)
			}
		}
		if strings.Contains(recv, "nothing was") {
			t.Errorf("a.txt is saved and the person is told: %s", recv)
		}
		t.Logf("receiver: %s\nsender: %s", recv, send)
		must(t, os.Chmod(photos, 0o755))
		if code, recv, send := shareInto(t, f, paths, dir); code != 0 {
			t.Fatalf("shared again: exit %d, %s\nthe sender: %s", code, recv, send)
		}
		allSaved(t, paths, dir)
	})
}

// TestNoRoomIsSaidToBoth: the person whose disk has no room for the share
// is told that, not that the share ended: the sender's end of the share is
// its answer to this refusal. Once there is room the same share arrives.
func TestNoRoomIsSaidToBoth(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := simRelay(t, "r1.sim", anonshare.DefaultLimits, nil)
		paths, dir := threeToShare(t), t.TempDir()
		tenv(t).freeBytes = func(string) int64 { return 4 }
		code, recv, send := shareInto(t, f, paths, dir)
		if code != 1 || !strings.Contains(recv, "not enough space on this device") || len(listed(t, dir)) != 0 {
			t.Errorf("a share larger than the disk's room: exit %d, %q, left %q", code, recv, listed(t, dir))
		}
		if !strings.Contains(send, "space") {
			t.Errorf("the sender is told %q, want it to name the space", send)
		}
		t.Logf("receiver: %s\nsender: %s", recv, send)
		tenv(t).freeBytes = nil
		if code, recv, send := shareInto(t, f, paths, dir); code != 0 {
			t.Fatalf("shared again: exit %d, %s\nthe sender: %s", code, recv, send)
		}
		allSaved(t, paths, dir)
	})
}

// TestFailedShareKeepsAStoppedSave: what a failed receive removes of its own
// stage is not a save that stopped part way, and no other share's stage.
func TestFailedShareKeepsAStoppedSave(t *testing.T) {
	t.Parallel()
	paths, dir := threeToShare(t), t.TempDir()
	stage, err := xfertest.StoppedSave(dir, paths, 1)
	must(t, err)
	other := filepath.Join(dir, xfer.StagePrefix+strings.Repeat("0", 16))
	must(t, os.Mkdir(other, 0o700))
	src, err := xfer.NewSource(paths)
	must(t, err)
	sum, err := src.Sum()
	must(t, err)
	removeStage(dir, sum, map[string]bool{})
	for _, p := range []string{filepath.Join(stage, "z.txt"), other} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("removed: %v", err)
		}
	}
	must(t, os.Remove(filepath.Join(stage, xfer.StagePrefix+"intent")))
	removeStage(dir, sum, map[string]bool{})
	if _, err := os.Stat(stage); err == nil {
		t.Error("the stage of a cut receive stays")
	}
}

// TestStoppedSaveOfOtherFilesKeepsItsName: another share with a name that a
// stopped save put in place is refused for that name; the save stays, and
// its own share still finishes it.
func TestStoppedSaveOfOtherFilesKeepsItsName(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := simRelay(t, "r1.sim", anonshare.DefaultLimits, nil)
		paths, dir := threeToShare(t), t.TempDir()
		_, err := xfertest.StoppedSave(dir, paths, 1)
		must(t, err)
		mine := filepath.Join(t.TempDir(), "a.txt")
		must(t, os.WriteFile(mine, []byte("another a"), 0o644))
		if code, recv, _ := shareInto(t, f, []string{mine}, dir); code != 1 || !strings.Contains(recv, "a.txt already exists in "+dir+"; nothing was received") {
			t.Fatalf("another a.txt: exit %d, %s", code, recv)
		}
		if code, recv, _ := shareInto(t, f, paths, dir); code != 0 {
			t.Fatalf("the share that stopped: exit %d, %s", code, recv)
		}
		allSaved(t, paths, dir)
	})
}

// TestStoppedSaveNamesTheNextStep: the step that gives the person every
// file, by what stopped the save.
func TestStoppedSaveNamesTheNextStep(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		e    xfer.StoppedCommitError
		want string
	}{
		{xfer.StoppedCommitError{Left: []string{"b"}, Err: os.ErrPermission}, "once that is fixed"},
		{xfer.StoppedCommitError{Left: []string{"b"}, Err: xfer.ErrExists}, "move that one away"},
		{xfer.StoppedCommitError{Left: []string{"b"}, Gone: []string{"a"}, Err: xfer.ErrNotOurs}, "move that one away"},
		{xfer.StoppedCommitError{Saved: []string{"b"}, Gone: []string{"a"}, Err: os.ErrNotExist}, "another directory (--to DIR)"},
		{xfer.StoppedCommitError{Gone: []string{"a"}, Err: os.ErrNotExist}, "another directory (--to DIR)"},
	} {
		if got := (ErrStoppedSave{&c.e, "/d"}).Next(); !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q, want %q", c.e, got, c.want)
		}
		if ref := (ErrRefused{c.e.Error()}); !ref.PartSaved() {
			t.Errorf("the sender takes %q for a refusal of the files", ref.Message)
		}
	}
}

// TestSenderHearsWhyTheSaveStopped: the sender is slow to take in the
// refusal it read on the transfer's session, and a CLOSE over the box, the
// other path, sent right behind that refusal would end the share first. The
// sender still says what stopped the save, and what is saved, not that the
// receiver did not confirm the end (mutant refusal-unheard).
func TestSenderHearsWhyTheSaveStopped(t *testing.T) {
	t.Parallel()
	for _, part := range []bool{false, true} { // whether some of it is saved
		t.Run(map[bool]string{false: "nothing saved", true: "part saved"}[part], func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l, te := newPathLab(t, directAt(0, 10*time.Millisecond, 4<<20, 0), legsAt(4<<20), wanSender, wanReceiver), tenv(t)
				l.ctx = WithRelayOnly(l.ctx, true)
				te.answerHook = func() { time.Sleep(time.Second) } // the box's words pass it here
				paths, dir := threeToShare(t), t.TempDir()
				z := filepath.Join(dir, "z.txt")
				if part {
					_, err := xfertest.StoppedSave(dir, paths, 1)
					must(t, err)
					must(t, os.WriteFile(z, []byte("mine"), 0o600))
				} else {
					te.busyHook = func() { _ = os.WriteFile(z, []byte("mine"), 0o600) } // before the save
				}
				o, err := Share(l.ctx, "", paths)
				must(t, err)
				sent := make(chan error, 1)
				go func() { _, err := o.Run(l.ctx, nil, nil); sent <- err }()
				tg, err := ParseTarget("", o.Code)
				must(t, err)
				in, err := Claim(l.ctx, tg)
				must(t, err)
				_, rerr := in.Accept(l.ctx, dir, nil)
				serr := <-sent
				var ref ErrRefused
				if !errors.As(serr, &ref) || !strings.Contains(ref.Message, `"z.txt" exists`) || ref.PartSaved() != part || errors.As(rerr, new(ErrStoppedSave)) != part {
					t.Errorf("the sender is told %v, the receiver %v; want both to hear that z.txt is taken", serr, rerr)
				}
				waitDetached(t)
			})
		})
	}
}

// TestOthersFileInTheDirectoryIsNoEnd: other programs write to the
// directory during a receive (a browser saves a download there, another
// receive makes its stage). Their file neither fails the receive nor costs
// the person what was received, and it stays as it is. One with an offered
// name refuses the save: no file is replaced.
func TestOthersFileInTheDirectoryIsNoEnd(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, file string
		saved      bool // it appears once the files are in place, not as the first bytes come
		refused    bool
	}{
		{"during the receive", "Unconfirmed 1.crdownload", false, false},
		{"another receive's stage", xfer.StagePrefix + "0123456789abcdef", false, false},
		{"between the save and its end", "Unconfirmed 1.crdownload", true, false},
		{"with an offered name", "z.txt", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l, te := newPathLab(t, directAt(0, 10*time.Millisecond, 4<<20, 0), legsAt(4<<20), wanSender, wanReceiver), tenv(t)
				l.ctx = WithRelayOnly(l.ctx, true)
				paths, dir := threeToShare(t), t.TempDir()
				var once sync.Once
				write := func() { once.Do(func() { must(t, os.WriteFile(filepath.Join(dir, c.file), []byte("mine"), 0o600)) }) }
				var received func(int64)
				if c.saved {
					te.savedHook = write
				} else {
					received = func(int64) { write() }
				}
				o, err := Share(l.ctx, "", paths)
				must(t, err)
				sent := make(chan error, 1)
				go func() { _, err := o.Run(l.ctx, nil, nil); sent <- err }()
				tg, err := ParseTarget("", o.Code)
				must(t, err)
				in, err := Claim(l.ctx, tg)
				must(t, err)
				_, rerr := in.Accept(l.ctx, dir, received)
				serr := <-sent
				waitDetached(t)
				if b, err := os.ReadFile(filepath.Join(dir, c.file)); err != nil || string(b) != "mine" {
					t.Errorf("the other program's file: %q, %v", b, err)
				}
				if c.refused {
					var r, s ErrRefused
					if !errors.As(rerr, &r) || !errors.As(serr, &s) || !strings.Contains(r.Message, `"z.txt" exists`) || !slices.Equal(listed(t, dir), []string{"z.txt"}) {
						t.Fatalf("the receiver is told %v, the sender %v, %s holds %q; want z.txt refused and nothing else there", rerr, serr, dir, listed(t, dir))
					}
					return
				}
				if rerr != nil || serr != nil {
					t.Errorf("a file of another program ended the share: the receiver is told %v, the sender %v", rerr, serr)
				}
				allSaved(t, paths, dir, c.file)
			})
		})
	}
}

// TestDiskFullPartWayIsSaidToBoth: the disk fills up during the receive,
// by its own bytes or another program's: at a chunk's write, or, with every
// byte written, at the record its save starts with. Both people are told
// that the space is missing, the sender with no path of the receiver's, and
// once there is room the same share arrives.
func TestDiskFullPartWayIsSaidToBoth(t *testing.T) {
	t.Parallel()
	for _, at := range []string{"a chunk", "the save's record"} {
		t.Run(at, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := simRelay(t, "r1.sim", anonshare.DefaultLimits, nil)
				paths, dir := threeToShare(t), t.TempDir()
				tenv(t).freeBytes = func(string) int64 { return 1 << 30 } // enough as it started
				tenv(t).writeHook = func(name string, n int) error {
					if (n == 0) == (at != "a chunk") && name != "a.txt" {
						return &os.PathError{Op: "write", Path: filepath.Join(dir, name), Err: syscall.ENOSPC}
					}
					return nil
				}
				code, recv, send := shareInto(t, f, paths, dir)
				if code != 1 || !strings.Contains(recv, "not enough space on this device") || strings.Contains(recv, " free)") || len(listed(t, dir)) != 0 {
					t.Errorf("the receiver: exit %d, %q, left %q; want the space named, and not as free", code, recv, listed(t, dir))
				}
				if !strings.Contains(send, "the receiver ran out of space") || strings.Contains(send, dir) {
					t.Errorf("the sender is told %q, want the receiver's space and no path of its machine", send)
				}
				t.Logf("receiver: %s\nsender: %s", recv, send)
				tenv(t).writeHook = nil
				if code, recv, send := shareInto(t, f, paths, dir); code != 0 {
					t.Fatalf("shared again: exit %d, %s\nthe sender: %s", code, recv, send)
				}
				allSaved(t, paths, dir)
			})
		})
	}
}
