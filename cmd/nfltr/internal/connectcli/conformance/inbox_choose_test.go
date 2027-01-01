// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestInboxSendSeveral: nas got three transfers. One link, and then one code,
// gives a file of the first, the whole second and a folder of the third to
// somebody with no account, and nothing else; the same choice goes to
// another machine's inbox; one revoke ends the link.
func TestInboxSendSeveral(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	l := newCodeLab(t, 3_000_000)
	lap := newInboxMachine(t, l.r, "lap", "web")
	lapIn := filepath.Join(t.TempDir(), "in")
	lap.ok(t, "inbox", "on", "--dir", lapIn)
	src := t.TempDir()
	for _, d := range []string{"photos/day", "other"} {
		if err := os.MkdirAll(filepath.Join(src, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	first, rest := randomFile(t, src, "first.bin", 200_000), randomFile(t, src, "rest.bin", 1000)
	randomFile(t, filepath.Join(src, "photos"), "plan.bin", 1000)
	randomFile(t, filepath.Join(src, "photos", "day"), "beach.bin", 400_000)
	same := randomFile(t, filepath.Join(src, "other"), "first2.bin", 5000)
	for _, files := range [][]string{{first, rest}, {same}, {filepath.Join(src, "photos")}} {
		l.eventually(t, "cp", func() bool { exit, _, _ := l.cp(append(files, "web/inbox")...); return exit == 0 })
	}
	l.cli.stop(t)
	n := func(name string) string { return strconv.Itoa(l.nas.item(t, name).Item) }
	words := []string{n("first.bin, rest.bin") + "/first.bin", n("first2.bin"), n("photos") + "/photos/day"}
	want := map[string]string{"first.bin": first, "first2.bin": same, "day/beach.bin": filepath.Join(src, "photos/day/beach.bin")}
	whole := func(dir string) {
		t.Helper()
		var got []string
		if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(dir, p)
				got = append(got, filepath.ToSlash(rel))
				if from := want[filepath.ToSlash(rel)]; from != "" && sha256File(t, from) != sha256File(t, p) {
					t.Errorf("%s differs", rel)
				}
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if slices.Sort(got); !slices.Equal(got, []string{"day/beach.bin", "first.bin", "first2.bin"}) {
			t.Fatalf("got %q", got)
		}
	}
	guest := func(secret string) (int, string, string) {
		dir := t.TempDir()
		c := exec.Command(l.r.bin, "receive", "--yes", "--to", dir) // #nosec G204 -- the test's own binary
		for _, kv := range l.nas.cmd().Env {
			if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
				c.Env = append(c.Env, kv)
			}
		}
		c.Env = append(c.Env, "NFLTR_CONFIG="+filepath.Join(t.TempDir(), "nfltr.json"), "HOME="+t.TempDir())
		c.Stdin = strings.NewReader(secret + "\n")
		exit, out, errb := ran(c)
		if exit == 0 {
			whole(dir)
		}
		return exit, out, errb
	}

	link, said := l.nas.ok(t, append([]string{"inbox", "send"}, words...)...)
	link = strings.TrimSpace(link)
	t.Logf("nfltr inbox send %s:\n%s", strings.Join(words, " "), said)
	if exit, out, errb := guest(link); exit != 0 {
		t.Fatalf("the link: exit %d\n%s%s\nnas:\n%s", exit, out, errb, l.nas.log())
	}
	set := l.nas.item(t, "first.bin, first2.bin, day")
	if set.Status != "chosen" || set.Link == nil || set.Link.State != "live" {
		t.Fatalf("the list: %+v", set)
	}
	l.nas.ok(t, "inbox", "revoke", strconv.Itoa(set.Item))
	l.eventually(t, "the ended link refused", func() bool {
		exit, _, errb := guest(link)
		return exit != 0 && strings.Contains(errb, "ended by the owner")
	})

	code, _ := l.nas.ok(t, append(append([]string{"inbox", "send"}, words...), "--code")...)
	code, _, _ = strings.Cut(code, "\n")
	if exit, out, errb := guest(code); exit != 0 {
		t.Fatalf("the code: exit %d\n%s%s\nnas:\n%s", exit, out, errb, l.nas.log())
	}
	if again := l.nas.item(t, "first.bin, first2.bin, day"); again.Item != set.Item {
		t.Fatalf("the same choice is item %d and item %d", set.Item, again.Item)
	}

	for deadline := time.Now().Add(40 * time.Second); ; time.Sleep(500 * time.Millisecond) { //realclock: real nfltr and relay processes
		exit, _, errb := l.nas.run(append(append([]string{"inbox", "send"}, words...), "lap", "--server", l.r.httpAddr())...)
		if exit == 0 {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("to lap: exit %d\n%s\nlap:\n%s", exit, errb, lap.log())
		}
	}
	whole(lapIn)
	list, _ := l.nas.ok(t, "inbox")
	t.Logf("nfltr inbox:\n%s", list)
}
