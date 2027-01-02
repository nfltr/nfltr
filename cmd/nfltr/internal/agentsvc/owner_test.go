// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package agentsvc

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// nfltr daemon install --system runs as root and its service as the sudo
// user: the up file and the directories install makes are that user's, and
// no one else's, or the service never starts. Run as root it checks the
// real owners, else what install asks for.
func TestSystemInstallWritesFilesOfTheServicesUser(t *testing.T) {
	//serial: sets NFLTR_CONFIG for the process (testEnv)
	const uid, gid = 65533, 65532
	for _, earlier := range []bool{false, true} { // earlier: an install that left root's own file
		e, _, _, errb := testEnv(t, "linux")
		home := t.TempDir()
		root := os.Geteuid() == 0
		e.euid, e.getenv = 0, func(k string) string { return map[string]string{"SUDO_USER": "ann"}[k] }
		e.lookup = func(string) (*user.User, error) {
			return &user.User{Username: "ann", Uid: "65533", Gid: "65532", HomeDir: home}, nil
		}
		var given []string
		e.chown = func(f *os.File, u, g int) error {
			if u != uid || g != gid {
				t.Errorf("%s given to %d:%d, want %d:%d", f.Name(), u, g, uid, gid)
			}
			given = append(given, f.Name())
			if !root {
				return nil
			}
			return f.Chown(u, g)
		}
		s, err := e.spec(true, "")
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Dir(s.UpFile)
		want := []string{s.UpFile, dir, filepath.Dir(dir)}
		if earlier {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(s.UpFile, []byte(emptyUp), 0o600); err != nil {
				t.Fatal(err)
			}
			want = want[:1]
		}
		if err := e.writeUpFile(s); err != nil {
			t.Fatalf("%v\n%s", err, errb)
		}
		if !slices.Equal(given, want) {
			t.Errorf("earlier %v: given to the user: %q, want %q", earlier, given, want)
		}
		for _, p := range want {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s: mode %v, want the owner's only", p, info.Mode())
			}
			if st := info.Sys().(*syscall.Stat_t); root && (st.Uid != uid || st.Gid != gid) {
				t.Errorf("%s belongs to %d:%d, want %d:%d", p, st.Uid, st.Gid, uid, gid)
			}
		}
	}
}

// The directories belong to the user while root still works in them: a link
// the user puts there meanwhile gives them nothing outside.
func TestSystemInstallGivesNothingBehindALink(t *testing.T) {
	//serial: sets NFLTR_CONFIG for the process (testEnv)
	e, _, _, _ := testEnv(t, "linux")
	home, outside := t.TempDir(), t.TempDir()
	e.euid, e.getenv = 0, func(k string) string { return map[string]string{"SUDO_USER": "ann"}[k] }
	e.lookup = func(string) (*user.User, error) {
		return &user.User{Username: "ann", Uid: "65533", Gid: "65532", HomeDir: home}, nil
	}
	s, err := e.spec(true, "")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(s.UpFile)
	theirs := filepath.Join(outside, filepath.Base(dir))
	if err := os.Mkdir(theirs, 0o700); err != nil {
		t.Fatal(err)
	}
	swapped := false
	e.chown = func(f *os.File, _, _ int) error {
		if !swapped {
			swapped = true
			top := filepath.Dir(dir)
			return errors.Join(os.Rename(top, top+".old"), os.Symlink(outside, top))
		}
		got, err := f.Stat()
		if err != nil {
			return err
		}
		for _, p := range []string{outside, theirs} {
			if o, err := os.Stat(p); err != nil || os.SameFile(got, o) {
				t.Errorf("%s was given to the user (%v)", p, err)
			}
		}
		return nil
	}
	if err := e.writeUpFile(s); err == nil || !swapped {
		t.Errorf("install went through the link: %v (swapped %v)", err, swapped)
	}
}
