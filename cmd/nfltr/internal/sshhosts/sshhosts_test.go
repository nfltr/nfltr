// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sshhosts

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const secret = "nf1thesecretaddressthatonlynfltrmayholdxxxxxxxxxxxxxx" // #nosec G101 -- a test's stand-in

// newStore is a store of an empty home, whose ssh reads that home's
// settings (ssh takes the account's home, not $HOME).
func newStore(t *testing.T) Store {
	t.Helper()
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no OpenSSH client on PATH")
	}
	home := t.TempDir()
	return Store{Dir: filepath.Join(home, "nfltr dir", "ssh"), Home: home, Nfltr: "/opt/it's/nfltr",
		SSH: []string{ssh, "-F", filepath.Join(home, ".ssh", "config")}, Sys: filepath.Join(home, "sys", "ssh_config")}
}

func (s Store) conf(t *testing.T, text string, mode fs.FileMode) {
	t.Helper()
	put(t, s.userConfig(), text, mode)
}

func put(t *testing.T, path, text string, mode fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func machine(name string) Entry {
	return Entry{Name: name, Target: "box/ssh", Org: "o-abc", Machine: "m-1", HostKeyAlias: "box.o-abc.internal",
		KnownHosts: "/keys/100%/known hosts", Revoked: "/keys/revoked.krl"}
}

func address(name string) Entry {
	return Entry{Name: name, Address: "nf1:abcd@relay.example", HostKeyAlias: name + ".0011.nf1.nfltr.internal"}
}

// ask is what ssh would do for name.
func (s Store) ask(t *testing.T, name string) string {
	t.Helper()
	out, err := exec.Command(s.SSH[0], append(s.SSH[1:], "-G", name)...).CombinedOutput() // #nosec G204 -- the test's own arguments
	if err != nil {
		t.Fatalf("ssh -G %s: %v\n%s", name, err, out)
	}
	return string(out)
}

// ~/.ssh/config gets one Include line above everything, once, its mode and
// every other line kept; what was global still is, and the user's own
// Host * changes nothing of an entry.
func TestAddPutsOneIncludeAboveEveryHost(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	const mine = "# mine\nUser zed\n\nHost *\n  StrictHostKeyChecking no\n  ProxyCommand nc %h %p\n  UserKnownHostsFile /dev/null\n"
	s.conf(t, mine, 0o640)
	for _, e := range []Entry{machine("one"), machine("two"), machine("one")} {
		if err := s.Add(e, ""); err != nil {
			t.Fatal(err)
		}
	}
	if got := read(t, s.userConfig()); got != s.IncludeLine()+"\n"+mine {
		t.Fatalf("~/.ssh/config:\n%s", got)
	}
	if fi, _ := os.Stat(s.userConfig()); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, want 0640 kept", fi.Mode())
	}
	if left, _ := filepath.Glob(filepath.Join(s.Home, ".ssh", "*")); len(left) != 1 {
		t.Errorf("left in ~/.ssh: %v", left)
	}
	got := s.ask(t, "one")
	for _, want := range []string{"\nuser zed\n", "\nstricthostkeychecking true\n", "\nhostkeyalias box.o-abc.internal\n", " ssh proxy one\n", "\nrevokedhostkeys /keys/revoked.krl\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("ssh one: no %q in\n%s", want, got)
		}
	}
	if other := s.ask(t, "other"); !strings.Contains(other, "\nuser zed\n") || !strings.Contains(other, "\nstricthostkeychecking false\n") {
		t.Errorf("another host's settings changed:\n%s", other)
	}
}

// An Include that only some hosts read is moved above them, not doubled.
func TestAddMovesAnIncludeBelowAHost(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	s.conf(t, "Host a\n  User b\n"+s.IncludeLine()+"\n", 0o600)
	if err := s.Add(machine("one"), ""); err != nil {
		t.Fatal(err)
	}
	if got, want := read(t, s.userConfig()), s.IncludeLine()+"\nHost a\n  User b\n"; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// With no ~/.ssh at all, both are made for the user alone.
func TestAddMakesTheSettings(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	if err := s.Add(machine("one"), ""); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]fs.FileMode{filepath.Dir(s.userConfig()): 0o700, s.userConfig(): 0o600, s.Dir: 0o700, s.Settings(): 0o600, s.entryFile("one"): 0o600} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want mode %v", path, fi, err, want)
		}
	}
}

// A ~/.ssh/config nfltr does not write is left alone, nothing is saved, and
// the refusal has the line to add; once it is there, the same add works.
func TestAddRefusesASettingsFileItDoesNotWrite(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"symlink", "unreadable", "directory"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			real := filepath.Join(s.Home, "dotfiles", "config")
			switch kind {
			case "symlink":
				put(t, real, "Host a\n", 0o600)
				if err := os.MkdirAll(filepath.Dir(s.userConfig()), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(real, s.userConfig()); err != nil {
					t.Fatal(err)
				}
			case "unreadable":
				if os.Geteuid() == 0 {
					t.Skip("root reads every file")
				}
				s.conf(t, "Host a\n", 0)
			case "directory":
				if err := os.MkdirAll(s.userConfig(), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			err := s.Add(machine("one"), "")
			if err == nil || !strings.Contains(err.Error(), "\n  "+s.IncludeLine()) || !strings.Contains(err.Error(), "above its first Host or Match") {
				t.Fatalf("%v, want a refusal with the line to add", err)
			}
			if _, err := s.Get("one"); !errors.Is(err, ErrNoEntry) {
				t.Errorf("a refused add saved the entry: %v", err)
			}
			if kind != "symlink" {
				return
			}
			if got := read(t, real); got != "Host a\n" {
				t.Fatalf("written through the symlink: %q", got)
			}
			put(t, real, s.IncludeLine()+"\nHost a\n", 0o600)
			if err := s.Add(machine("one"), ""); err != nil {
				t.Fatalf("with the line added by hand: %v", err)
			}
			if fi, err := os.Lstat(s.userConfig()); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
				t.Errorf("the symlink was replaced: %v %v", fi, err)
			}
		})
	}
}

// A name in any file ssh reads is refused, naming the file and line; a
// pattern that merely covers it is not.
func TestAddRefusesANameTheSettingsHave(t *testing.T) {
	t.Parallel()
	for what, c := range map[string]struct {
		user, more, sys string
		taken           bool
	}{
		"host":              {user: "Host a box b\n", taken: true},
		"host, equals sign": {user: "host = \"BOX\" # mine\n", taken: true},
		"match":             {user: "Match user u originalhost a,box\n", taken: true},
		"included":          {user: "Include more/*.conf\n", more: "Host box\n", taken: true},
		"included by a host": {user: "Host z\n  Include ~/.ssh/more/x.conf\n",
			more: "Match host box\n", taken: true},
		"system":          {sys: "Host box\n", taken: true},
		"system included": {sys: "Include " + "SYS/more.conf\n", taken: true},
		"pattern":         {user: "Host b* *\nHost !box *\nHost boxer\n#Host box\n"},
		"other keyword":   {user: "Host a\n  HostName box\n"},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			s.conf(t, c.user, 0o600)
			put(t, filepath.Join(s.Home, ".ssh", "more", "x.conf"), c.more, 0o600)
			put(t, s.Sys, strings.ReplaceAll(c.sys, "SYS/", ""), 0o600)
			put(t, filepath.Join(filepath.Dir(s.Sys), "more.conf"), "Host box\n", 0o600)
			err := s.Add(machine("box"), "")
			if !c.taken {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "has box already: give another name") {
				t.Fatalf("%v, want the name refused", err)
			}
			if got := read(t, s.userConfig()); got != c.user {
				t.Errorf("a refused add changed ~/.ssh/config:\n%s", got)
			}
		})
	}
}

// An Include nfltr cannot follow may hold the name: refused, never guessed.
func TestAddRefusesAnIncludeItCannotFollow(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	s.conf(t, "Include ~other/conf\n", 0o600)
	if err := s.Add(machine("box"), ""); err == nil || !strings.Contains(err.Error(), "~other/conf") {
		t.Fatalf("%v, want the Include named", err)
	}
}

// An address is in one 0600 file of nfltr's and in nothing else, ssh's
// settings and what ssh says of them included.
func TestAnAddressIsOnlyInItsOwnFile(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	if err := s.Add(address("lab"), secret); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(s.AddressFile("lab"))
	if err != nil || fi.Mode().Perm() != 0o600 || strings.TrimSpace(read(t, s.AddressFile("lab"))) != secret {
		t.Fatalf("the address's file: %v %v", fi, err)
	}
	err = filepath.WalkDir(s.Home, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && path != s.AddressFile("lab") && strings.Contains(read(t, path), secret) {
			t.Errorf("%s holds the address", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	got := s.ask(t, "lab")
	if strings.Contains(got, secret) || !strings.Contains(got, "\nproxycommand '/opt/it'\\''s/nfltr' ssh proxy lab\n") {
		t.Errorf("ssh -G lab:\n%s", got)
	}
	// ssh's own first question stays, and a user's stricter setting too.
	if !strings.Contains(got, "\nstricthostkeychecking ask\n") || strings.Contains(read(t, s.Settings()), "StrictHostKeyChecking") {
		t.Errorf("an address's entry sets StrictHostKeyChecking:\n%s", got)
	}
	if err := s.Remove("lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.AddressFile("lab")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("rm left the address: %v", err)
	}
}

// rm removes the one entry it names; every other stays as it was, and so
// does ~/.ssh/config.
func TestRemoveDeletesExactlyItsEntry(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	s.conf(t, "Host mine\n  User me\n", 0o600)
	for _, n := range []string{"box", "box-2", "a-box"} {
		if err := s.Add(address(n), secret+n); err != nil {
			t.Fatal(err)
		}
	}
	before := read(t, s.userConfig())
	if err := s.Remove("box"); err != nil {
		t.Fatal(err)
	}
	es, err := s.List()
	if err != nil || len(es) != 2 || es[0].Name != "a-box" || es[1].Name != "box-2" {
		t.Fatalf("left: %v %v", es, err)
	}
	for _, n := range []string{"box-2", "a-box"} {
		if !strings.Contains(s.ask(t, n), "ssh proxy "+n+"\n") || strings.TrimSpace(read(t, s.AddressFile(n))) != secret+n {
			t.Errorf("%s changed", n)
		}
	}
	if strings.Contains(s.ask(t, "box"), "\nproxycommand ") || read(t, s.userConfig()) != before {
		t.Errorf("after rm box:\n%s", s.ask(t, "box"))
	}
	for _, n := range []string{"box", "mine", "../box-2"} {
		if err := s.Remove(n); err == nil {
			t.Errorf("rm %s: no refusal", n)
		}
	}
}

// Names, users and paths that are more than one plain word are refused, and
// an entry changed on disk to hold one never reaches ssh's settings.
func TestNoInjection(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	for _, n := range []string{"", "-oProxyCommand=x", "a b", "a;b", "$(id)", "`id`", "a\nHost b", "*", "a/b", "..", "%h", "A", "a'b"} {
		if err := s.Add(machine(n), ""); err == nil {
			t.Errorf("name %q taken", n)
		}
	}
	for _, change := range []func(*Entry){
		func(e *Entry) { e.User = "u\n  ProxyCommand id" },
		func(e *Entry) { e.User = "-l" },
		func(e *Entry) { e.Target = "box/ssh;id" },
		func(e *Entry) { e.Target = "--plain" },
		func(e *Entry) { e.Org = "o-abc --plain" },
		func(e *Entry) { e.HostKeyAlias = "a\n  StrictHostKeyChecking no" },
		func(e *Entry) { e.KnownHosts = "/a\"\n  StrictHostKeyChecking no" },
		func(e *Entry) { e.Revoked = "relative" },
		func(e *Entry) { e.Machine = "" },
	} {
		e := machine("box")
		change(&e)
		if err := s.Add(e, ""); err == nil {
			t.Errorf("%+v taken", e)
		}
	}
	if err := s.Add(machine("good"), ""); err != nil {
		t.Fatal(err)
	}
	put(t, s.entryFile("bad"), `{"target":"box/ssh","org":"o-abc","machine":"m","known_hosts":"/k","host_key_alias":"x\n  LocalCommand id"}`, 0o600)
	if err := s.Add(machine("last"), ""); err != nil {
		t.Fatal(err)
	}
	if got := read(t, s.Settings()); strings.Contains(got, "LocalCommand") || !strings.Contains(got, "Host good") {
		t.Errorf("settings:\n%s", got)
	}
}

// A name saved for one machine is never quietly another's: refused with the
// command, the first entry kept.
func TestAddNeverReplacesAnotherMachinesEntry(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	if err := s.Add(address("lab"), secret); err != nil {
		t.Fatal(err)
	}
	other := address("lab")
	other.Address = "nf1:eeee@relay.example"
	for _, e := range []Entry{machine("lab"), other} {
		addr := ""
		if e.Address != "" {
			addr = "nf1other"
		}
		if err := s.Add(e, addr); err == nil || !strings.Contains(err.Error(), "nfltr ssh rm lab") {
			t.Errorf("%v, want a refusal naming nfltr ssh rm lab", err)
		}
	}
	if strings.TrimSpace(read(t, s.AddressFile("lab"))) != secret {
		t.Error("the saved address changed")
	}
}

// An entry ssh would not take (it reads other settings) is not left behind
// as saved.
func TestAddUndoesAnEntrySSHDoesNotTake(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	s.SSH = []string{s.SSH[0], "-F", "/dev/null"}
	if err := s.Add(address("lab"), secret); err == nil || !strings.Contains(err.Error(), "ssh -G lab") {
		t.Fatalf("%v, want a refusal", err)
	}
	if _, err := os.Stat(s.AddressFile("lab")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the address is left: %v", err)
	}
	if es, err := s.List(); err != nil || len(es) != 0 {
		t.Errorf("left: %v %v", es, err)
	}
}
