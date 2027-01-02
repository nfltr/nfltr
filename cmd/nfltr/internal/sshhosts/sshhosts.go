// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package sshhosts keeps the entries of `nfltr ssh add`: one JSON file each
// in nfltr's own directory, and the OpenSSH settings made from all of them,
// which one Include line of ~/.ssh/config reads. An nf1 address, a secret,
// is in a 0600 file of its own that only nfltr reads; nothing here prints
// it or passes it on.
package sshhosts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/internal/platform/lazyregexp"
	"github.com/nfltr/nfltr/internal/platform/svcname"
)

// Entry is one name plain ssh reaches a machine by. It holds no secret.
type Entry struct {
	Name string `json:"-"` // its file's name
	// Target is <machine>/<service>; "" for an nf1 address.
	Target string `json:"target,omitempty"`
	// Org is the organisation the machine is of, Machine the machine id its
	// certificate carried when the entry was made: who the entry is for,
	// whoever has the machine's name later.
	Org     string `json:"org,omitempty"`
	Machine string `json:"machine,omitempty"`
	// Address names the nf1 address with no secret in it (nfnet's form).
	Address string `json:"address,omitempty"`
	User    string `json:"user,omitempty"`
	// The host key's name and, for an organisation's machine, the files
	// ssh checks its host certificate against.
	HostKeyAlias string `json:"host_key_alias"`
	KnownHosts   string `json:"known_hosts,omitempty"`
	Revoked      string `json:"revoked,omitempty"`
}

// Store is the entries of one user.
type Store struct {
	Dir   string   // nfltr's directory of them
	Home  string   // the home whose .ssh/config ssh reads
	Nfltr string   // the nfltr the entries run
	SSH   []string // the ssh command that proves an entry is read (tests add -F)
	Sys   string   // the system's settings (/etc/ssh/ssh_config)
}

// ErrNoEntry: no entry has that name.
var ErrNoEntry = errors.New("no such entry")

var (
	userForm  = lazyregexp.New(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	aliasForm = lazyregexp.New(`^[a-z0-9][a-z0-9.-]{0,254}$`)
)

// ValidName: a name is a lowercase DNS label, so it is one word to ssh, to
// a shell and in a file name, never a pattern or an option.
func ValidName(name string) error {
	if !svcname.ValidLabel(name) {
		return fmt.Errorf("name %q: lowercase letters, digits and dashes, no dash at either end", name)
	}
	return nil
}

// ValidUser: a login name that is one plain word.
func ValidUser(user string) error {
	if user != "" && !userForm.MatchString(user) {
		return fmt.Errorf("user %q: letters, digits, dots, dashes and underscores", user)
	}
	return nil
}

// plainPath: a path ssh's settings can hold in double quotes, whatever ssh
// expands in it.
func plainPath(p string) error {
	if !filepath.IsAbs(p) || strings.ContainsAny(p, "\"'\\*?[]${}\n\r\t") {
		return fmt.Errorf("the path %q cannot be written in ssh's settings (it is not absolute, or holds a quote or one of \\ * ? [ ] $ { })", p)
	}
	return nil
}

func (e Entry) check() error {
	if err := errors.Join(ValidName(e.Name), ValidUser(e.User)); err != nil {
		return err
	}
	if !aliasForm.MatchString(e.HostKeyAlias) {
		return fmt.Errorf("host key alias %q", e.HostKeyAlias)
	}
	if e.Target == "" {
		if e.Address == "" || e.Org+e.Machine+e.KnownHosts+e.Revoked != "" {
			return errors.New("want a machine or an address")
		}
		return nil
	}
	if _, err := svcname.Parse(e.Target); err != nil {
		return err
	}
	if e.Address != "" || e.Machine == "" || !strings.HasPrefix(e.Org, "o-") || !svcname.ValidLabel(e.Org) {
		return errors.New("a machine's entry names its organisation and its machine id, and no address")
	}
	if e.Revoked != "" {
		if err := plainPath(e.Revoked); err != nil {
			return err
		}
	}
	return plainPath(e.KnownHosts)
}

// Settings is nfltr's own settings file, made again at each change.
func (s Store) Settings() string { return filepath.Join(s.Dir, "config") }

// AddressFile holds the nf1 address of the entry name (mode 0600).
func (s Store) AddressFile(name string) string { return filepath.Join(s.Dir, name+".addr") }

func (s Store) entryFile(name string) string { return filepath.Join(s.Dir, name+".json") }

// Get is the entry name, or ErrNoEntry.
func (s Store) Get(name string) (Entry, error) {
	if err := ValidName(name); err != nil {
		return Entry{}, err
	}
	b, err := os.ReadFile(s.entryFile(name)) // #nosec G304 -- a label in nfltr's own directory
	if errors.Is(err, fs.ErrNotExist) {
		return Entry{}, fmt.Errorf("%w: %s", ErrNoEntry, name)
	}
	if err != nil {
		return Entry{}, err
	}
	e := Entry{}
	err = json.Unmarshal(b, &e)
	e.Name = name
	if err == nil {
		err = e.check()
	}
	if err != nil {
		return Entry{}, fmt.Errorf("%s: %w: remove it with nfltr ssh rm %s, then add it again", s.entryFile(name), err, name)
	}
	return e, nil
}

// names are the entries' names, sorted.
func (s Store) names() ([]string, error) {
	files, err := os.ReadDir(s.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var names []string
	for _, f := range files {
		if n, ok := strings.CutSuffix(f.Name(), ".json"); ok && ValidName(n) == nil {
			names = append(names, n)
		}
	}
	return names, err
}

// List are the entries by name; an entry that does not read is in err and
// the others are still returned.
func (s Store) List() (es []Entry, err error) {
	names, err := s.names()
	for _, n := range names {
		e, gerr := s.Get(n)
		if gerr != nil {
			err = errors.Join(err, gerr)
			continue
		}
		es = append(es, e)
	}
	return es, err
}

// proxy is e's ProxyCommand: it names the entry and nothing else.
func (s Store) proxy(e Entry) string {
	return strings.ReplaceAll(cliutil.ShellQuote(s.Nfltr), "%", "%%") + " ssh proxy " + e.Name
}

// block is e's part of the settings file. ssh takes the first value it
// reads of an option, and this file comes first: nothing below it in
// ~/.ssh/config changes these. StrictHostKeyChecking is only ever set to
// yes; an address's entry leaves it to the user's settings (ssh asks).
func (s Store) block(e Entry) string {
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "    %s %s\n", k, v) }
	path := func(p string) string { return `"` + strings.ReplaceAll(p, "%", "%%") + `"` }
	fmt.Fprintf(&b, "\nHost %s\n", e.Name)
	line("HostName", e.Name)
	if e.User != "" {
		line("User", e.User)
	}
	line("HostKeyAlias", e.HostKeyAlias)
	if e.Target != "" {
		line("StrictHostKeyChecking", "yes")
		line("UserKnownHostsFile", path(e.KnownHosts))
		if e.Revoked != "" {
			line("RevokedHostKeys", path(e.Revoked))
		}
	}
	line("ProxyCommand", s.proxy(e))
	return b.String()
}

// render writes the settings file from the entries. One that does not read
// is left out: its name then reaches nothing.
func (s Store) render() error {
	es, _ := s.List()
	out := "# Made by nfltr ssh add and nfltr ssh rm, and written again by each: do not edit.\n"
	for _, e := range es {
		out += s.block(e)
	}
	return atomicfile.Write(s.Settings(), []byte(out), 0o600)
}

func (s Store) lock() (func(), error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		return nil, err
	}
	return filelock.Lock(filepath.Join(s.Dir, ".lock"))
}

// Free refuses what Add would refuse of name before anything is asked of
// the machine: a name ssh's settings already have, a ~/.ssh/config nfltr
// does not write.
func (s Store) Free(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if !filepath.IsAbs(s.Nfltr) || strings.ContainsAny(s.Nfltr, "\n\r") { // any other is quoted for the shell (proxy)
		return fmt.Errorf("the path of nfltr, %q, cannot be written in ssh's settings", s.Nfltr)
	}
	if err := plainPath(s.Settings()); err != nil {
		return err
	}
	if strings.Contains(s.Settings(), "%") { // newer ssh expands it in an Include, older does not
		return fmt.Errorf("the path %q cannot be written in ssh's settings (it holds a %%)", s.Settings())
	}
	if err := s.taken(name); err != nil {
		return err
	}
	_, _, _, err := s.withInclude()
	return err
}

// Add saves e (address: its nf1 address, "" for a machine) and makes ssh
// read it. An entry of that name for the same machine is written again;
// for another, refused. When ssh does not take the entry, it is removed.
func (s Store) Add(e Entry, address string) error {
	if err := e.check(); err != nil {
		return err
	}
	if (e.Address != "") != (address != "") {
		return errors.New("an address's entry, and no other, has an address")
	}
	if err := s.Free(e.Name); err != nil {
		return err
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	old, err := s.Get(e.Name)
	isNew := err != nil
	switch {
	case err == nil && (old.Target != e.Target || old.Org != e.Org || old.Machine != e.Machine || old.Address != e.Address):
		return fmt.Errorf("%s is saved for %s: remove it first with nfltr ssh rm %s, or give another name", e.Name, old, e.Name)
	case err != nil && !errors.Is(err, ErrNoEntry):
		return err
	}
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	if err := s.write(e, address, append(data, '\n')); err != nil {
		if isNew { // one that was there keeps its address
			err = errors.Join(err, s.drop(e.Name))
		}
		return err
	}
	return nil
}

func (s Store) write(e Entry, address string, data []byte) error {
	if address != "" {
		if err := atomicfile.Write(s.AddressFile(e.Name), []byte(address+"\n"), 0o600); err != nil {
			return err
		}
	}
	if err := atomicfile.Write(s.entryFile(e.Name), data, 0o600); err != nil {
		return err
	}
	if err := s.render(); err != nil {
		return err
	}
	if err := s.include(); err != nil {
		return err
	}
	return s.proven(e)
}

// proven asks ssh itself what it would do for e's name: a setting above the
// Include line, or another home (ssh reads the account's, not $HOME's),
// would leave the entry unread or half read.
func (s Store) proven(e Entry) error {
	out, err := exec.Command(s.SSH[0], append(slices.Clone(s.SSH[1:]), "-G", e.Name)...).Output() // #nosec G204 -- the ssh on PATH, a checked label, no shell // nosemgrep: dangerous-exec-command -- the ssh on PATH, a checked label, no shell
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			err = fmt.Errorf("%w: %s", err, bytes.TrimSpace(ee.Stderr))
		}
		return fmt.Errorf("ssh does not read its settings: %w", err)
	}
	want := []string{"proxycommand " + strings.ReplaceAll(s.proxy(e), "%%", "%"), "hostkeyalias " + e.HostKeyAlias}
	if e.Target != "" {
		want = append(want, "stricthostkeychecking true", "userknownhostsfile "+e.KnownHosts)
		if e.Revoked != "" {
			want = append(want, "revokedhostkeys "+e.Revoked)
		}
	}
	got := strings.Split(strings.ReplaceAll(string(out), "%%", "%"), "\n")
	for _, w := range want {
		if !slices.Contains(got, w) {
			key, _, _ := strings.Cut(w, " ")
			return fmt.Errorf("ssh does not take %s from the entry: another setting comes first (one above the Include line of %s), or ssh reads another home's settings. ssh -G %s shows what it reads", key, s.userConfig(), e.Name)
		}
	}
	return nil
}

// Remove deletes the entry name, its address with it, and nothing else.
// The settings are written again even when there is none, so a removal cut
// short is finished by the next.
func (s Store) Remove(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if _, err := os.Stat(s.Dir); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrNoEntry, name)
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	_, err = os.Stat(s.entryFile(name))
	if err != nil {
		err = fmt.Errorf("%w: %s", ErrNoEntry, name)
	}
	return errors.Join(err, s.drop(name))
}

// drop removes name's files, the secret first.
func (s Store) drop(name string) error {
	for _, f := range []string{s.AddressFile(name), s.entryFile(name)} {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return s.render()
}

// String is who e is for.
func (e Entry) String() string {
	if e.Target == "" {
		return e.Address
	}
	return e.Target + " of " + e.Org
}
