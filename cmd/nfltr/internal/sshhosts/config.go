// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sshhosts

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
)

func (s Store) userConfig() string { return filepath.Join(s.Home, ".ssh", "config") }

// IncludeLine is the one line of ~/.ssh/config that is nfltr's.
func (s Store) IncludeLine() string { return `Include "` + s.Settings() + `"` }

// byHand is why nfltr leaves ~/.ssh/config alone, and what to do instead.
func (s Store) byHand(why string) error {
	return fmt.Errorf("%s %s, so nfltr does not change it. Put this line in it yourself, above its first Host or Match, then run this again:\n  %s", s.userConfig(), why, s.IncludeLine())
}

// withInclude is ~/.ssh/config with the Include line first: at the top, so
// it is above every Host and Match, and what comes before the first of
// those still applies to every host. have: it is there already, and the
// file is not to be written (whoever wrote it, a symlinked file included).
func (s Store) withInclude() (old, text []byte, have bool, err error) {
	path := s.userConfig()
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, []byte(s.IncludeLine() + "\n"), false, nil
	}
	if err != nil {
		return nil, nil, false, s.byHand("cannot be read (" + err.Error() + ")")
	}
	if fi.Mode()&fs.ModeSymlink == 0 && !fi.Mode().IsRegular() {
		return nil, nil, false, s.byHand("is not a file")
	}
	old, err = os.ReadFile(path) // #nosec G304 -- the user's own ssh settings
	if err != nil {
		return nil, nil, false, s.byHand("cannot be read (" + err.Error() + ")")
	}
	var rest []byte
	top := true // no Host or Match yet
	for line := range bytes.Lines(old) {
		key, args := words(string(line))
		switch key {
		case "host", "match":
			top = false
		case "include":
			if len(args) == 1 && args[0] == s.Settings() {
				if top {
					return old, old, true, nil
				}
				continue // read for some hosts only: moved up
			}
		}
		rest = append(rest, line...)
	}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return nil, nil, false, s.byHand("is a symlink")
	case !ownedByUs(fi):
		return nil, nil, false, s.byHand("is another user's file")
	}
	return old, append([]byte(s.IncludeLine()+"\n"), rest...), false, nil
}

// include puts the Include line in ~/.ssh/config, by a temporary file and a
// rename, its mode kept.
func (s Store) include() error {
	old, text, have, err := s.withInclude()
	if err != nil || have {
		return err
	}
	path, mode := s.userConfig(), fs.FileMode(0o600)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		return err
	}
	if fi, err := os.Lstat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	if now, err := os.ReadFile(path); err == nil && !bytes.Equal(now, old) || err != nil && old != nil { // #nosec G304 -- as above
		return fmt.Errorf("%s changed while nfltr read it: run this again", path)
	}
	return atomicfile.Write(path, text, mode)
}

// maxDepth is ssh's own bound on nested Includes.
const maxDepth = 16

// taken refuses a name the user's or the system's ssh settings have, in any
// file they include, nfltr's own left out.
func (s Store) taken(name string) error {
	if err := s.scan(s.userConfig(), filepath.Join(s.Home, ".ssh"), name, 0); err != nil {
		return err
	}
	return s.scan(s.Sys, filepath.Dir(s.Sys), name, 0)
}

// scan is taken for the file path and what it includes; relative Includes
// are under dir.
func (s Store) scan(path, dir, name string, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%s: more than %d Includes inside one another", path, maxDepth)
	}
	data, err := os.ReadFile(path) // #nosec G304 -- a file ssh reads as its settings
	if errors.Is(err, fs.ErrNotExist) {
		return nil // as ssh does
	}
	if err != nil {
		if path == s.userConfig() {
			return s.byHand("cannot be read (" + err.Error() + ")")
		}
		return fmt.Errorf("the ssh settings cannot all be read, so whether they have %s already is unknown: %w", name, err)
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		key, args := words(line)
		var hosts []string
		switch key {
		case "host":
			hosts = args
		case "match":
			for i, a := range args {
				k, v, ok := strings.Cut(strings.ToLower(a), "=")
				if k != "host" && k != "originalhost" {
					continue
				}
				if !ok && i+1 < len(args) {
					v = args[i+1]
				}
				hosts = append(hosts, strings.Split(v, ",")...)
			}
		case "include":
			for _, a := range args {
				files, err := s.included(a, dir)
				if err != nil {
					return fmt.Errorf("%s line %d: %w", path, n, err)
				}
				for _, f := range files {
					if f == s.Settings() {
						continue
					}
					if err := s.scan(f, dir, name, depth+1); err != nil {
						return err
					}
				}
			}
		}
		for _, h := range hosts {
			if strings.EqualFold(h, name) {
				return fmt.Errorf("%s line %d has %s already: give another name (nfltr changes only its own entries)", path, n, name)
			}
		}
	}
	return nil
}

// included are the files the Include argument a names, as ssh expands it.
func (s Store) included(a, dir string) ([]string, error) {
	p := os.Expand(a, func(k string) string { return os.Getenv(k) })
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		p = filepath.Join(s.Home, rest)
	}
	p = strings.NewReplacer("%d", s.Home, "%%", "%").Replace(p)
	if strings.HasPrefix(p, "~") || strings.Contains(p, "%") {
		return nil, fmt.Errorf("nfltr cannot tell which files Include %s names, so it cannot tell whether the name is free", a)
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	return filepath.Glob(p)
}

// words splits a line of ssh's settings as ssh does: the keyword in lower
// case ("" for none), an optional =, and the arguments, quoted ones whole,
// up to a comment.
func words(line string) (key string, args []string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", nil
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), nil
	}
	key, rest := strings.ToLower(strings.Trim(line[:i], `"`)), strings.TrimLeft(line[i:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	var word strings.Builder
	var quote byte
	in := false
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		switch {
		case c == '\\' && i+1 < len(rest) && strings.IndexByte(`"'\ `, rest[i+1]) >= 0:
			i++
			word.WriteByte(rest[i])
			in = true
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote, in = c, true
		case quote == 0 && (c == ' ' || c == '\t'):
			if in {
				args = append(args, word.String())
				word.Reset()
				in = false
			}
		case quote == 0 && c == '#' && !in:
			return key, args
		default:
			word.WriteByte(c)
			in = true
		}
	}
	if in {
		args = append(args, word.String())
	}
	return key, args
}
