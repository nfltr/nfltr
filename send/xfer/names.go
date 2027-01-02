// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"errors"
	"fmt"
	"os"
	"path"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// NameError is an offered name that cannot be received here: the offer is
// refused before a byte is asked for, and another try would end the same.
type NameError struct{ Name, Why string }

func (e *NameError) Error() string {
	return fmt.Sprintf("%q cannot be received: %s; it has to be renamed at the sender first", e.Name, e.Why)
}

// CannotLand is why nothing of an offer was taken, when err is this side's own
// word about its names or the receiving disk; nil: it is another.
func CannotLand(err error) error {
	if no, ok := errors.AsType[*NameError](err); ok {
		return no
	}
	if errors.Is(err, ErrNoSafeMove) {
		return ErrNoSafeMove
	}
	return nil
}

const (
	whyOurs = "the name is one of those a transfer keeps for its own files"
	whyDisk = "the disk of the receiving directory holds no file of this name"
)

// NameHere is why this system takes no file or folder called name, one name
// and no path (*NameError); nil: nothing speaks against it before the disk is
// asked.
func NameHere(name string) error { return nameOn(runtime.GOOS, name) }

func nameOn(goos, name string) error {
	why := ""
	if ours(name) {
		why = whyOurs
	} else if goos == "windows" {
		why = windowsRefuses(name)
	}
	if why == "" {
		return nil
	}
	return &NameError{name, why}
}

// namesHere is nameOn of every name of es.
func namesHere(goos string, es []Entry) error {
	seen := map[string]bool{}
	for _, e := range es {
		for p := e.Path; p != "" && !seen[p]; {
			seen[p] = true
			dir, n := path.Split(p)
			if no, ok := errors.AsType[*NameError](nameOn(goos, n)); ok {
				return &NameError{p, no.Why}
			}
			p = strings.TrimSuffix(dir, "/")
		}
	}
	return nil
}

// windowsRefuses is why Windows has no file called n, or takes n for another
// name: "a." and "a " are "a" there, so two files would be one ("": it has).
// https://learn.microsoft.com/windows/win32/fileio/naming-a-file
func windowsRefuses(n string) string {
	if strings.ContainsFunc(n, func(r rune) bool { return r < ' ' || strings.ContainsRune(`<>:"/\|?*`, r) }) {
		return `Windows allows no control character and none of < > : " / \ | ? * in a name`
	}
	if strings.TrimRight(n, ". ") != n {
		return "Windows drops a dot or a space at the end of a name"
	}
	if len(utf16.Encode([]rune(n))) > 255 {
		return "Windows allows 255 characters in a name"
	}
	base, _, _ := strings.Cut(n, ".")
	base = strings.ToUpper(strings.TrimRight(base, " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return "it is the name of a device on Windows"
	}
	if r := []rune(base); len(r) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && strings.ContainsRune("123456789\u00b9\u00b2\u00b3", r[3]) {
		return "it is the name of a device on Windows"
	}
	// The short name (8.3) that Windows makes for a stage or a file of it:
	// NFLTR-~1, later NF1A2B~1.
	if i := strings.IndexByte(base, '~'); i >= 2 && len(base) <= 8 && strings.HasPrefix(base, "NF") && strings.Trim(base[i+1:], "0123456789") == "" {
		return whyOurs
	}
	return ""
}

// askDisk refuses a name of es that the disk of root's stage cannot hold, or
// takes for one of the stage's own files or for a stage: which names those are
// (case, Unicode forms, ligatures, characters it ignores) is asked of the disk
// itself, as apart does. Only a name that could be one is asked about.
func askDisk(root *os.Root, stage string, es []Entry) (err error) {
	type asked struct {
		path, name string
		ours       bool
	}
	var odd []asked
	seen := map[string]bool{}
	for _, e := range es {
		for p := e.Path; p != "" && !seen[p]; {
			seen[p] = true
			dir, n := path.Split(p)
			if o := mayBeOurs(n); o || len(n) > sureName || windowsRefuses(n) != "" {
				odd = append(odd, asked{p, n, o})
			}
			p = strings.TrimSuffix(dir, "/")
		}
	}
	if len(odd) == 0 {
		return nil
	}
	at := path.Join(stage, probeName)
	if err := root.RemoveAll(at); err != nil { // of a receive that died here
		return err
	}
	if err := root.Mkdir(at, 0o700); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.RemoveAll(at)) }()
	if err := root.Mkdir(path.Join(at, probed(StagePrefix)), 0o700); err != nil {
		return err
	}
	try := path.Join(at, "try")
	if err := root.Mkdir(try, 0o700); err != nil {
		return err
	}
	for _, a := range odd {
		if a.ours {
			for i := range a.name {
				if i > 0 && takes(root, at, a.name[:i]) {
					return &NameError{a.path, whyOurs}
				}
			}
			if takes(root, at, a.name) {
				return &NameError{a.path, whyOurs}
			}
		}
		p := path.Join(try, probed(a.name))
		err := root.Mkdir(p, 0o700)
		if err == nil {
			err = root.Remove(p)
		} else if plain := path.Join(try, "a"); root.Mkdir(plain, 0o700) == nil { // the disk works: it is the name
			_ = root.Remove(plain)
			return &NameError{a.path, whyDisk}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// takes is whether the disk takes start for StagePrefix, which is in at.
func takes(root *os.Root, at, start string) bool {
	if start == "." || start == ".." {
		return false
	}
	_, err := root.Lstat(path.Join(at, probed(start)))
	return err == nil
}

// sureName is a name's bytes that every disk holds (eCryptfs has the fewest).
const sureName = 143

// mayBeOurs is whether some disk could take the start of n for StagePrefix: it
// has a character beyond ASCII there, and its ASCII ones before the prefix is
// complete are the prefix's, in order.
func mayBeOurs(n string) bool {
	rest, beyond := StagePrefix, false
	for _, r := range n {
		if r >= utf8.RuneSelf {
			beyond = true
			if rest == StagePrefix && unicode.In(r, unicode.L, unicode.N) { // before the dot: only one a disk ignores
				return false
			}
			continue
		}
		i := strings.IndexRune(rest, unicode.ToLower(r))
		if i < 0 {
			return beyond && rest == ""
		}
		rest = rest[i+1:]
	}
	return beyond
}
