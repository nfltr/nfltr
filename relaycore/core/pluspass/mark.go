// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io/fs"
	"strings"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
)

// ErrOlder refuses the start of an issuer whose file is not the one its
// mark names: an older copy put back, or none (spec/PlusLedger.tla Older).
var ErrOlder = errors.New("it does not hold everything the issuer wrote to it, so passes could be issued or spent twice (an older copy put back by hand, or a lost file): never empty it or delete its mark; put back the newest copy of the ledger with the issuer's restore command, which makes new keys")

// logFile is a file of lines, appended and fsynced, and its mark: a small
// file kept apart from it that names how much of it was written (its
// length and sha256), so an older copy of it is not taken for it. No
// mark: the file is taken as it is.
type logFile struct {
	fs         orgaudit.FS
	path, mark string
	h          hash.Hash // of the file; nil: read it again (a write failed)
	size       int64
}

// openMarked makes or reads path (a torn last line cut off), checked
// against its mark, and returns its bytes. A mark's lines: "m <length>
// <sha256>", and "n ..." for the content about to replace the file.
func openMarked(fsys orgaudit.FS, path, mark string) (*logFile, []byte, error) {
	l := &logFile{fs: fsys, path: path, mark: mark}
	var want []string
	if mark != "" {
		m, err := readAll(fsys, mark)
		had, ferr := readAll(fsys, path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if len(had) > 0 {
				return nil, nil, ErrOlder
			}
		case err != nil:
			return nil, nil, err
		default:
			m = m[:strings.LastIndexByte(string(m), '\n')+1] // a torn last line was never relied on
			want = strings.Split(strings.TrimSuffix(string(m), "\n"), "\n")
		}
		if ferr != nil && !errors.Is(ferr, fs.ErrNotExist) {
			return nil, nil, ferr
		}
	}
	if err := orgaudit.AppendLines(fsys, path, nil); err != nil {
		return nil, nil, err
	}
	b, err := readAll(fsys, path)
	if err != nil {
		return nil, nil, err
	}
	if mark == "" {
		return l, b, nil
	}
	if len(want) > 0 {
		n := len(want) - 1
		if !holds(b, want[n]) && !(want[n] != "" && want[n][0] == 'n' && n > 0 && holds(b, want[n-1])) {
			return nil, nil, ErrOlder
		}
	}
	l.reset(b)
	return l, b, rewrite(fsys, mark, ".mark-", l.line('m')) // one line again
}

// holds is whether b starts with what the mark's line names.
func holds(b []byte, line string) bool {
	var kind, sum string
	var n int
	if _, err := fmt.Sscanf(line, "%1s %d %64s", &kind, &n, &sum); err != nil || n < 0 || n > len(b) {
		return false
	}
	have := sha256.Sum256(b[:n])
	return hex.EncodeToString(have[:]) == sum
}

func (l *logFile) reset(b []byte) {
	l.h, l.size = sha256.New(), int64(len(b))
	l.h.Write(b)
}

func (l *logFile) line(kind byte) string {
	return fmt.Sprintf("%c %d %x\n", kind, l.size, l.h.Sum(nil))
}

// append appends lines durably, then marks them. On an error the lines
// may be in the file (a restart then takes them) and nothing may be
// answered.
func (l *logFile) append(lines string) error {
	if l == nil { // in memory only
		return nil
	}
	if l.mark != "" && l.h == nil {
		b, err := readAll(l.fs, l.path)
		if err != nil {
			return err
		}
		l.reset(b)
	}
	if err := orgaudit.AppendLines(l.fs, l.path, []byte(lines)); err != nil {
		l.h = nil
		return err
	}
	if l.mark == "" {
		return nil
	}
	l.h.Write([]byte(lines))
	l.size += int64(len(lines))
	if err := orgaudit.AppendLines(l.fs, l.mark, []byte(l.line('m'))); err != nil {
		l.h = nil
		return err
	}
	return nil
}

// replace replaces the file's content; the mark names both contents
// until the new one is in place.
func (l *logFile) replace(prefix, content string) error {
	if l == nil {
		return nil
	}
	if l.mark == "" {
		return rewrite(l.fs, l.path, prefix, content)
	}
	b, err := readAll(l.fs, l.path)
	if err != nil {
		return err
	}
	l.reset(b)
	next := &logFile{}
	next.reset([]byte(content))
	if err := orgaudit.AppendLines(l.fs, l.mark, []byte(l.line('m')+next.line('n'))); err != nil {
		return err
	}
	if err := rewrite(l.fs, l.path, prefix, content); err != nil {
		l.h = nil
		return err
	}
	l.h, l.size = next.h, next.size
	return rewrite(l.fs, l.mark, ".mark-", l.line('m'))
}
