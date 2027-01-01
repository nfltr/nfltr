// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"runtime"
	"strings"
	"syscall"
)

// NoSpaceError is a receive refused because the receiving directory's file
// system has less free space than the offer's bytes the stage does not hold
// yet: before any file is written (Free: what it has), or once a write found
// it full (Free -1), with none of the offer's names in place.
type NoSpaceError struct {
	Dir        string
	Need, Free int64
}

func (e *NoSpaceError) Error() string {
	return e.of(e.Dir)
}

// of is e of the place where. Both forms hold "bytes free and this transfer
// needs": a sender knows a full disk by it.
func (e *NoSpaceError) of(where string) string {
	if e.Free < 0 {
		return fmt.Sprintf("%s has no bytes free and this transfer needs %d: free some space there, then receive again", where, e.Need)
	}
	return fmt.Sprintf("%s has %d bytes free and this transfer needs %d more: free %d bytes there, then receive again", where, e.Free, e.Need, e.Need-e.Free)
}

// full is err as a NoSpaceError when it is a write that found the disk full
// before a name was in place, else err: a commit that stopped part way says
// what is saved instead.
func (r *receiver) full(err error) error {
	return fullDisk(err, r.root.Name(), r.total-r.held)
}

func fullDisk(err error, dir string, need int64) error {
	if errors.As(err, new(*StoppedCommitError)) || !DiskFull(err) {
		return err
	}
	return &NoSpaceError{Dir: dir, Need: need, Free: -1}
}

// DiskFull is whether err says that a disk has no room left.
func DiskFull(err error) bool { return fullOn(runtime.GOOS, err) }

func fullOn(goos string, err error) bool {
	if errors.Is(err, syscall.ENOSPC) {
		return true
	}
	no, ok := errors.AsType[syscall.Errno](err)
	return ok && goos == "windows" && (no == 112 || no == 39) // ERROR_DISK_FULL, ERROR_HANDLE_DISK_FULL
}

// diskFree is freeSpace (a test sets what it reports).
var diskFree = freeSpace

// ErrCommitting is a stage RemoveStage refuses: its commit stopped part
// way, so some of its names are already in place.
var ErrCommitting = errors.New("its commit stopped part way: receive the offer again to finish it")

// StoppedCommits are the commits in dir that stopped part way: per offer (its
// manifest digest, Source.Sum), its top-level names, as they land and as
// they were offered (apart), some of them in place already. A name of theirs in dir is no other's: the next receive of the
// same files finishes the commit.
func StoppedCommits(dir string) map[string][]string {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil
	}
	defer root.Close() //nolint:errcheck
	out := map[string][]string{}
	commits(root, func(_ string, in intent, m Manifest) bool {
		tops, err := checkManifest(landed(m, in.As))
		if err == nil && len(in.As) > 0 {
			var offered []string
			offered, err = checkManifest(m)
			tops = append(tops, offered...)
		}
		if err == nil {
			out[in.Manifest] = tops
		}
		return true
	})
	return out
}

// RemoveStage removes the stage of the offer whose manifest digest is sum
// (Source.Sum, Receiving.Sum) from dir: what a cut receive of it kept, so
// the next receive starts over. None there is no error. One another
// receive holds is refused (*StageBusyError), as is one whose commit
// stopped part way (ErrCommitting); nothing is removed then.
func RemoveStage(dir, sum string) error {
	if b, err := hex.DecodeString(sum); err != nil || len(b) != sha256.Size {
		return fmt.Errorf("%q is not an offer's SHA-256 (Source.Sum, 64 hex digits)", sum)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close() //nolint:errcheck
	stage := StagePrefix + sum[:16]
	if _, err := root.Lstat(stage); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	lk, err := lockStage(root, stage)
	if err != nil {
		return err
	}
	if in, ok := readIntent(root, stage); ok && in.Manifest == sum {
		release(lk)
		return fmt.Errorf("stage %s: %w", stage, ErrCommitting)
	}
	if traceOn {
		traceExpire(root, stage)
	}
	return removeStage(root, stage, lk)
}

// Left is what a receive whose process died left in dir, for a program that
// starts again: every commit that stopped part way is finished (spec
// Commit.tla Open, the recovery; no sender is needed, every byte was
// verified), then kept says whether the offer whose manifest digest is sum
// has a stage there that holds bytes, which its next receive starts from. A
// stage another receive holds is left alone.
func Left(dir, sum string) (kept bool, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false, err
	}
	defer root.Close() //nolint:errcheck
	es, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return false, err
	}
	r := &receiver{root: root}
	for _, e := range es {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), StagePrefix) {
			continue
		}
		if _, err := root.Lstat(path.Join(e.Name(), intentName)); err != nil {
			continue
		}
		if lk, err := lockStage(root, e.Name()); err == nil {
			r.finishStage(e.Name(), lk)
		}
	}
	if len(sum) < 16 {
		return false, nil
	}
	_ = fs.WalkDir(root.FS(), StagePrefix+sum[:16], func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fs.SkipAll
		}
		if d.Type().IsRegular() && !strings.HasPrefix(d.Name(), StagePrefix) {
			kept = true
			return fs.SkipAll
		}
		return nil
	})
	return kept, nil
}

// FreeSpace is how many bytes this user may still write in dir's file system;
// false: not known.
func FreeSpace(dir string) (int64, bool) { return diskFree(dir) }
