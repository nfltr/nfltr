// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentsvc

import (
	"cmp"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
)

const (
	logMax   = 10 << 20 // the most daemon.log keeps before it is cut
	logEvery = time.Minute
)

// logPath is where the launchd job of the config at config logs.
func logPath(config string) string { return filepath.Join(filepath.Dir(config), "daemon.log") }

// KeepLogSmall bounds this process's log where it is the service's own file
// (launchd writes daemon.log and never cuts it; systemd's goes to the
// journal): cut now, and each minute until ctx ends. Elsewhere it does
// nothing.
func KeepLogSmall(ctx context.Context) {
	keepLogSmall(ctx, logPath(cliconfig.ConfigPath()), os.Stderr, os.Stdout)
}

func keepLogSmall(ctx context.Context, path string, outputs ...*os.File) {
	log, err := os.Stat(path)
	if err != nil {
		return
	}
	var stderr *os.File
	for _, f := range outputs {
		if ours, err := f.Stat(); err != nil || !os.SameFile(ours, log) {
			continue
		}
		if appendOnly(f) != nil { // else its next line lands past the cut
			return
		}
		stderr = cmp.Or(stderr, f)
	}
	if stderr == nil {
		return
	}
	cut := func() {
		if err := cutLog(path); err != nil {
			_, _ = stderr.WriteString("Warning: " + path + " is over its size and was not cut: " + err.Error() + "\n")
		}
	}
	cut()
	go func() {
		t := time.NewTicker(logEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				cut()
			}
		}
	}()
}

// cutLog moves the newest logMax bytes of a longer log to path.1, over the
// one before, and empties it in place: launchd holds the file open, so a
// new file would get nothing. A line written in between is lost.
func cutLog(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- the service's own log
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // nothing buffered
	info, err := f.Stat()
	if err != nil || info.Size() <= logMax {
		return err
	}
	old, err := io.ReadAll(io.NewSectionReader(f, info.Size()-logMax, logMax))
	if err == nil {
		err = atomicfile.Write(path+".1", old, 0o600)
	}
	return errors.Join(err, f.Truncate(0)) // also when the copy failed (a full disk)
}
