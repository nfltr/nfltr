// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package agentsvc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The service's log is cut when it is too long, at the start and while the
// service runs, with one old file kept; the service goes on writing to it.
// A process that logs elsewhere leaves it alone.
func TestDaemonLogStaysSmall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		path := logPath(filepath.Join(t.TempDir(), "nfltr.json"))
		log, err := os.Create(path) // not O_APPEND, the worse case
		if err != nil {
			t.Fatal(err)
		}
		defer log.Close() //nolint:errcheck
		write := func(s string) {
			t.Helper()
			if _, err := log.WriteString(s); err != nil {
				t.Fatal(err)
			}
		}
		check := func(when, wantLog, wantOldEnd string, wantOld int) {
			t.Helper()
			now, err := os.ReadFile(path)
			if err != nil || string(now) != wantLog {
				t.Errorf("%s: the log has %d bytes, %v, want %q", when, len(now), err, wantLog)
			}
			old, _ := os.ReadFile(path + ".1")
			if len(old) != wantOld || !strings.HasSuffix(string(old), wantOldEnd) {
				t.Errorf("%s: the old log has %d bytes, want %d that end in %q", when, len(old), wantOld, wantOldEnd)
			}
		}
		long := strings.Repeat("x", logMax)
		ctx, cancel := context.WithCancel(t.Context())

		other, err := os.Create(filepath.Join(t.TempDir(), "other"))
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close() //nolint:errcheck
		write(long + "first\n")
		keepLogSmall(ctx, path, other)
		check("another process's log", long+"first\n", "", 0)

		keepLogSmall(ctx, path, log)
		check("at the start", "", "first\n", logMax)
		write("a line\n")
		time.Sleep(logEvery + time.Second)
		check("a short log", "a line\n", "first\n", logMax)
		write(long + "second\n")
		time.Sleep(logEvery)
		check("while it runs", "", "second\n", logMax)
		write("goes on\n")
		check("after it", "goes on\n", "second\n", logMax)
		cancel()
		synctest.Wait()
		if m, _ := filepath.Glob(path + "*"); len(m) != 2 {
			t.Errorf("files: %q, want the log and one old one", m)
		}
	})
}
