// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// A symbolic link that is already in the target directory under a sent name is
// neither followed nor replaced.
func TestALinkInTheTargetIsNotFollowed(t *testing.T) {
	t.Parallel()
	for what, to := range map[string]string{"a file": "f", "a directory": "", "nothing": "gone"} {
		for _, name := range []string{"a", "a/x"} {
			dst, away := t.TempDir(), t.TempDir()
			must(t, os.WriteFile(filepath.Join(away, "f"), []byte("before"), 0o600))
			must(t, os.Symlink(filepath.Join(away, to), filepath.Join(dst, "a")))
			_, rr := session(t, renamedTo(t, name), dst, 0)
			if b, err := os.ReadFile(filepath.Join(away, "f")); err != nil || string(b) != "before" {
				t.Errorf("%s, sent %s: the file the link leads to holds %q (%v)", what, name, b, err)
			}
			if got := names(t, away); len(got) != 1 {
				t.Errorf("%s, sent %s: written where the link leads: %q", what, name, got)
			}
			if l, err := os.Readlink(filepath.Join(dst, "a")); err != nil || l != filepath.Join(away, to) {
				t.Errorf("%s, sent %s: the link is now %q (%v); the receiver said %v", what, name, l, err, rr.err)
			}
		}
	}
}

// Two transfers of the same names into one directory at once: the first to be
// saved is there whole, the other's sender and receiver are told that the name
// exists.
func TestTwoTransfersOfOneNameAtOnce(t *testing.T) {
	t.Parallel()
	for range 20 {
		dst := t.TempDir()
		var srcs [2]*Source
		var res [2]result
		var wg sync.WaitGroup
		for i := range srcs {
			srcs[i], _ = filesOf(t, 1000+i, 2, "a")
		}
		for i := range srcs {
			wg.Go(func() { _, res[i] = session(t, srcs[i], dst, 0) })
		}
		wg.Wait()
		won := 0
		if !res[0].a.OK {
			won = 1
		}
		fi, err := os.Stat(filepath.Join(dst, "a"))
		if lost := res[1-won].a; err != nil || !res[won].a.OK || fi.Size() != int64(1000+won) || lost.OK || !strings.Contains(lost.Message, `"a" exists`) {
			t.Fatalf("%+v and %+v; there is %+v (%v)", res[0], res[1], fi, err)
		}
	}
}
