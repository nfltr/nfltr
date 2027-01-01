// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit/crashfs"
)

// A crash cut the spent file's last line: the next spent pass is not
// glued onto the fragment, so a restart still refuses it (finding
// C7: the reader skipped a line that does not parse, failing open).
func TestSpentAfterATornLine(t *testing.T) {
	toks, _ := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 1)
	path := filepath.Join(t.TempDir(), "spent")
	if err := os.WriteFile(path, []byte("deadbe"), 0o600); err != nil {
		t.Fatal(err)
	}
	v := spender(t, path)
	if _, _, err := v.Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatal(err)
	}
	_ = v.spent.Close()
	v = spender(t, path) // the issuer restarted
	if _, _, err := v.Spend(ctx, toks[0], sh2, relayA); !errors.Is(err, ErrSpent) {
		t.Fatalf("after a restart the pass was taken again: %v", err)
	}
}

// A whole line that is no spent pass (not a crash's: an edit, a bad
// disk) refuses the start: it may hide a spent pass (fail closed).
func TestSpentRefusesABadLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spent")
	if err := os.WriteFile(path, []byte("deadbe\n"+strings.Repeat("ab", 80)+" "+t0.Format(time.RFC3339Nano)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := OpenSpent(path); err == nil || !strings.Contains(err.Error(), "line 1") {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("a bad line: %v, want a refusal naming line 1", err)
	}
}

// crashSpender is spender on the crash-semantics file system x.
func crashSpender(t *testing.T, x *crashfs.FS, path string) *Issuer {
	t.Helper()
	sp, err := openSpent(x, path, "")
	if err != nil {
		t.Fatal(err)
	}
	is := issuer(t, nil)
	is.Now = func() time.Time { return t0 }
	if err := is.UseSpent(sp); err != nil {
		t.Fatal(err)
	}
	return is
}

// The spent file a relay made is there after a power loss: its directory
// was fsynced (C6; mutant append-not-durable).
func TestSpentFileMadeSurvivesACrash(t *testing.T) {
	toks, _ := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 1)
	x := &crashfs.FS{}
	path := filepath.Join("d", "spent")
	if _, _, err := crashSpender(t, x, path).Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatal(err)
	}
	x.Crash()
	if _, _, err := crashSpender(t, x, path).Spend(ctx, toks[0], sh2, relayA); !errors.Is(err, ErrSpent) {
		t.Fatalf("after a power loss the pass was taken again: %v", err)
	}
}

// The start-up prune renames a rewritten file over the spent file; the
// passes spent after it are there after a power loss: the directory was
// fsynced after the rename (C8; mutant no-dir-sync-after-prune).
func TestSpentAfterThePruneSurvivesACrash(t *testing.T) {
	toks, _ := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 1)
	pk, _ := keys(t)
	gone, n := make([]byte, 80), make([]byte, 48)
	_, _ = rand.Read(gone)
	_, _ = rand.Read(n)
	id := pk.ID()
	x := &crashfs.FS{}
	path := filepath.Join("d", "spent")
	// a pass of a key no longer published (pruned) and one of pk (kept)
	at := " " + t0.Format(time.RFC3339Nano) + "\n"
	x.WriteFile(path, []byte(hex.EncodeToString(gone)+at+hex.EncodeToString(id[:])+hex.EncodeToString(n)+at))
	if _, _, err := crashSpender(t, x, path).Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatal(err)
	}
	x.Crash()
	if _, _, err := crashSpender(t, x, path).Spend(ctx, toks[0], sh2, relayA); !errors.Is(err, ErrSpent) {
		t.Fatalf("after a power loss the pass spent after the prune was taken again: %v", err)
	}
}

// A spent pass's write cut short or its sync failing refuses the pass,
// and the file stays whole: the next pass, after a power loss, is spent.
func TestSpentWriteOrSyncError(t *testing.T) {
	toks, _ := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 2)
	failed := errors.New("no space left on device")
	for name, fail := range map[string]func(*crashfs.FS){
		"short write": func(x *crashfs.FS) { x.FailWrite(failed) },
		"sync":        func(x *crashfs.FS) { x.FailSync(failed) },
	} {
		t.Run(name, func(t *testing.T) {
			x := &crashfs.FS{}
			path := filepath.Join("d", "spent")
			v := crashSpender(t, x, path)
			fail(x)
			if _, _, err := v.Spend(ctx, toks[0], sh1, relayA); !errors.Is(err, failed) {
				t.Fatalf("a pass not recorded: %v, want refused", err)
			}
			if _, _, err := v.Spend(ctx, toks[1], sh1, relayA); err != nil {
				t.Fatal(err)
			}
			x.Crash()
			if _, _, err := crashSpender(t, x, path).Spend(ctx, toks[1], sh2, relayA); !errors.Is(err, ErrSpent) {
				t.Fatalf("after a power loss: %v", err)
			}
		})
	}
}
