// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestBadFlagSaysWhereHelpIs runs every visible command that registers
// flags with an unknown flag. It must fail and print the error and where
// the help is, not the whole help: `nfltr http --open-timeout 5s` printed
// 120 lines with the error on the first.
func TestBadFlagSaysWhereHelpIs(t *testing.T) {
	dir := t.TempDir()
	bin := nfltrtestbin.Build(t)
	visible, _ := helpSweepVisible(t)
	flagsByPath := helpSweepRegisteredFlags(t)
	var mu sync.Mutex
	var problems []string
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, args := range visible {
		if len(flagsByPath[strings.Join(args, " ")]) == 0 {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			home := filepath.Join(dir, strconv.Itoa(i))
			if err := os.MkdirAll(home, 0o755); err != nil {
				t.Error(err)
				return
			}
			ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, append(append([]string(nil), args...), "--no-such-flag-ux")...)
			cmd.Env = []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home, "NFLTR_STATE_DIR=" + home, "TMPDIR=" + home,
				"PATH=" + home, "NO_COLOR=1", "NFLTR_SERVER=127.0.0.1:9", "NFLTR_PROXY_URL=http://127.0.0.1:9"}
			cmd.Dir, cmd.WaitDelay = home, 20*time.Second // only against a child that keeps the pipe
			cmd.Stdin = strings.NewReader("")
			out, err := cmd.CombinedOutput()
			s := strings.TrimSpace(string(out))
			var bad []string
			if err == nil {
				bad = append(bad, "exit 0")
			}
			if n := strings.Count(s, "\n") + 1; n > 3 {
				bad = append(bad, strconv.Itoa(n)+" lines")
			}
			if !strings.Contains(s, "no-such-flag-ux") || !strings.Contains(s, "--help") {
				bad = append(bad, "does not name the flag and --help")
			}
			if len(bad) > 0 {
				mu.Lock()
				problems = append(problems, "nfltr "+strings.Join(args, " ")+": "+strings.Join(bad, ", ")+"\n  "+firstLines(s, 3))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(problems) > 0 {
		sort.Strings(problems)
		t.Fatalf("%d command(s) answer an unknown flag badly:\n%s", len(problems), strings.Join(problems, "\n"))
	}
}

func firstLines(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n  ")
}
