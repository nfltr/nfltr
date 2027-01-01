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
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestMistypedSubcommandSuggestsOne runs every visible command that has
// subcommands with its first subcommand mistyped (the last letter
// dropped). It must fail and say, in at most 3 lines, the nearest
// subcommand and where the help is: `nfltr cat pip` printed the whole
// cat help, `nfltr logout` the whole config help.
func TestMistypedSubcommandSuggestsOne(t *testing.T) {
	dir := t.TempDir()
	bin := nfltrtestbin.Build(t)
	_, children := helpSweepVisible(t)
	var problems []string
	for path, subs := range children {
		sub := ""
		for _, s := range subs {
			if len(s) >= 4 {
				sub = s
				break
			}
		}
		if sub == "" {
			continue
		}
		typo := sub[:len(sub)-1]
		home := filepath.Join(dir, strconv.Itoa(len(problems))+strings.ReplaceAll(path, " ", "-"))
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, bin, append(strings.Fields(path), typo)...)
		cmd.Env = []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home, "NFLTR_STATE_DIR=" + home, "TMPDIR=" + home,
			"PATH=" + home, "NO_COLOR=1", "NFLTR_SERVER=127.0.0.1:9", "NFLTR_PROXY_URL=http://127.0.0.1:9"}
		cmd.Dir, cmd.WaitDelay = home, 20*time.Second // only against a child that keeps the pipe
		cmd.Stdin = strings.NewReader("")
		out, err := cmd.CombinedOutput()
		cancel()
		s := strings.TrimSpace(string(out))
		if err == nil || strings.Count(s, "\n") > 2 || !strings.Contains(s, "did you mean") || !strings.Contains(s, sub) {
			problems = append(problems, "nfltr "+path+" "+typo+" (want "+sub+"):\n  "+firstLines(s, 3))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		t.Fatalf("%d command(s) answer a mistyped subcommand badly:\n%s", len(problems), strings.Join(problems, "\n"))
	}
}
