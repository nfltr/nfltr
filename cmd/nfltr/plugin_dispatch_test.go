// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

// The plugin dispatch end to end, on the real binaries side by side as
// installed: a missing plugin says how to install it; the former
// orch commands say where orch went (the orch plugin, a separate repository); `nfltr relay serve`
// runs nfltr-relay serve.
func TestPluginDispatch(t *testing.T) {
	bin := nfltrtestbin.Build(t)
	home := t.TempDir()
	env := append(os.Environ(), "HOME="+home, "NO_COLOR=1", "NFLTR_CONFIG="+filepath.Join(home, "nfltr.json"))
	run := func(t *testing.T, exe string, stdin io.Reader, args ...string) (string, int) {
		t.Helper()
		cmd := exec.Command(exe, args...)
		cmd.Env, cmd.Dir, cmd.Stdin = env, home, stdin
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatalf("%s %v: %v", exe, args, err)
		}
		return string(out), cmd.ProcessState.ExitCode()
	}

	t.Run("missing plugin", func(t *testing.T) {
		alone := filepath.Join(t.TempDir(), "nfltr")
		raw, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(alone, raw, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = exec.Command(alone, "version").Run() // macOS assesses a new executable on its first run
		emptyPath := t.TempDir()
		for _, tc := range []struct {
			args []string
			want string
		}{
			{[]string{"relay", "serve", "--data-dir", "x"}, "`nfltr relay` needs nfltr-relay"},
		} {
			cmd := exec.Command(alone, tc.args...)
			cmd.Env = append(env, "PATH="+emptyPath)
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			_ = cmd.Run()
			if code := cmd.ProcessState.ExitCode(); code != 127 || !strings.Contains(out.String(), tc.want) {
				t.Errorf("nfltr %v without plugins: exit %d, %q; want 127 and %q", tc.args, code, out.String(), tc.want)
			}
		}
		// the orch commands left nfltr: they say nfltr-orch is not publicly
		// available, even with an nfltr-orch on PATH.
		fakeOrch := filepath.Join(emptyPath, "nfltr-orch")
		if err := os.WriteFile(fakeOrch, []byte("#!/bin/sh\necho ran-nfltr-orch\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"orch", "doctor"}, {"node", "join"}, {"mcp", "--toolset", "hub"}, {"start"}} {
			cmd := exec.Command(alone, args...)
			cmd.Env = append(env, "PATH="+emptyPath)
			out, _ := cmd.CombinedOutput()
			want := "`nfltr " + args[0] + "` moved out of nfltr: orchestration is nfltr-orch, which is not publicly available"
			if code := cmd.ProcessState.ExitCode(); code != 127 || !strings.Contains(string(out), want) || strings.Contains(string(out), "ran-nfltr-orch") {
				t.Errorf("nfltr %v: exit %d, %q; want 127 and %q", args, code, out, want)
			}
		}
		// A word that is no command and no installed plugin stays unknown.
		cmd := exec.Command(alone, "frobnicate")
		cmd.Env = append(env, "PATH="+emptyPath)
		out, _ := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != 1 || !strings.Contains(string(out), `unknown command "frobnicate"`) {
			t.Errorf("nfltr frobnicate: exit %d, %q", cmd.ProcessState.ExitCode(), out)
		}
		// Only the listed plugins (relay, browser) dispatch: an nfltr-foo on
		// PATH adds no command, and an nfltr-ssh shadows no built-in.
		for _, p := range []string{"nfltr-foo", "nfltr-ssh"} {
			if err := os.WriteFile(filepath.Join(emptyPath, p), []byte("#!/bin/sh\necho ran-"+p+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, tc := range []struct {
			args []string
			code int
			want string
		}{
			{[]string{"foo"}, 1, `unknown command "foo"`},         // TestPluginOnlyListed
			{[]string{"ssh", "--help"}, 0, "Usage:\n  nfltr ssh"}, // TestBuiltinBeatsPlugin
		} {
			cmd := exec.Command(alone, tc.args...)
			cmd.Env = append(env, "PATH="+emptyPath)
			out, _ := cmd.CombinedOutput()
			if cmd.ProcessState.ExitCode() != tc.code || !strings.Contains(string(out), tc.want) || strings.Contains(string(out), "ran-nfltr-") {
				t.Errorf("nfltr %v with nfltr-foo and nfltr-ssh on PATH: exit %d, %q; want %d and %q", tc.args, cmd.ProcessState.ExitCode(), out, tc.code, tc.want)
			}
		}
	})

	t.Run("relay alias drops its name", func(t *testing.T) {
		got, code := run(t, bin, strings.NewReader(""), "relay", "serve", "--listen", "0.0.0.0", "--data-dir", filepath.Join(home, "r"))
		if code != 2 || !strings.Contains(got, "nfltr-relay serve: --listen 0.0.0.0: give --tls-cert and --tls-key") {
			t.Fatalf("nfltr relay serve without TLS: exit %d, %q", code, got)
		}
	})
}
