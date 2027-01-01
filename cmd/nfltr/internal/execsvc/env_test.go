// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package execsvc

import (
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// This machine's own environment through Env: an NFLTR_ variable goes,
// and on Windows APPDATA, LOCALAPPDATA and SystemRoot stay (a program
// run by serve --exec needs them; found on a Windows laptop 2026-12-13). Built for every
// OS, so the Windows test binary checks the real thing.
func TestEnvOfThisMachine(t *testing.T) {
	t.Setenv("NFLTR_EXECSVC_ENV_TEST", "x")
	env := Env(os.Environ())
	if slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "NFLTR_EXECSVC_ENV_TEST=") }) {
		t.Errorf("Env keeps an NFLTR_ variable")
	}
	if runtime.GOOS != "windows" {
		return
	}
	for _, k := range []string{"APPDATA", "LOCALAPPDATA", "SystemRoot"} {
		if v := os.Getenv(k); v != "" && !slices.Contains(env, k+"="+v) && !slices.ContainsFunc(env, func(kv string) bool { return strings.EqualFold(kv, k+"="+v) }) {
			t.Errorf("Env lost %s", k)
		}
	}
}
