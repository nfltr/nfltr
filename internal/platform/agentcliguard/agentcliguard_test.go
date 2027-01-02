// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package agentcliguard

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// TestMain installs the guard for its own tests.
// allow:wrapper
func TestMain(m *testing.M) { os.Exit(Run(m)) }

// An accidental bare-name exec of any agent CLI must hit the stub, fail
// loudly, and be recorded so the test binary fails even if the caller
// swallowed the error.
func TestAccidentalAgentCLIExecFailsLoudlyAndIsRecorded(t *testing.T) {
	logPath := os.Getenv(LogEnv)
	if logPath == "" {
		t.Fatal("guard not installed")
	}
	for _, key := range append(slices.Clone(ClearedEnv), NodeAgentEnv...) {
		if _, ok := os.LookupEnv(key); ok {
			t.Fatalf("%s still set", key)
		}
	}
	for _, name := range Names {
		out, err := exec.Command(name, "--probe").CombinedOutput()
		if err == nil {
			t.Fatalf("%s: exec succeeded, want stub failure", name)
		}
		if want := Message + " " + name + " --probe"; !strings.Contains(string(out), want) {
			t.Fatalf("%s: output %q, want %q", name, out, want)
		}
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), Message); got != len(Names) {
		t.Fatalf("recorded %d invocations, want %d:\n%s", got, len(Names), data)
	}
	// Clear the log so this deliberate probe does not fail the binary.
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A test that swallows the stub's failure must still fail its test binary.
func TestSwallowedAgentCLIExecFailsTheTestBinary(t *testing.T) {
	if os.Getenv("AGENTCLIGUARD_SWALLOW_CHILD") == "1" {
		_ = exec.Command("cursor-agent", "-p", "plan").Run()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSwallowedAgentCLIExecFailsTheTestBinary$")
	env := []string{"AGENTCLIGUARD_SWALLOW_CHILD=1"}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, LogEnv+"=") {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("child test binary passed after exec'ing cursor-agent:\n%s", out)
	}
	if !strings.Contains(string(out), Message+" cursor-agent -p plan") {
		t.Fatalf("child output lacks the recorded invocation:\n%s", out)
	}
}

// TestClearedEnvIsUnsetEvenWhenInherited runs a copy of this binary with every
// ClearedEnv and NodeAgentEnv variable set to a hostile value (R5-G2: a node
// joined with --tool-policy-file), as a test binary started inside
// a node-launched agent inherits them, and proves the guard unsets them.
func TestClearedEnvIsUnsetEvenWhenInherited(t *testing.T) {
	if os.Getenv("AGENTCLIGUARD_HOSTILE_CHILD") == "1" {
		for _, key := range append(slices.Clone(ClearedEnv), NodeAgentEnv...) {
			if v, ok := os.LookupEnv(key); ok {
				t.Fatalf("%s=%q survived the guard", key, v)
			}
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestClearedEnvIsUnsetEvenWhenInherited$", "-test.v")
	cmd.Env = append(os.Environ(), "AGENTCLIGUARD_HOSTILE_CHILD=1")
	for _, key := range append(slices.Clone(ClearedEnv), NodeAgentEnv...) {
		cmd.Env = append(cmd.Env, key+"=hostile")
	}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestClearedEnvIsUnsetEvenWhenInherited") {
		t.Fatalf("child with hostile ClearedEnv: %v\n%s", err, out)
	}
}
