// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package agentcliguard keeps test binaries from executing the real agent
// CLIs (claude, codex, cursor-agent, cursor, agent, copilot) installed on a
// developer host. A real agent CLI in a unit test means network calls,
// keychain writes and possible model spend, and it makes the result depend
// on the host.
//
// Every test package whose code can spawn an agent CLI calls Run (or Install)
// from TestMain. Install puts a directory of stub executables at the front of
// PATH and clears the environment that points planners, coordinators and
// workers at a concrete binary. A stub fails loudly ("real agent CLI executed
// in test: ...") and records the invocation, so the test binary fails even
// when the test under it tolerated the stub's non-zero exit. Install also
// keeps the binary off every real relay: whatever relay address, API key or
// saved config the host or a node agent's environment holds, the relay the
// tests resolve is a loopback trap that fails the binary on any dial, so a
// test that talks to a relay starts its own and sets its address. Tests must fake
// agent CLIs with their own in-process hooks or with explicit fake binaries on
// a PATH they own, never by relying on these stubs.
//
// This package is imported only from _test.go files.
package agentcliguard

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/nfltr/nfltr/internal/platform/nodeagentenv"
	"github.com/nfltr/nfltr/internal/platform/ppidwatch"
)

// Names are the agent CLI executables the repository can spawn by bare name.
var Names = []string{"claude", "codex", "cursor-agent", "cursor", "agent", "copilot"}

// ClearedEnv holds variables that make production code resolve a concrete
// agent CLI command, provider, model or effort from the ambient environment,
// and the clean Claude config's auto-memory switch a test binary inherits when
// it runs inside a node-launched agent (`nfltr node join`), which leaks into
// an opted-in Claude child's environment; the node's own agent variables are
// NodeAgentEnv.
var ClearedEnv = []string{
	"NFLTR_AI_COMMAND",
	"NFLTR_CLAUDE_COMMAND",
	"NFLTR_CODEX_COMMAND",
	"NFLTR_COPILOT_COMMAND",
	"NFLTR_CURSOR_COMMAND",
	"NFLTR_DECOMPOSE_PLANNER_CMD",
	"NFLTR_DECOMPOSE_MODEL",
	"NFLTR_DECOMPOSE_EFFORT",
	"NFLTR_WORKER_MCP_COMMAND",
	"NFLTR_WORKER_STARTUP_PREFLIGHT_MCP_COMMAND",
	"NFLTR_COORDINATOR_MODEL_PROVIDER",
	"NFLTR_ORCH_COORDINATOR_PROVIDER",
	"NFLTR_COORDINATOR_MODEL",
	"NFLTR_COORDINATOR_EFFORT",
	"CLAUDE_CODE_DISABLE_AUTO_MEMORY",
}

// NodeAgentEnv is every variable a node gives its agents
// (nodeagentenv.Names, the list the node's env builder sets them from):
// Install clears them too, so a test binary run inside a node agent does not
// see the node's tool policy, approval key, session cache, facts or task
// directory.
var NodeAgentEnv = nodeagentenv.Names

// Message prefixes every stub failure and every recorded invocation.
const Message = "real agent CLI executed in test:"

// LogEnv carries the invocation log to re-exec'd copies of the test binary so
// they reuse the parent's stubs and the parent reports their invocations.
const LogEnv = "NFLTR_AGENT_CLI_GUARD_LOG"

// Install names this binary every child's owner (ppidwatch.OwnerPidEnv),
// prepends the stub directory to PATH, clears ClearedEnv and
// isolates the relay (isolateRelay: NFLTR_SERVER at a loopback
// trap, no API key, HOME and saved config in a temp dir). The returned
// verify reports recorded invocations and trap dials to stderr and returns
// their count. Live test modes (any NFLTR_*_LIVE=1) are left untouched;
// Windows gets only the relay isolation.
func Install() (verify func() int) {
	// Every nfltr process the tests start (relay, node, worker, up, dial,
	// http) exits once this binary is gone, even when a timeout or a kill
	// skipped the cleanups that stop them.
	_ = os.Setenv(ppidwatch.OwnerPidEnv, strconv.Itoa(os.Getpid()))
	if liveMode() {
		return func() int { return 0 }
	}
	relayDials := isolateRelay()
	noop := relayDials
	if runtime.GOOS == "windows" {
		return noop
	}
	for _, key := range append(slices.Clone(ClearedEnv), NodeAgentEnv...) {
		_ = os.Unsetenv(key)
	}
	if os.Getenv(LogEnv) != "" {
		// A re-exec'd child of a guarded test binary: the stubs are already
		// first on the inherited PATH and the parent reports the log.
		return noop
	}
	dir, err := os.MkdirTemp("", "nfltr-agent-cli-guard-*")
	if err != nil {
		panic(fmt.Sprintf("agentcliguard: %v", err))
	}
	logPath := filepath.Join(dir, "invocations.log")
	for _, name := range Names {
		script := fmt.Sprintf("#!/bin/sh\nmsg=\"%s %s $*\"\nprintf '%%s\\n' \"$msg\" >>'%s'\nprintf '%%s\\n' \"$msg\" >&2\nexit 97\n", Message, name, logPath)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			panic(fmt.Sprintf("agentcliguard: %v", err))
		}
	}
	_ = os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	_ = os.Setenv(LogEnv, logPath)
	return func() int {
		dials := noop()
		data, _ := os.ReadFile(logPath)
		_ = os.RemoveAll(dir)
		if len(data) == 0 {
			return dials
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		fmt.Fprintf(os.Stderr, "agentcliguard: %d real agent CLI invocation(s) reached the PATH stubs; fake them with an in-process hook:\n  %s\n", len(lines), strings.Join(lines, "\n  "))
		return dials + len(lines)
	}
}

// Run is a complete TestMain body: os.Exit(agentcliguard.Run(m)).
func Run(m interface{ Run() int }) int {
	verify := Install()
	code := m.Run()
	if verify() > 0 && code == 0 {
		code = 1
	}
	return code
}

func liveMode() bool {
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "NFLTR_") && strings.HasSuffix(key, "_LIVE") && value == "1" {
			return true
		}
	}
	return false
}
