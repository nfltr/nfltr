// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package agentenv is the single owner of the environment an nfltr process
// hands to a child agent process (a worker, a planner, a coordinator model
// CLI, or a worker harness CLI such as claude, codex, cursor-agent or
// copilot).
//
// An operator often runs nfltr from inside an agent session (Claude Code,
// Codex, Cursor). That session exports markers and model/effort selectors
// into its shell, e.g. CLAUDE_EFFORT=high or CLAUDECODE=1. Handing the full
// os.Environ() to a child agent lets those values silently turn an omitted
// model or effort into a concrete one, and makes the child believe it is
// nested inside the operator's session. That violates the AGENTS.md rule
// that omission stays omission end to end. An explicitly chosen model or
// effort still reaches the child through its command-line flags.
//
// ForChild removes exactly the keys in StrippedKeys and RelayCredentialKeys
// and keeps everything else: model-provider credentials
// (CLAUDE_CODE_OAUTH_TOKEN, ANTHROPIC_API_KEY, OPENAI_API_KEY,
// CURSOR_API_KEY), endpoint configuration (ANTHROPIC_BASE_URL), PATH, HOME,
// proxy variables, and the parent's own in-process knobs
// (NFLTR_COORDINATOR_*, NFLTR_DECOMPOSE_*).
//
// Relay credentials. The nfltr credentials in RelayCredentialKeys (the
// machine key, the A2A pairing key file) never reach a child by default:
// the model CLI a worker runs, and every tool it starts, would otherwise
// hold the machine's power (launch agents on every node, steer tasks; audit
// F-20). An nfltr process that itself connects to the relay (a worker a
// node launches, the hub's `nfltr mcp`) gets its credential set explicitly
// by its launcher after ForChild. The one opt-in is RelayAccessKey=1 in env
// (a node's --agent-relay-access, handed to its agent processes): ForChild
// then keeps the credentials, so an agent can run a nested hub
// (`nfltr mcp --toolset hub`) with the machine's full power.
//
// StrippedKeys groups:
//
//   - Claude Code session markers, exported by Claude Code into its tool
//     shells: CLAUDECODE, CLAUDE_CODE_ENTRYPOINT, CLAUDE_CODE_SESSION_ID,
//     CLAUDE_CODE_CHILD_SESSION, CLAUDE_CODE_SESSION_ATTENDED,
//     CLAUDE_CODE_MESSAGING_SOCKET, CLAUDE_CODE_MESSAGING_TOKEN,
//     CLAUDE_CODE_EXECPATH, CLAUDE_CODE_SSE_PORT, CLAUDE_PID,
//     _CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL, AI_AGENT. A child claude that
//     sees them treats itself as nested in the operator's session.
//   - Claude model/effort selectors: CLAUDE_EFFORT, CLAUDE_CODE_EFFORT_LEVEL,
//     ANTHROPIC_MODEL, ANTHROPIC_SMALL_FAST_MODEL,
//     ANTHROPIC_DEFAULT_{OPUS,SONNET,HAIKU}_MODEL, CLAUDE_CODE_SUBAGENT_MODEL,
//     MAX_THINKING_TOKENS. Each one picks a model or reasoning budget.
//   - Codex session markers, set by codex in the shells it runs:
//     CODEX_SANDBOX, CODEX_SANDBOX_NETWORK_DISABLED, CODEX_THREAD_ID.
//   - Cursor agent session markers, set by cursor-agent in the shells it
//     runs: CURSOR_AGENT, CURSOR_CONVERSATION_ID.
//   - nfltr harness-default knobs read as flag defaults by the MCP adapters
//     in cmd/nfltr/internal/mcpadapters, so a launched worker cannot pick up
//     the operator shell's value: NFLTR_{CLAUDE,CODEX,COPILOT,OPENAI}_MODEL,
//     NFLTR_{CLAUDE,CODEX,COPILOT,OPENAI}_REASONING_EFFORT,
//     NFLTR_CURSOR_MODEL.
//   - Claude Code's experimental agent-teams switch,
//     CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS: a lead's in-process teammates run
//     their tools with it set (probed with 2.1.285). A child agent is never
//     a team lead because the operator's session was one; a node's agents
//     run claude -p, where Claude Code forms no team anyway.
//   - Claude Code cross-session messaging settings: CLAUDE_CODE_HARBOR_KITE,
//     CLAUDE_CODE_HARBOR_KITE_CLOUD, CLAUDE_CODE_TMPDIR. The operator's
//     values never reach a child; see session isolation below.
//
// Session isolation. Claude Code's cross-session messaging (ListAgents and
// SendMessage over a per-user socket directory such as /tmp/cc-socks) lets
// a local session reach every other one. ForChild therefore sets
// CLAUDE_CODE_HARBOR_KITE=0 (messaging off) for every child.
package agentenv

import (
	"slices"
	"strings"

	"github.com/nfltr/nfltr/internal/platform/nodeagentenv"
)

const (
	// CrossSessionKey switches Claude Code cross-session messaging.
	CrossSessionKey = "CLAUDE_CODE_HARBOR_KITE"
	// PrivateTmpKey is Claude Code's temp/socket base directory.
	PrivateTmpKey = "CLAUDE_CODE_TMPDIR"
)

// StrippedKeys is the exact set of variable names ForChild removes.
var StrippedKeys = []string{
	// Claude Code session markers.
	"CLAUDECODE",
	"CLAUDE_CODE_ENTRYPOINT",
	"CLAUDE_CODE_SESSION_ID",
	"CLAUDE_CODE_CHILD_SESSION",
	"CLAUDE_CODE_SESSION_ATTENDED",
	"CLAUDE_CODE_MESSAGING_SOCKET",
	"CLAUDE_CODE_MESSAGING_TOKEN",
	"CLAUDE_CODE_EXECPATH",
	"CLAUDE_CODE_SSE_PORT",
	"CLAUDE_PID",
	"_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL",
	"AI_AGENT",
	// Claude model/effort selectors.
	"CLAUDE_EFFORT",
	"CLAUDE_CODE_EFFORT_LEVEL",
	"ANTHROPIC_MODEL",
	"ANTHROPIC_SMALL_FAST_MODEL",
	"ANTHROPIC_DEFAULT_OPUS_MODEL",
	"ANTHROPIC_DEFAULT_SONNET_MODEL",
	"ANTHROPIC_DEFAULT_HAIKU_MODEL",
	"CLAUDE_CODE_SUBAGENT_MODEL",
	"MAX_THINKING_TOKENS",
	// Codex session markers.
	"CODEX_SANDBOX",
	"CODEX_SANDBOX_NETWORK_DISABLED",
	"CODEX_THREAD_ID",
	// Cursor agent session markers.
	"CURSOR_AGENT",
	"CURSOR_CONVERSATION_ID",
	// nfltr harness-default model/effort knobs.
	"NFLTR_CLAUDE_MODEL",
	"NFLTR_CLAUDE_REASONING_EFFORT",
	"NFLTR_CODEX_MODEL",
	"NFLTR_CODEX_REASONING_EFFORT",
	"NFLTR_CURSOR_MODEL",
	"NFLTR_COPILOT_MODEL",
	"NFLTR_COPILOT_REASONING_EFFORT",
	"NFLTR_OPENAI_MODEL",
	"NFLTR_OPENAI_REASONING_EFFORT",
	// Claude Code agent teams switch.
	"CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS",
	// Claude Code cross-session messaging settings.
	CrossSessionKey,
	"CLAUDE_CODE_HARBOR_KITE_CLOUD",
	PrivateTmpKey,
}

// RelayCredentialKeys are the nfltr relay credentials ForChild removes
// unless env carries RelayAccessKey=1.
var RelayCredentialKeys = []string{
	"NFLTR_MACHINE_KEY", // machinecert.KeyEnv: the machine certificate's key
}

// RelayAccessKey=1 is the operator's opt-in (node --agent-relay-access) that
// lets agent processes and their model CLIs keep the relay credentials.
const RelayAccessKey = nodeagentenv.RelayAccess

var stripped = keySet(StrippedKeys)

var relayCredentials = keySet(RelayCredentialKeys)

func keySet(keys []string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

// ForChild returns a copy of env (KEY=VALUE entries, as from os.Environ)
// without any entry whose key is in StrippedKeys or, unless env carries
// RelayAccessKey=1, in RelayCredentialKeys. Every occurrence of a
// stripped key is removed; all other entries, including duplicates and
// malformed entries, keep their order. CLAUDE_CODE_HARBOR_KITE=0 is
// appended last.
func ForChild(env []string) []string {
	return append(strip(env), CrossSessionKey+"=0")
}

func strip(env []string) []string {
	keepCredentials := slices.Contains(env, RelayAccessKey+"=1")
	out := make([]string, 0, len(env)+2)
	for _, entry := range env {
		if key, _, _ := strings.Cut(entry, "="); stripped[key] || (relayCredentials[key] && !keepCredentials) {
			continue
		}
		out = append(out, entry)
	}
	return out
}
