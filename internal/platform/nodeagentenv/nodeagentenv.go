// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package nodeagentenv names the environment variables an `nfltr node`
// gives the agent processes it launches, beyond the operator environment
// they inherit (agentenv.ForChild): the node's env builder sets them only
// through these names, and agentcliguard clears every one in a test binary
// run inside a node agent, so a new node
// variable cannot be missed by the guard.
//
// They are a channel from a node to the processes it launches, never the
// configuration of a process an agent starts (another node, a worker, a
// hub).
//   - No name here is an operator variable `nfltr node join` reads: the
//     node's own are NFLTR_NODE_*, the agents' NFLTR_AGENT_* (or another
//     name no node flag reads). The exceptions are the account's relay
//     settings (ProxyURL), which a nested process on
//     the same relay shares by design, and git's identity.
//   - NodeOnly, which no operator sets, are dropped by `nfltr node join` and
//     a standalone `nfltr worker` at start; a node gives its
//     agents only its own value of every name (Without).
package nodeagentenv

import (
	"slices"
	"strings"
)

// The node's agent environment.
const (
	// AgentNode is the node id (`nfltr node join`).
	AgentNode = "NFLTR_AGENT_NODE"
	// ToolPolicy is the operator's --tool-policy-file ("" none).
	ToolPolicy = "NFLTR_AGENT_TOOL_POLICY"
	// ApprovalPublicKey is the owner's --approval-public-key ("" none).
	ApprovalPublicKey = "NFLTR_AGENT_APPROVAL_PUBLIC_KEY"
	// ApprovalLedger is the directory in the node's state where its agents
	// record the approval grants they spent (approvalgrant.Spend).
	ApprovalLedger = "NFLTR_AGENT_APPROVAL_LEDGER"
	// ApprovedPromptSHA256 is the digest (approvalgrant.Digest) of the
	// prompt the owner's grant approved for this turn, set only on that
	// turn's agent process: its commands check what they run against it.
	ApprovedPromptSHA256 = "NFLTR_AGENT_APPROVED_PROMPT_SHA256"
	// ToolRecord is the file in the node's state where its agents' hook
	// records every tool call and its decision (toolhook --record).
	ToolRecord = "NFLTR_AGENT_TOOL_RECORD"
	// NodeCommit is the git commit the node's own binary was built from, so
	// a command can tell whether the node is older than the code it runs.
	NodeCommit = "NFLTR_AGENT_NODE_COMMIT"
	// RelayAccess=1 is the operator's --agent-relay-access opt-in
	// (agentenv.RelayAccessKey).
	RelayAccess = "NFLTR_AGENT_RELAY_ACCESS"
	// ProxyURL is the node's --proxy-url.
	ProxyURL = "NFLTR_PROXY_URL"
	// ClaudeAllowDangerous=1 comes with --allow-all-tools.
	ClaudeAllowDangerous = "NFLTR_CLAUDE_ALLOW_DANGEROUS"
	// NodeFacts is the node's machine facts for its agents' system prompt.
	NodeFacts = "NFLTR_AGENT_NODE_FACTS"
	// SessionCacheDir is where the node's agents keep harness sessions.
	SessionCacheDir = "NFLTR_SESSION_CACHE_DIR"
	// MachineDescription and MachineResources carry the operator's free
	// text out of argv to the worker the node launches, which consumes them
	// (the worker's own --machine-description and --machine-resources).
	MachineDescription = "NFLTR_WORKER_MACHINE_DESCRIPTION"
	MachineResources   = "NFLTR_WORKER_MACHINE_RESOURCES"
	// TaskDir, RepoOrigin and RepoMirror are the agent's task facts, set by
	// the worker the node launched.
	TaskDir    = "NFLTR_TASK_DIR"
	RepoOrigin = "NFLTR_REPO_ORIGIN"
	RepoMirror = "NFLTR_REPO_MIRROR"
	// GitAuthorName, GitAuthorEmail, GitCommitterName and GitCommitterEmail
	// are the git identity the node's operator configured, set only then.
	GitAuthorName     = "GIT_AUTHOR_NAME"
	GitAuthorEmail    = "GIT_AUTHOR_EMAIL"
	GitCommitterName  = "GIT_COMMITTER_NAME"
	GitCommitterEmail = "GIT_COMMITTER_EMAIL"
)

// Names is every variable above.
var Names = []string{
	AgentNode, ToolPolicy, ApprovalPublicKey, ApprovalLedger, ApprovedPromptSHA256, ToolRecord, NodeCommit, RelayAccess, ProxyURL, ClaudeAllowDangerous,
	NodeFacts, SessionCacheDir, MachineDescription, MachineResources,
	TaskDir, RepoOrigin, RepoMirror, GitAuthorName, GitAuthorEmail, GitCommitterName, GitCommitterEmail,
}

// NodeOnly are the names only a node, or the worker it launched, sets: no
// operator configures a process with them.
var NodeOnly = []string{
	AgentNode, ToolPolicy, ApprovalPublicKey, ApprovalLedger, ApprovedPromptSHA256, ToolRecord, NodeCommit, RelayAccess, NodeFacts, SessionCacheDir,
	TaskDir, RepoOrigin, RepoMirror,
}

// NodeConfigPrefix names the node operator's own variables (`nfltr node
// join` flag defaults such as NFLTR_NODE_APPROVAL_PUBLIC_KEY): the node's
// configuration, never passed to a process it starts.
const NodeConfigPrefix = "NFLTR_NODE_"

// Without returns env (KEY=VALUE entries) without the entries Names names
// and the node's own configuration (NodeConfigPrefix): the base a node adds
// its own values to.
// allow:wrapper (the one owner of what a node does not pass on)
func Without(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		return slices.Contains(Names, k) || strings.HasPrefix(k, NodeConfigPrefix)
	})
}
