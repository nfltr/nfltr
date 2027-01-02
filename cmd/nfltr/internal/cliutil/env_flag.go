// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"flag"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/internal/platform/servicename"
)

// EnvStringVar registers a string flag whose value is environment variable
// env when set, else fallback. Help and generated docs show where the
// default comes from ("$ENV, else fallback"), never this machine's value,
// so a developer's exported NFLTR_SERVER=127.0.0.1:62439 cannot leak into
// help or the reference.
func EnvStringVar(fs *flag.FlagSet, p *string, name, env, fallback, usage string) {
	fs.StringVar(p, name, EnvOrDefault(env, fallback), usage)
	fs.Lookup(name).DefValue = envDefaultHelp(env, fallback)
}

// ServerFlagVar registers --server, the relay's address: $NFLTR_SERVER,
// else the hosted relay (cliconfig.DefaultServer).
// Every command registers --server through it, so one NFLTR_SERVER means the
// same relay to all of them (TestEveryServerFlagDefaultsToTheHostedRelay).
// Commands that reach the relay over HTTP dial the same address: the
// relay serves gRPC and HTTP on one port.
func ServerFlagVar(fs *flag.FlagSet, p *string, usage string) {
	EnvStringVar(fs, p, "server", "NFLTR_SERVER", cliconfig.DefaultRelay(), usage)
	fs.Lookup("server").DefValue = envDefaultHelp("NFLTR_SERVER", cliconfig.DefaultServer)
}

// ServerFlag is ServerFlagVar returning the flag's value pointer.
func ServerFlag(fs *flag.FlagSet, usage string) *string {
	p := new(string)
	ServerFlagVar(fs, p, usage)
	return p
}

func envDefaultHelp(env, fallback string) string {
	if fallback == "" {
		return "$" + env
	}
	return "$" + env + ", else " + fallback
}

// AgentNameDefaultHelp is what help and the generated reference show as
// --agent's default: the value itself (the saved config name, else an id
// derived from this machine's hostname) differs on every machine.
const AgentNameDefaultHelp = "this machine's name"

// AgentNameVar registers --agent with value as its default, shown in help as
// AgentNameDefaultHelp. Every command names its agent --agent (no --name:
// TestAgentFlagIsAgent).
func AgentNameVar(fs *flag.FlagSet, p *string, value, usage string) {
	fs.StringVar(p, "agent", value, usage)
	fs.Lookup("agent").DefValue = AgentNameDefaultHelp
}

// JobAgentVar registers --agent for a command whose default agent is its
// own: this machine's name and "-"+job (nfltr http: box-http), so it runs
// beside up and serve (the machine's name) and the other jobs with no
// flag. AGENT_ID still wins.
func JobAgentVar(fs *flag.FlagSet, p *string, job, usage string) {
	AgentNameVar(fs, p, EnvOrDefault("AGENT_ID", EnvOrDefault("AgentID", servicename.Of(DefaultAgentID()+"-"+job))), usage)
	fs.Lookup("agent").DefValue = AgentNameDefaultHelp + ", then -" + job
}

// AgentName is AgentNameVar returning the flag's value pointer.
func AgentName(fs *flag.FlagSet, value, usage string) *string {
	p := new(string)
	AgentNameVar(fs, p, value, usage)
	return p
}
