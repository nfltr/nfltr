// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfltrtestbin

// Lifetime classifies every nfltr command (the CLI registry's names) by
// the credentials it holds while it runs, so a test that jumps past every
// credential's life knows which commands to run: a command added to the
// registry fails cmd/nfltr TestEveryCommandHasALifetime until it is
// classified here, and each OrgServer/OrgClient command is a row of
// conformance TestLifetimeMatrix.
var Lifetime = map[string]LifetimeClass{
	"up":      OrgServer | OrgClient, // its services and its connect: mappings (a connect-only file: renew-only)
	"serve":   OrgServer,
	"forward": OrgClient,
	// nfltr daemon's job is nfltr up with nothing published, the issuer's
	// machine's issuer service (conformance TestCertsSeamlessService).
	"daemon": RunsUp,
	// The relay machine certificate only, renewed while it runs
	// (machinecli Run: tunnelcli, servicescli watch).
	"http":     RelayOnly,
	"services": RelayOnly,
	// One session for the command's life: its credentials are checked at
	// that session's open.
	"pipe": OneSession, "ssh": OneSession, "cp": OneSession, "perf": OneSession,
	// Run and exit.
	"login": Short, "logout": Short, "machines": Short, "org": Short, "people": Short,
	"join": Short, "access": Short, "status": Short, "update": Short, "completion": Short,
	"version": Short, "help": Short, "exec-guard": Short,
	// Sets the inbox and lists its log; nfltr up serves it (up's OrgServer).
	"inbox": Short,
	// One anonymous share session (no organisation credential), then exit.
	"send": Short, "receive": Short,
}

// LifetimeClass is a set of what a command holds while it runs.
type LifetimeClass uint8

const (
	Short LifetimeClass = 1 << iota
	OneSession
	RelayOnly
	RunsUp
	OrgServer // serves organisation (e2ee) sessions: its certificate must stay current for its clients
	OrgClient // opens organisation sessions while it runs (a session per connection)
)
