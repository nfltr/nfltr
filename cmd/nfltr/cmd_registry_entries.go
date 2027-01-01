// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/catcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp"
	configcmd "github.com/nfltr/nfltr/cmd/nfltr/internal/config"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/execsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/servicescli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/statuscli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/updatecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/version"
)

// registry is the single source of truth for all CLI commands.
// Order within each category determines display order.
var registry = []cmdDef{
	// ── Tunnel Commands ──
	{
		Name:     "http",
		Desc:     "Expose a local HTTP service",
		Category: catTunnel,
		Audience: audiencePublic,
		Guides:   []cmdGuide{{Title: "Share a local app", URL: "/docs/guides/share-local-app"}},
		HelpDoc:  tunnelcli.HttpCommandHelpDoc,
		HelpExamples: []cmdExample{
			{Label: "", Command: "nfltr http 8080                                     Expose localhost:8080 (share URL by default)"},
			{Label: "", Command: "nfltr http 8080 --no-share                          Expose without a share URL"},
			{Label: "", Command: "nfltr http 8080 --agent myapp                       Custom agent name"},
		},
	},
	streamVerb("pipe", sshGuide, sendGuide),
	streamVerb("forward", sshGuide),
	streamVerb("ssh", sshGuide),
	streamVerb("cp", sendGuide),
	streamVerb("perf"),
	streamVerb("serve", sshGuide, sendGuide),
	{
		Name:        "inbox",
		Desc:        "Receive files from your organisation's machines while nfltr up runs (off until nfltr inbox on), and list what arrived",
		Category:    catTunnel,
		Audience:    audiencePublic,
		Guides:      []cmdGuide{sendGuide},
		HelpDoc:     catcli.InboxHelpDoc,
		SubCommands: catcli.InboxHelpDoc().SubCommands,
	},
	{
		Name:     "send",
		Desc:     "Share files with one device that has no account: it runs nfltr receive with the code, or scans the QR",
		Category: catTunnel,
		Audience: audiencePublic,
		Guides:   []cmdGuide{sendGuide},
		HelpDoc:  anoncli.SendHelpDoc,
	},
	{
		Name:     "receive",
		Desc:     "Receive what nfltr send on another device shares, by its code or link, after Accept",
		Category: catTunnel,
		Audience: audiencePublic,
		Guides:   []cmdGuide{sendGuide},
		HelpDoc:  anoncli.ReceiveHelpDoc,
	},
	{
		Name:     "services",
		Desc:     "The services this machine may reach, by the name a client dials (<where>/<service>) and its local name, with their instances and health",
		Category: catTunnel,
		Audience: audiencePublic,
		Guides:   []cmdGuide{{Title: "Organisations", URL: "/docs/guides/organisations"}},
		HelpDoc:  servicescli.HelpDoc,
	},
	{
		Name:        "daemon",
		Desc:        "Run nfltr up in the background (launchd or systemd), now and at every boot, so the machine keeps its certificates with no terminal open",
		Category:    catTunnel,
		Audience:    audiencePublic,
		Guides:      []cmdGuide{{Title: "Getting started", URL: "/docs/guides/00-getting-started"}, {Title: "Organisations", URL: "/docs/guides/organisations"}},
		HelpDoc:     agentsvc.HelpDoc,
		SubCommands: agentsvc.HelpDoc().SubCommands,
	},
	{
		Name:     "up",
		Desc:     "Run several http and tcp services from one config file in one process",
		Category: catTunnel,
		Audience: audiencePublic,
		Guides:   []cmdGuide{{Title: "Share a local app", URL: "/docs/guides/share-local-app"}},
		HelpDoc:  upcli.CommandHelpDoc,
		HelpExamples: []cmdExample{
			{Label: "", Command: "nfltr up -c nfltr.yaml                              Run every service in the file"},
			{Label: "", Command: "nfltr up -c home.yaml                               With agent: home, all as home/<service>"},
		},
	},

	// ── Management Commands ──
	{
		Name:     "login",
		Desc:     "Sign this machine in with your browser, or with a code or an OIDC token (once: it stays signed in by itself); --relay: use your own relay (beta)",
		Category: catManagement,
		Audience: audiencePublic,
		Guides:   []cmdGuide{{Title: "Getting started", URL: "/docs/guides/00-getting-started"}},
		HelpDoc:  configcmd.LoginHelpDoc,
		HelpExamples: []cmdExample{
			{Label: "", Command: "nfltr login                                          Sign this machine in with your browser; the first makes your organisation of one"},
			{Label: "", Command: "nfltr login --code-file - < code                     Enrol with the dashboard's Add machine code"},
		},
	},
	{
		Name:     "logout",
		Desc:     configcmd.LogoutDesc,
		Category: catManagement,
		Audience: audiencePublic,
		HelpDoc:  configcmd.LogoutHelpDoc,
	},
	{
		Name:     "machines",
		Desc:     "Add, list, rename and revoke the account's machines",
		Category: catManagement,
		Audience: audiencePublic,
		SubCommands: []subCmd{
			{Name: "add", Usage: "add <name> [--group <groups>] [--may <powers>] [--uses <n>] [--ttl <time>] [--yes]", Desc: "On a machine of the organisation: one code for a new machine (nfltr join there): that one name, one machine, 15 minutes, and no power unless --may names one (a laptop or phone of yours: --may manage-own lets it revoke your other machines)"},
			{Name: "codes", Usage: "codes [--json]", Desc: "List the organisation's open codes: id, maker, what each gives, machines left, end"},
			{Name: "cancel", Usage: "cancel <code id>", Desc: "End a code by its id (machines codes shows it) so no further machine joins with it"},
			{Name: "joined", Usage: "joined <name>", Desc: "Whether a machine of that name joined the organisation (exit 0), not yet (3) or was removed (4)"},
			{Name: "list", Usage: "list [--json]", Desc: "List the account's machines: name, id, group"},
			{Name: "move", Usage: "move <name> --group <groups>", Desc: "On the root's machine: put a machine of the organisation into these groups and no others; it renews into them by itself"},
			{Name: "rename", Usage: "rename <machine> <new name>", Desc: "Give a machine a new name (its id, agents and open sessions stay)"},
			{Name: "revoke", Usage: "revoke <machine>", Desc: "Revoke a machine: its sessions are cut and its key refused"},
		},
		HelpDoc: fleetcli.MachinesHelpDoc,
	},
	{
		Name:     "org",
		Desc:     "Your organisation's root of trust: make it, keep its issuer alive, move it, see it, and wire it to your IdP and audit sink",
		Category: catManagement,
		Audience: audiencePublic,
		SubCommands: []subCmd{
			{Name: "init", Usage: "init [--groups <g,g>] [--recovery-out <file>] [--root file|secure-enclave]", Desc: "Make the organisation: its root (on a Mac with a Secure Enclave a key in it, approved with Touch ID; elsewhere a passphrase-encrypted file), the recovery key (~/nfltr-recovery/nfltr-recovery.key, 0600) and the group all"},
			{Name: "issuer", Usage: "issuer renew [--groups <g,g>]", Desc: "Certify the issuer for 30 more days and checkpoint its log (the passphrase)"},
			{Name: "token", Usage: "token --name <name> --group <g,g> [--machine-id <id>] [--ttl 1h]", Desc: "Provisioning many machines: a single-use bootstrap token for a new machine name (one machine: nfltr machines add)"},
			{Name: "rotate", Usage: "rotate --recovery-key-file <file|-> [--recovery-key-file <file>] [--root file|secure-enclave]", Desc: "Move to a new root, certified by both recovery keys (one, in an organisation made before v2.1.146)"},
			{Name: "recovery-key", Usage: "recovery-key --keep <file|-> [--recovery-out <file>] [--yes]", Desc: "Replace a lost or stolen recovery key: the root and the recovery key in --keep sign it"},
			{Name: "partner", Usage: "partner <file|-> [--yes]", Desc: "On a machine that works with another organisation: take the record of that organisation's root rotation from the file its owner sent (nfltr org rotate writes it), with no relay"},
			{Name: "audit-sink", Usage: "audit-sink [set <file|https-url> | off]", Desc: "Where the issuer exports the sessions' audit records, as JSON lines"},
			{Name: "status", Usage: "status", Desc: "The issuer's certificate, its log verified, the CRL's next update and whether a process serves it (exit 1 when not, or when the log does not verify)"},
			{Name: "move", Usage: "move receive --root <fp> [--from <file>] | send --to <receive key> [--out <file>] [--restored [--crl <file>]...] | finish", Desc: "Move the issuer to another machine: receive there, send here, finish here once it serves"},
			{Name: "join", Usage: "join --root <fp> --recovery <fp> --token-file <file|->", Desc: "Provisioning many machines: enrol a machine with a single-use token (one machine: nfltr join)"},
			{Name: "export", Usage: "export > <file>", Desc: "The organisation as one YAML file, to keep in git: people, groups, access rules, approvers and the machine limit, as signed now"},
			{Name: "diff", Usage: "diff [--check] <file>", Desc: "How a file differs from the organisation, in words (exit 0: the same, 1: different, 2: not read); --check reads the file alone, for CI"},
			{Name: "apply", Usage: "apply [--prune] [--sign-in <rule>] <file>", Desc: "Make the organisation what a file says: shows the changes, asks once at the terminal, signs them under one approval"},
			{Name: "sso", Usage: "sso add --id <id> --issuer <url> --client-id <id> --groups <g,g> | list | pin <id> | remove <id>", Desc: "On the issuer's machine: the IdP people you invite sign in at (nfltr people invite)"},
		},
		HelpDoc: orgcli.HelpDoc,
		Guides:  []cmdGuide{{Title: "Organisations", URL: "/docs/guides/organisations"}},
	},
	{
		Name:     "people",
		Desc:     "Who is in your organisation: invite, list, change a role, limit machines, leave, remove (a person or an open invite)",
		Category: catManagement,
		Audience: audiencePublic,
		SubCommands: []subCmd{
			{Name: "invite", Usage: "invite <email> [--admin] [--sign-in <rule>|<url> [--client-id <id>] [--group <g>]] [--allow <machine>/<service>] [--out <file>]", Desc: "On the root's machine: a single-use invite for a new person, valid 7 days, with --allow their access rule too (one passphrase)"},
			{Name: "list", Usage: "list [--json]", Desc: "People, their roles and machines, and open invites"},
			{Name: "set", Usage: "set <email> admin|member", Desc: "On the root's machine: change a person's role"},
			{Name: "limit", Usage: "limit <machines>", Desc: "On the root's machine: how many machines each member may have (0: no limit)"},
			{Name: "leave", Usage: "leave [--yes]", Desc: "On your own machine: leave the organisation, with every machine of yours"},
			{Name: "remove", Usage: "remove <email>", Desc: "On the root's machine: remove a person and revoke every machine of theirs, or void their open invite"},
		},
		HelpDoc: orgcli.PeopleHelpDoc,
		Guides:  []cmdGuide{{Title: "Organisations", URL: "/docs/guides/organisations"}},
	},
	{
		Name:     "join",
		Desc:     "Join your organisation with the code (nfltr machines add) or the invite you were sent",
		Category: catManagement,
		Audience: audiencePublic,
		HelpDoc:  orgcli.JoinHelpDoc,
		Guides:   []cmdGuide{{Title: "Organisations", URL: "/docs/guides/organisations"}},
	},
	{
		Name:     "access",
		Desc:     "Your organisation's access rules: who may use which service, signed by the root",
		Category: catManagement,
		Audience: audiencePublic,
		SubCommands: []subCmd{
			{Name: "list", Usage: "list [--json]", Desc: "The access rules; on a member's machine, what it may use"},
			{Name: "allow", Usage: "allow <who> <where>/<service> [--pass-on <times> [--outside]]", Desc: "On the root's machine: let a group, machine or person use a service, and pass it on (one passphrase)"},
			{Name: "remove", Usage: "remove <who> <where>/<service>", Desc: "On the root's machine: drop a rule"},
			{Name: "approvers", Usage: "approvers <where>/<service> [person...]", Desc: "On the root's machine: who approves grants of a service"},
			{Name: "invite", Usage: "invite <machine>/<service> [--for <duration>] [--approver <person>]", Desc: "On the root's machine: a signed code a vendor's engineer requests a service with"},
			{Name: "pass", Usage: "pass <machine>/<service> <to> [--for <duration> | --until <time>] [--more <times>] | pass <machine>/<service> [--for <duration>] -- <command>...", Desc: "Let a colleague's machine, or one command, use for a while what you may use, where the rule lets you"},
			{Name: "key", Usage: "key", Desc: "Print this machine's key for somebody of another organisation who lets you in, and the code they ask for by phone"},
			{Name: "take", Usage: "take <line>", Desc: "Use what a colleague passed on: the line nfltr access pass printed on their machine"},
			{Name: "request", Usage: "request <where>/<service> --for <duration> [--reason <text>]", Desc: "Ask for time-limited access to a service"},
			{Name: "grants", Usage: "grants [--json]", Desc: "Open requests and grants in force; this machine presents its own"},
			{Name: "approve", Usage: "approve [<request> | <wish>]", Desc: "On an approver's machine: grant a request; on the root's machine also the dashboard's wishes (revoke, renew, move, people), listed with no id"},
			{Name: "deny", Usage: "deny <request> | <wish>", Desc: "On an approver's machine: refuse a request (final); on the root's machine, decline a dashboard wish"},
			{Name: "revoke", Usage: "revoke <pass> | <grant>", Desc: "End a pass you gave, or a grant: its sessions end too"},
			{Name: "log", Usage: "log [--service <s>] [--person <p>] [--machine <m>] [--since <t>] [--until <t>] [--json]", Desc: "On the issuer's machine: every session's audit record, and what is lost or altered (exit 1)"},
		},
		HelpDoc: orgcli.AccessHelpDoc,
		Guides:  []cmdGuide{{Title: "Organisations", URL: "/docs/guides/organisations"}},
	},
	{
		Name:     "status",
		Desc:     "Check the relay and this machine's sign-in; on failure, diagnose the path (DNS, TCP, TLS, gRPC)",
		Category: catManagement,
		Audience: audiencePublic,
		Guides:   []cmdGuide{{Title: "Diagnostics", URL: "/docs/guides/diagnostics"}},
		HelpDoc:  statuscli.StatusCommandHelpDoc,
		HelpExamples: []cmdExample{
			{Label: "", Command: "nfltr status                                        Show server health and latency"},
		},
	},
	// ── Other ──
	{
		Name:     "update",
		Desc:     "Self-update to the latest version",
		Category: catOther,
		Audience: audiencePublic,
		HelpDoc:  updatecli.UpdateCommandHelpDoc,
	},
	{
		Name:     "completion",
		Desc:     "Generate shell completion script (bash, zsh)",
		Category: catOther,
		Audience: audiencePublic,
		SubCommands: []subCmd{
			{Name: "bash", Usage: "bash", Desc: "Generate bash completion"},
			{Name: "zsh", Usage: "zsh", Desc: "Generate zsh completion"},
		},
		HelpDoc: cliapp.CompletionCommandHelpDoc,
	},
	{
		Name:     "version",
		Desc:     "Print version information",
		Category: catOther,
		Audience: audiencePublic,
		HelpDoc:  version.VersionCommandHelpDoc,
	},
	{
		Name:     "help",
		Desc:     "Show this help",
		Category: catOther,
		Audience: audiencePublic,
		HelpDoc:  func() commandHelpDoc { return commandHelpDoc{UsageLine: "nfltr help"} },
	},
	{
		// An exec service's argv on sudo's far side (docs/guides/nfltr-up.md);
		// on unix execsvc's init runs it before main.
		Name:     execsvc.GuardCommand,
		Desc:     "Run an exec service's program as another user, ending that user's processes with the session",
		Category: catOther,
		Audience: audiencePublic,
		HelpDoc: func() commandHelpDoc {
			return commandHelpDoc{UsageLine: "nfltr exec-guard PROGRAM [ARG...] | --sweep", Sections: []helpSection{{
				Title: "Description",
				Lines: []string{
					"Put it after sudo in an exec service's argv to serve a program as a separate user",
					"that serves only this service (unix). It runs PROGRAM as that user, one session",
					"at a time, passes the session's end on to PROGRAM, and once PROGRAM exits or sudo",
					"is gone (nfltr up killed) kills every process of that user, setsid or not.",
					"nfltr runs --sweep (the same kill, sudo -n -u USER -- NFLTR exec-guard --sweep)",
					"when it starts serving and after every session, since PROGRAM can kill its guard;",
					"a failed sweep refuses every later session (sweep_failed). --sweep kills nothing",
					"unless sudo ran it for a user other than its caller, and not root. The sudoers",
					"lines name both argvs. Recipe: docs/guides/nfltr-up.md.",
				},
			}}, Examples: []string{
				"# up.yaml: claude: { exec: [sudo, -n, -u, nfltr-agent, --, /usr/local/bin/nfltr, exec-guard, /usr/local/bin/claude], e2ee: true }",
				"# sudoers: alice ALL=(nfltr-agent) NOPASSWD: /usr/local/bin/nfltr exec-guard /usr/local/bin/claude, /usr/local/bin/nfltr exec-guard --sweep",
			}}
		},
	},
}

var (
	sshGuide  = cmdGuide{Title: "SSH to a machine behind NAT", URL: "/docs/guides/ssh-behind-nat"}
	sendGuide = cmdGuide{Title: "Send files and messages", URL: "/docs/guides/send-files-and-messages"}
)

// streamVerb is the registry entry of a stream verb (catcli): nfltr pipe,
// forward, ssh, cp, perf and serve.
func streamVerb(name string, guides ...cmdGuide) cmdDef {
	d := cmdDef{Name: name, Category: catTunnel, Audience: audiencePublic, Guides: guides, HelpDoc: func() commandHelpDoc { return catcli.HelpDoc(name) }}
	for _, v := range catcli.Verbs() {
		if v.Name == name {
			d.Desc = v.Desc
		}
	}
	return d
}
