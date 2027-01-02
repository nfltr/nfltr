// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package catcli is the stream verbs `nfltr pipe|forward|ssh|cp|perf|serve`:
// every nfltr-to-nfltr byte stream, one top-level command each. It owns verb parsing
// only: pipe and forward are connectcli's session and mapping, serve is
// one service of nfltr up (upcli), ssh runs the system ssh over pipe.
package catcli

import (
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
)

// verbs are the stream verbs; a target never names one (it holds / or @).
var verbs = []cliutil.SubCmd{
	{Name: "pipe", Usage: "pipe <target>", Desc: "One session to a remote service on stdin/stdout, with JSON events and exit codes"},
	{Name: "forward", Usage: "forward [--udp] <target> --listen <endpoint>", Desc: "A local endpoint whose every connection is one session to the remote service; --udp: a datagram listener for a udp service"},
	{Name: "ssh", Usage: "ssh [user@]<target> [-- ssh args]", Desc: "Run ssh to a service nfltr serve --ssh serves"},
	{Name: "cp", Usage: "cp <file|dir>... <target>", Desc: "Copy files and directories to a service nfltr serve --recv serves (organisation mode or an nf1... address; never plain)"},
	{Name: "perf", Usage: "perf [--udp] <target> [--time 10s] [--parallel N]", Desc: "Measure the path to a perf service: direct or relayed, throughput, RTT, CPU per MB, relay bytes; --udp: datagram loss and RTT"},
	{Name: "serve", Usage: "serve <service> [--forward host:port | --udp (--forward host:port | --perf) | --ssh | --exec -- argv | --recv DIR | --perf]", Desc: "Serve a service of this machine: stdio (one session), a TCP or UDP target, the embedded SSH server, a command, a receiving directory or a perf sink"},
}

// Run is each verb's command: `nfltr <verb> args`.
var Run = map[string]func([]string) int{
	"pipe":    connectcli.PipeCmd,
	"forward": connectcli.ForwardCmd,
	"ssh":     SSHCmd,
	"cp":      connectcli.CpCmd,
	"perf":    connectcli.PerfCmd,
	"serve":   ServeCmd,
}

// Verbs are the stream verbs in help order.
func Verbs() []cliutil.SubCmd { return verbs }

// targetHelp is what every verb's help says a target is.
const targetHelp = `<target> is a service by name, <where>/<service> (<where> a machine or
a group of your organisation: web-1/pg, db/pg), or --address-file <file>
holding a capability address nf1... (no account needed: nfltr serve
--address; a secret, refused on the command line).`

// HelpDoc is the registry help of `nfltr <verb>`: its usage, what a
// target is, and the examples that run it.
func HelpDoc(verb string) cliutil.CommandHelpDoc {
	doc := cliutil.CommandHelpDoc{Sections: []cliutil.HelpSection{{Title: "Targets", Lines: strings.Split(targetHelp, "\n")}}}
	for _, v := range verbs {
		if v.Name == verb {
			doc.UsageLine = "nfltr " + v.Usage
		}
	}
	if verb == "ssh" {
		doc.SubCommands = sshSubCommands
	}
	for _, e := range examples {
		if strings.HasPrefix(e, "nfltr "+verb+" ") {
			doc.Examples = append(doc.Examples, e)
		}
	}
	return doc
}

// examples are the verbs' help examples; each verb shows its own.
var examples = []string{
	"nfltr serve db --forward localhost:5432        Serve a local port as home/db (agent side)",
	"nfltr forward home/db --listen 127.0.0.1:5432   Reach it from another machine",
	"nfltr pipe home/db < query.bin > answer.bin     One session on stdin/stdout",
	"nfltr serve ssh --ssh                           Embedded SSH server (no sshd)",
	"nfltr ssh admin@web-1/ssh                 SSH to it",
	"nfltr ssh add web-1 admin@web-1/ssh       Save it: plain ssh web-1, scp and rsync work",
	"nfltr serve inbox --recv ~/in --e2ee            Receive files (organisation mode)",
	"nfltr cp report.pdf laptop/inbox         Send them",
	"nfltr serve perf --perf                         A perf sink",
	"nfltr perf web-1/perf                           Measure the path to it",
	"nfltr serve dns --udp --forward 127.0.0.1:53 --address   A resolver by capability address",
	"nfltr forward --udp --address-file dns.addr --listen udp:127.0.0.1:5353   Reach it (no account)",
}
