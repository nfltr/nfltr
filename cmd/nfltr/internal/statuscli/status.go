// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package statuscli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/diagnosecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/relay/client/relayoutage"
)

// statusRunWithClient is the testable core of "nfltr status": the relay's
// connectivity (is it up, how fast). What is online is `nfltr services`.
// Exit codes:
//
//	0 — server healthy
//	1 — flag error
//	2 — server unreachable or returned ≥500, or its gRPC does not answer
//	3 — --server answers HTTP, but not the relay's gRPC health check
//	4 — the relay no longer accepts this machine's certificate (revoked)
//
// grpcCheck asks the relay's gRPC the health check (diagnosecli.CheckRelayGRPC).
func statusRunWithClient(args []string, client *http.Client, grpcCheck func(addr string, useTLS bool) error, stdout, stderr *bytes.Buffer) int {
	fs := flag.NewFlagSet("nfltr status", flag.ContinueOnError)
	fs.SetOutput(stderr)

	server := fs.String("server", cliconfig.DefaultRelay(),
		"relay address (host:port or http(s)://…)")
	fs.Lookup("server").DefValue = cliconfig.DefaultServer // the help names the hosted relay, also in a test
	useTLS := fs.Bool("tls", true,
		"server uses TLS (ignored when --server already has a scheme)")
	jsonOutput := fs.Bool("json", false,
		"output as JSON (for scripting/CI)")
	quiet := fs.Bool("quiet", false,
		"suppress info lines; print only the status summary")

	if err := cliutil.ParseFlags(fs, args); err != nil {
		return 1
	}

	baseURL := cliutil.RelayHTTPBaseURL(*server, *useTLS, os.Getenv)

	type serverHealthJSON struct {
		Healthy bool   `json:"healthy"`
		Latency string `json:"latency,omitempty"`
		URL     string `json:"url,omitempty"`
	}
	type statusJSON struct {
		Server   serverHealthJSON     `json:"server"`
		Machine  *machinecli.Identity `json:"machine"`
		Problems []machinecli.Problem `json:"problems"`
	}
	id, problems := machinecli.Check(*server)
	problems = append(problems, orgProblems(time.Now())...)
	if problems == nil {
		problems = []machinecli.Problem{}
	}
	writeJSON := func(h serverHealthJSON) {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(statusJSON{Server: h, Machine: id, Problems: problems})
	}

	// down ends a failed check: the machine's state needs no relay, so the
	// text output says it too (--json carries it).
	down := func(code int) int {
		if !*jsonOutput && !*quiet {
			machinecli.WriteIdentity(stdout, id, problems)
			writeService(stdout, id)
			writeRecovery(stdout)
		}
		return code
	}

	start := time.Now()
	resp, err := client.Get(baseURL + "/")
	latency := time.Since(start)
	if err != nil {
		fmt.Fprintf(stderr, "error: server unreachable: %v\n", err)
		if *jsonOutput {
			writeJSON(serverHealthJSON{Healthy: false, URL: baseURL})
		}
		return down(2)
	}
	resp.Body.Close() //nolint:errcheck

	if resp.StatusCode >= 500 {
		fmt.Fprintf(stderr, "error: server returned HTTP %d\n", resp.StatusCode)
		if *jsonOutput {
			writeJSON(serverHealthJSON{Healthy: false, URL: baseURL})
		}
		return down(2)
	}

	// The HTTP check passes on another HTTPS server given as --server too
	// (both TLS, both h2): only the relay's gRPC answers the health check.
	// An http(s):// --server names the HTTP side only.
	if !strings.Contains(*server, "://") {
		host, port := cliutil.ParseGRPCServer(*server)
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		if err := grpcCheck(addr, *useTLS); err != nil {
			code, msg := 2, fmt.Sprintf("the relay's gRPC at %s does not answer: %v", addr, err)
			if errors.Is(err, diagnosecli.ErrNotRelayGRPC) {
				code, msg = 3, notGRPCPort(addr)
			}
			fmt.Fprintf(stderr, "error: %s\n", msg)
			if *jsonOutput {
				writeJSON(serverHealthJSON{Healthy: false, URL: baseURL})
			}
			return down(code)
		}
	}

	// The relay's word on this machine's certificate, not the local file's:
	// a machine revoked at the relay is
	// refused on its first authenticated call.
	if id != nil && len(problems) == 0 {
		resp, err := client.Get(baseURL + "/api/v1/my/agents")
		reason := ""
		switch {
		case err != nil:
			reason = fmt.Sprintf("the relay's answer on this machine's certificate was not read (%v)", err)
		case resp.StatusCode == http.StatusUnauthorized:
			_ = resp.Body.Close()
			problems = append(problems, machinecli.Problem{Problem: "the relay no longer accepts this machine's certificate (revoked or replaced)", Fix: machinecli.RevokedFix()})
			fmt.Fprintf(stderr, "error: %s\n", problems[len(problems)-1].Problem)
			if *jsonOutput {
				writeJSON(serverHealthJSON{Healthy: true, Latency: latency.Round(time.Millisecond).String(), URL: baseURL})
			}
			return down(4)
		case resp.StatusCode != http.StatusOK:
			_ = resp.Body.Close()
			reason = fmt.Sprintf("the relay answered HTTP %d on this machine's certificate", resp.StatusCode)
		default:
			_ = resp.Body.Close()
		}
		// Fail closed: never online without a
		// completed check; the relay may have revoked this machine.
		if reason != "" {
			fmt.Fprintf(stderr, "error: unknown: %s, run nfltr status again\n", reason)
			if *jsonOutput {
				writeJSON(serverHealthJSON{Healthy: false, URL: baseURL})
			}
			return down(2)
		}
	}

	latencyStr := latency.Round(time.Millisecond).String()
	switch {
	case *jsonOutput:
		writeJSON(serverHealthJSON{Healthy: true, Latency: latencyStr, URL: baseURL})
	case *quiet:
		fmt.Fprintf(stdout, "online %s\n", latencyStr)
	default:
		fmt.Fprintf(stdout, "Server:  %s\n", baseURL)
		fmt.Fprintf(stdout, "Status:  %s\n", cliutil.Green("online"))
		fmt.Fprintf(stdout, "Latency: %s\n", latencyStr)
		fmt.Fprintf(stdout, "%s\n\n", cliutil.Dim("What is online: nfltr services"))
		machinecli.WriteIdentity(stdout, id, problems)
		writeService(stdout, id)
		writeRecovery(stdout)
	}
	return 0
}

// writeRecovery says, on the machine of an organisation's root, that its
// recovery keys are not in a safe place yet, or that the team hangs on this
// machine alone (orgcli.RecoveryReminder, AloneReminder). It
// is no problem of the machine: those end the check before the relay's word.
func writeRecovery(w io.Writer) {
	dir := filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "org")
	for _, l := range []string{orgcli.RecoveryReminder(dir), orgcli.AloneReminder(dir, time.Now())} {
		if l != "" {
			fmt.Fprintf(w, "\nReminder: %s\n", l)
		}
	}
}

// writeService says, for an enrolled machine, when nfltr is not installed
// as its service: then its certificates renew only while some nfltr
// command runs.
func writeService(w io.Writer, id *machinecli.Identity) {
	if id != nil && !agentsvc.Installed() {
		fmt.Fprintf(w, "\n%s\n", agentsvc.NotInstalled)
	}
}

// notGRPCPort is the sentence for an addr that answers, but not as a
// relay's gRPC, naming the configured relay when it is another one.
func notGRPCPort(addr string) string {
	fix := "give --server the relay's address (host:port, the one port nfltr-relay serve prints)"
	if r, ok := cliconfig.ResolveRelay(os.Getenv); ok && r.Server != "" {
		h, p := cliutil.ParseGRPCServer(r.Server)
		if a := net.JoinHostPort(h, strconv.Itoa(p)); a != addr {
			fix = fmt.Sprintf("the configured relay is %s (nfltr status --server %s)", a, a)
		}
	}
	return addr + " answers, but not as a relay (its gRPC health check is not served there): " + fix
}

// StatusCmd is the real CLI entry point; it wires real dependencies.
func StatusCmd(args []string) int {
	fs := flag.NewFlagSet("nfltr status", flag.ContinueOnError)

	server := cliutil.ServerFlag(fs,
		"relay gRPC `address` (host:port)")
	useTLS := fs.Bool("tls", cliutil.EnvOrBool("RPC_TLS", true),
		"server uses TLS")
	jsonOutput := fs.Bool("json", false,
		"output as JSON (for scripting/CI)")
	quiet := fs.Bool("quiet", false,
		"suppress info lines; print only the status summary")

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `nfltr status — check server connectivity

Usage:
  nfltr status [flags]

Prints the config file's path, then whether the relay is up and its latency, and this machine's
identity: its certificate (id, name, group, relay, expiry) or none, and
each problem with the command that fixes it (no certificate, one for
another relay, off for more than 90 days). --json has both (machine, problems). When the relay is not reachable it
diagnoses the path layer by layer (DNS, TCP, TLS, gRPC) and names the
failing one. What is online (agents, services and their instances):
nfltr services.

Exit status: 0 online, 2 not reachable (or the relay failed, or its
answer on this machine's certificate was not read), 3 --server
answers HTTP but not the relay's gRPC health check (another server), 4 the
relay no longer accepts this machine's certificate (revoked or replaced).

Flags:
`)
		fs.PrintDefaults()
	}

	if err := cliutil.ParseFlags(fs, args); err != nil {
		return 1
	}

	rebuilt := []string{"--server", *server}
	if !*useTLS {
		rebuilt = append(rebuilt, "--tls=false")
	}
	if *jsonOutput {
		rebuilt = append(rebuilt, "--json")
	}
	if *quiet {
		rebuilt = append(rebuilt, "--quiet")
	}

	if !*jsonOutput && !*quiet {
		fmt.Printf("%s %s\n", cliutil.Bold("nfltr"), cliutil.Dim(buildVersion))
		fmt.Printf("Config file: %s\n\n", cliconfig.ConfigPath()) // the former config list's first line
	}

	// The machine's certificate, when it holds one for this relay: the
	// relay's answer says whether it still accepts it.
	var rt http.RoundTripper
	if mc := machinecli.ForRelay(*server); mc != nil {
		rt = machinecli.Transport(mc, nil)
	}
	// A redirect is an answer too: the relay is up, and what it names is not asked.
	client := &http.Client{Timeout: 10 * time.Second, Transport: relayoutage.Throttled(rt),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	var stdoutBuf, stderrBuf bytes.Buffer
	grpcCheck := func(addr string, useTLS bool) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return diagnosecli.CheckRelayGRPC(ctx, addr, useTLS)
	}
	code := statusRunWithClient(rebuilt, client, grpcCheck, &stdoutBuf, &stderrBuf)

	if stdoutBuf.Len() > 0 {
		fmt.Print(stdoutBuf.String())
	}
	if stderrBuf.Len() > 0 {
		fmt.Fprint(os.Stderr, stderrBuf.String())
	}
	if code == 2 && !*jsonOutput { // 3 named the right port already
		diagnosecli.Ladder(rebuilt)
		return code
	}
	return code
}

// StatusCommandHelpDoc returns the registry help doc for "nfltr status".
func StatusCommandHelpDoc() commandHelpDoc {
	return commandHelpDoc{
		UsageLine: "nfltr status [flags]",
		Examples: []string{
			"nfltr status                              Show server health and latency",
			"nfltr status --json                       Machine-readable output",
			"nfltr status --quiet                      Summary line only",
		},
	}
}
