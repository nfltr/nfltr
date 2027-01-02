// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package diagnosecli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"net"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/relay/client/grpcclient"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// diagnoseTestResult holds the result of a single diagnostic test.
type diagnoseTestResult struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // "ok" or "fail"
	Detail  string `json:"detail,omitempty"`
	Latency string `json:"latency,omitempty"`
}

// diagnoseProbeSet groups the three injectable probe functions for DNS, TLS, and gRPC.
// Production code wires real network calls; tests inject fakes via diagnoseRunWithProbes.
type diagnoseProbeSet struct {
	dns  func(host string) ([]string, error)
	tls  func(addr string) error
	grpc func(addr string) error
}

// diagnoseRunWithProbes is the testable core that runs DNS→TLS→gRPC probes.
// It writes progress to stdout and error detail to stderr.
// Returns exit code: 0 = all OK, 2 = any stage failed.
func diagnoseRunWithProbes(args []string, probes diagnoseProbeSet, stdout, stderr *bytes.Buffer) int {
	fs := flag.NewFlagSet("nfltr status", flag.ContinueOnError)
	fs.SetOutput(stderr)

	server := fs.String("server", cliconfig.DefaultRelay(), "relay gRPC address (host:port)")
	fs.Lookup("server").DefValue = cliconfig.DefaultServer // the help names the hosted relay, also in a test
	useTLS := fs.Bool("tls", true, "server uses TLS")
	jsonOutput := fs.Bool("json", false, "output as JSON (for scripting/CI)")
	quiet := fs.Bool("quiet", false, "suppress progress output; only error or final OK")

	if err := cliutil.ParseFlags(fs, args); err != nil {
		return 2
	}

	host, port := cliutil.ParseGRPCServer(*server)
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	type stageResult struct {
		name   string
		status string // "ok" | "fail"
		detail string
	}

	var stages []stageResult
	allOK := true

	reportStage := func(name, status, detail string) {
		stages = append(stages, stageResult{name, status, detail})
		if status != "ok" {
			allOK = false
		}
		if !*jsonOutput && !*quiet {
			if status == "ok" {
				fmt.Fprintf(stdout, "  %s  %-36s%s\n", cliutil.Green("✓"), name, cliutil.Dim(detail))
			} else {
				fmt.Fprintf(stdout, "  %s  %-36s%s\n", cliutil.Red("✗"), name, cliutil.Red(detail))
			}
		}
	}

	// ── Stage 1: DNS ──────────────────────────────────────────────────────────
	addrs, err := probes.dns(host)
	if err != nil {
		reportStage("dns", "fail", err.Error())
		fmt.Fprintf(stderr, "dns: %s\n", err.Error())
		if *jsonOutput {
			enc := json.NewEncoder(stdout)
			_ = enc.Encode(map[string]any{
				"dns": "fail", "tls": "skip", "grpc": "skip", "all_ok": false,
			})
		}
		return 2
	}
	reportStage("dns", "ok", strings.Join(addrs, ", "))

	// ── Stage 2: TLS ──────────────────────────────────────────────────────────
	if *useTLS {
		if err := probes.tls(addr); err != nil {
			reportStage("tls", "fail", err.Error())
			fmt.Fprintf(stderr, "tls: %s\n", err.Error())
			if *jsonOutput {
				enc := json.NewEncoder(stdout)
				_ = enc.Encode(map[string]any{
					"dns": "ok", "tls": "fail", "grpc": "skip", "all_ok": false,
				})
			}
			return 2
		}
		reportStage("tls", "ok", "handshake succeeded")
	} else {
		reportStage("tls", "ok", "skipped (--tls=false)")
	}

	// ── Stage 3: gRPC ─────────────────────────────────────────────────────────
	var grpcOpts []grpc.DialOption
	if *useTLS {
		grpcOpts = append(grpcOpts, grpc.WithTransportCredentials(credentials.NewTLS(relayTLS())))
	} else {
		grpcOpts = append(grpcOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	// For the injectable path we use the probes.grpc function.
	if err := probes.grpc(addr); err != nil {
		reportStage("grpc", "fail", err.Error())
		fmt.Fprintf(stderr, "grpc: %s\n", err.Error())
		if *jsonOutput {
			enc := json.NewEncoder(stdout)
			_ = enc.Encode(map[string]any{
				"dns": "ok", "tls": "ok", "grpc": "fail", "all_ok": false,
			})
		}
		return 2
	}
	reportStage("grpc", "ok", addr)

	// ── Output ────────────────────────────────────────────────────────────────
	if *jsonOutput {
		out := map[string]any{
			"dns":    "ok",
			"tls":    "ok",
			"grpc":   "ok",
			"all_ok": allOK,
		}
		enc := json.NewEncoder(stdout)
		_ = enc.Encode(out)
	} else if !*quiet {
		fmt.Fprintf(stdout, "\n%s\n", cliutil.Bold("3/3 stages passed"))
		fmt.Fprintln(stdout, cliutil.Green("All connectivity tests passed."))
	}

	_ = grpcOpts // used only by production path below
	return 0
}

// Ladder is nfltr status's diagnosis when the relay is not reachable: DNS,
// TCP, TLS and gRPC in turn, naming the failing layer (args: --server,
// --tls, --json, --quiet).
func Ladder(args []string) int {
	fs := flag.NewFlagSet("nfltr status", flag.ContinueOnError)

	server := cliutil.ServerFlag(fs,
		"relay gRPC `address` (host:port)")
	useTLS := fs.Bool("tls", cliutil.EnvOrBool("RPC_TLS", true),
		"server uses TLS")
	jsonOutput := fs.Bool("json", false,
		"output as JSON (for scripting/CI)")
	quiet := fs.Bool("quiet", false,
		"suppress progress output; print only a failure summary to stderr")

	if err := cliutil.ParseFlags(fs, args); err != nil {
		return 1
	}

	if !*jsonOutput && !*quiet {
		fmt.Printf("\n%s\n\n", cliutil.Bold("Diagnosis"))
	}

	host, port := cliutil.ParseGRPCServer(*server)
	grpcAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	passed := 0
	total := 0
	var results []diagnoseTestResult
	var firstFailedStep string

	reportTest := func(name, status, detail, latency string) {
		results = append(results, diagnoseTestResult{
			Name:    name,
			Status:  status,
			Detail:  detail,
			Latency: latency,
		})
		if status != "ok" && firstFailedStep == "" {
			firstFailedStep = name
		}
		if !*jsonOutput && !*quiet {
			if status == "ok" {
				fmt.Printf("  %s  %-36s%s\n", cliutil.Green("✓"), name, cliutil.Dim(detail))
			} else {
				fmt.Printf("  %s  %-36s%s\n", cliutil.Red("✗"), name, cliutil.Red(detail))
			}
		}
	}

	// ── Keepalive: the effective liveness (NFLTR_KEEPALIVE) ──
	total++
	if l, err := cliutil.Liveness(os.Getenv(cliutil.KeepaliveEnv)); err != nil {
		reportTest("Keepalive ("+cliutil.KeepaliveEnv+")", "fail", err.Error(), "")
	} else {
		reportTest("Keepalive ("+cliutil.KeepaliveEnv+")", "ok", cliutil.DescribeLiveness(l), "")
		passed++
	}

	// ── Stage 1: DNS resolution ──
	total++
	addrs, err := net.LookupHost(host)
	if err != nil {
		reportTest("DNS resolution ("+host+")", "fail", err.Error(), "")
	} else {
		reportTest("DNS resolution ("+host+")", "ok", strings.Join(addrs, ", "), "")
		passed++
	}

	// ── Stage 2: TLS handshake ──
	if *useTLS {
		total++
		start := time.Now()
		tlsConn, err := tls.DialWithDialer(
			&net.Dialer{Timeout: 10 * time.Second},
			"tcp", grpcAddr,
			relayTLS(),
		)
		tlsLatency := time.Since(start)
		if err != nil {
			reportTest("TLS handshake ("+grpcAddr+")", "fail", err.Error(), "")
		} else {
			state := tlsConn.ConnectionState()
			tlsConn.Close() //nolint:errcheck
			detail := fmt.Sprintf("%s (TLS %s)", tlsLatency.Round(time.Millisecond), tlsVersionName(state.Version))
			reportTest("TLS handshake ("+grpcAddr+")", "ok", detail, tlsLatency.Round(time.Millisecond).String())
			passed++
		}
	}

	// ── Stage 3: gRPC dial ──
	total++
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var grpcOpts []grpc.DialOption
	if *useTLS {
		grpcOpts = append(grpcOpts, grpc.WithTransportCredentials(credentials.NewTLS(relayTLS())))
	} else {
		grpcOpts = append(grpcOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}

	grpcOpts = append(grpcOpts, grpcclient.ClientIdentity()...) // the Hello and the client generation
	// Connect now: a lazily created channel passed with nothing listening.
	grpcOpts = append(grpcOpts, grpc.WithBlock(), grpc.FailOnNonTempDialError(true), grpc.WithReturnConnectionError()) //nolint:staticcheck // SA1019: the ladder must see the dial's own error
	start := time.Now()
	grpcConn, err := grpc.DialContext(ctx, grpcAddr, grpcOpts...) //nolint:staticcheck // SA1019: grpc.NewClient has different semantics
	grpcLatency := time.Since(start)
	if err == nil {
		// A TLS h2 dial also connects to another HTTPS server: only the
		// relay's gRPC answers the health check
		// (TestCheckRelayGRPCTellsTheHTTPSPort).
		err = checkHealth(ctx, grpcConn)
		grpcConn.Close() //nolint:errcheck
	}
	if err != nil {
		reportTest("gRPC channel ("+grpcAddr+")", "fail", err.Error(), "")
	} else {
		reportTest("gRPC channel ("+grpcAddr+")", "ok", grpcLatency.Round(time.Millisecond).String(), grpcLatency.Round(time.Millisecond).String())
		passed++
	}

	// ── Summary ──
	if *jsonOutput && !*quiet {
		out := struct {
			Version string               `json:"version"`
			Server  string               `json:"server"`
			Passed  int                  `json:"passed"`
			Total   int                  `json:"total"`
			AllOK   bool                 `json:"all_ok"`
			DNS     string               `json:"dns"`
			TLS     string               `json:"tls"`
			GRPC    string               `json:"grpc"`
			Tests   []diagnoseTestResult `json:"tests"`
		}{
			Version: buildVersion,
			Server:  *server,
			Passed:  passed,
			Total:   total,
			AllOK:   passed == total,
			Tests:   results,
		}
		// Set simple status fields
		for _, r := range results {
			n := strings.ToLower(r.Name)
			switch {
			case strings.HasPrefix(n, "dns"):
				out.DNS = r.Status
			case strings.HasPrefix(n, "tls"):
				out.TLS = r.Status
			case strings.HasPrefix(n, "grpc"):
				out.GRPC = r.Status
			}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	} else if !*quiet {
		fmt.Printf("\n%s\n", cliutil.Bold(fmt.Sprintf("%d/%d tests passed", passed, total)))
		if passed == total {
			fmt.Println(cliutil.Green("All connectivity tests passed."))
		} else {
			fmt.Println(cliutil.Yellow(fmt.Sprintf("Some tests failed: the first ✗ names the layer. Connection refused: the relay is not running at %s or the port is wrong (nfltr status shows the saved relay; nfltr login --relay changes it).", grpcAddr)))
		}
	}

	if passed == total {
		return 0
	}
	if *quiet {
		fmt.Fprintln(os.Stderr, formatDiagnoseProgress(firstFailedStep, false, true))
	}
	return 2
}

func formatDiagnoseProgress(step string, ok bool, quiet bool) string {
	if quiet {
		if ok {
			return ""
		}
		return fmt.Sprintf("%s failed", step)
	}
	if ok {
		return fmt.Sprintf("  %s  %s", cliutil.Green("✓"), step)
	}
	return fmt.Sprintf("  %s  %s", cliutil.Red("✗"), step)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// relayTLS is the TLS configuration of the ladder's checks: the system
// roots plus the relay's pinned certificate (nfltr login --relay
// --cert-sha256), which a self-signed relay of your own needs. It offers
// the agent side's ALPN: the relay's one port hands a connection without
// it to its HTTP server, where the gRPC health check gets 401.
func relayTLS() *tls.Config {
	return relaytrust.WithPin(&tls.Config{MinVersion: tls.VersionTLS12, NextProtos: dataplane.AgentNextProtos()}, os.Getenv(relaytrust.PinEnv))
}
