// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestNF1Anon:
// nfltr serve --address with no key serves anonymously through a
// private relay with nf1.anon.enabled: a client with --direct moves the
// bulk on a direct path (exit 0, the relay's anonymous relayed bytes under
// two legs' budget); a client without --direct exits 12 direct_required at
// once, naming both ways out; --direct off with no key is a usage error.
func TestNF1Anon(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startNF1Relay(t, "NF1_ANON_ENABLED=true", "NF1_SOURCE_BURST=100", "NF1_OPEN_BURST=100")
	grpc := "127.0.0.1:" + strconv.Itoa(r.port)
	noKey := func(c *exec.Cmd) *exec.Cmd {
		c.Env = nil
		for _, kv := range r.env("NFLTR_CONFIG=" + filepath.Join(t.TempDir(), "nfltr.json")) {
			if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
				c.Env = append(c.Env, kv)
			}
		}
		return c
	}

	off := noKey(exec.Command(r.bin, "serve", "perf", "--agent", "nfa", "--address", "--perf", "--direct", "off", "--server", grpc))
	if out, err := off.CombinedOutput(); exitCode(err) != 1 || !strings.Contains(string(out), "nfltr login") {
		t.Fatalf("--direct off with no key: exit %d, want 1 naming nfltr login\n%s", exitCode(err), out)
	}

	serve := noKey(exec.Command(r.bin, "serve", "perf", "--agent", "nfa", "--address", "--perf", "--server", grpc))
	serve.Env = append(serve.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr())
	p := startProc(t, "serve", serve)
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "nfa/perf") && strings.Contains(out, "SERVICE") })
	addr := printedAddress(p.output())
	if addr == "" {
		t.Fatalf("no address printed\n%s", p.output())
	}
	run := func(args ...string) (int, string) {
		t.Helper()
		pp, code := finished(t, 90*time.Second, func() *proc {
			return startProc(t, args[1], noKey(exec.Command(r.bin, viaFile(t, append(args, addr))...)))
		})
		return code, pp.output()
	}

	code, out := run("perf", "--server", r.httpAddr(), "--json", "--time", "2s", "--direct")
	var rep perfReport
	for l := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(l, `{"target"`) {
			_ = json.Unmarshal([]byte(l), &rep)
		}
	}
	if code != 0 || rep.Path != "direct" || rep.Bulk != "ok" || rep.Bytes <= 0 {
		t.Fatalf("anonymous perf --direct: exit %d, report %+v, want direct\n%s", code, rep, out)
	}
	if relayed := anonRelayedBytes(t, r); relayed > 2*128<<10 {
		t.Errorf("relay carried %d bytes of the anonymous session, over two legs' budget (the bulk was %d direct)", relayed, rep.Bytes)
	}

	start := stalltest.Start(t)
	code, out = run("pipe", "--server", r.httpAddr(), "--direct=off") // direct is the default
	if code != 12 || !strings.Contains(out, `"code":"direct_required"`) || !strings.Contains(out, "--direct") || !strings.Contains(out, "nfltr login") {
		t.Fatalf("anonymous pipe with --direct=off: exit %d, want 12 direct_required naming --direct and nfltr login\n%s", code, out)
	}
	if d := start.Ran(); d > 30*time.Second {
		t.Errorf("exit 12 took %s, want at once (no direct path asked for)", d)
	}
}

// anonRelayedBytes is the relay's nf1_anon_relayed_bytes_total (relay-core
// metrics_nf1anon.go): every byte its anonymous sessions' relayed legs
// carried.
func anonRelayedBytes(t *testing.T, r *relay) int64 {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir, "relay", "ports.json"))
	var ports map[string]string
	if err != nil || json.Unmarshal(b, &ports) != nil || ports["metrics.port"] == "" {
		t.Fatalf("relay metrics port: %s %v", b, err)
	}
	for l := range strings.SplitSeq(getText(t, "http://127.0.0.1:"+ports["metrics.port"]+"/metrics"), "\n") {
		if name, v, ok := strings.Cut(l, " "); ok && strings.HasSuffix(name, "nf1_anon_relayed_bytes_total") {
			var f float64
			if _, err := fmt.Sscan(v, &f); err == nil {
				return int64(f)
			}
		}
	}
	t.Fatal("relay /metrics lacks nf1_anon_relayed_bytes_total")
	return 0
}
