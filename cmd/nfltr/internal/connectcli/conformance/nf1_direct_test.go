// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestNF1Direct:
// nfltr serve --address --perf --direct and an anonymous nfltr
// perf nf1... through a private relay: --direct moves the bulk off the
// relay onto a direct path, --relayed and --direct=off stay relayed (a
// client takes direct paths unless it says off).
func TestNF1Direct(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startNF1Relay(t, "NF1_SOURCE_BURST=100", "NF1_OPEN_BURST=100")
	cmd := r.nfltr("serve", "perf", "--agent", "nfd", "--address", "--perf", "--direct", "on",
		"--server", "127.0.0.1:"+strconv.Itoa(r.port))
	cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), r.own(t, filepath.Join(t.TempDir(), "nfltr.json")))
	p := startProc(t, "serve", cmd)
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "nfd/perf") && strings.Contains(out, "SERVICE") })
	addr := printedAddress(p.output())
	if addr == "" {
		t.Fatalf("no address printed\n%s", p.output())
	}
	perf := func(args ...string) (int, perfReport, string) {
		t.Helper()
		pp, code := finished(t, 60*time.Second, func() *proc {
			c := exec.Command(r.bin, viaFile(t, append([]string{"perf", "--server", r.httpAddr(), "--json", addr}, args...))...)
			for _, kv := range r.env("NFLTR_CONFIG=" + filepath.Join(t.TempDir(), "none.json")) {
				if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
					c.Env = append(c.Env, kv)
				}
			}
			return startProc(t, "perf", c)
		})
		var rep perfReport
		out := pp.output()
		for l := range strings.SplitSeq(out, "\n") {
			if strings.HasPrefix(l, `{"target"`) {
				if err := json.Unmarshal([]byte(l), &rep); err != nil {
					t.Fatalf("perf report %q: %v", l, err)
				}
			}
		}
		return code, rep, out
	}
	code, rep, out := perf("--time", "2s", "--direct", "--parallel", "2")
	if code != 0 || !rep.E2EE || rep.Bulk != "ok" || rep.Bytes <= 0 {
		t.Fatalf("direct perf: exit %d, report %+v\n%s", code, rep, out)
	}
	if rep.Path != "direct" || rep.RelayBytes >= rep.BytesTotal/10 {
		t.Errorf("direct perf: path %s, relay bytes %d of %d, want direct with the bulk off the relay\n%s", rep.Path, rep.RelayBytes, rep.BytesTotal, out)
	}
	if strings.Contains(out, addr) {
		t.Error("perf's output shows the address")
	}
	for _, args := range [][]string{{"--relayed"}, {"--direct=off"}} {
		code, rep, out = perf(append(args, "--time", "1s")...)
		if code != 0 || rep.Path != "relayed" || rep.Bulk != "ok" {
			t.Errorf("perf %q: exit %d, report %+v, want relayed\n%s", args, code, rep, out)
		}
	}
}

// TestNF1DirectRelayRestart (NAT lab nf1-fault-relay-restart-
// direct): an anonymous pipe nf1... --direct whose session went direct
// survives a relay restart: every byte echoed and exit 0. The session's
// first relayed stream dies with the relay; that is not the session's cut
// (a client that read it as one exited 6 with every byte in, "ended
// without the agent's close_notify").
func TestNF1DirectRelayRestart(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startNF1Relay(t, "NF1_SOURCE_BURST=100", "NF1_OPEN_BURST=100")
	svc := serve(t, echo)
	cmd := r.nfltr("serve", "blob", "--agent", "nfd", "--address", "--direct", "on",
		"--forward", "127.0.0.1:"+strconv.Itoa(svc.port()), "--server", "127.0.0.1:"+strconv.Itoa(r.port))
	cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), r.own(t, filepath.Join(t.TempDir(), "nfltr.json")))
	p := startProc(t, "serve", cmd)
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "nfd/blob") && strings.Contains(out, "SERVICE") })
	addr := printedAddress(p.output())
	if addr == "" {
		t.Fatalf("no address printed\n%s", p.output())
	}
	c := exec.Command(r.bin, viaFile(t, []string{"pipe", "--server", r.httpAddr(), addr, "--direct"})...)
	for _, kv := range r.env("NFLTR_CONFIG=" + filepath.Join(t.TempDir(), "none.json")) {
		if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
			c.Env = append(c.Env, kv)
		}
	}
	stdin, _ := c.StdinPipe()
	defer stdin.Close() //nolint:errcheck
	// Not c.StdoutPipe: startProc's Wait closes that reader once the pipe
	// exits, which it does at the half close, maybe before io.ReadAll below
	// saw the EOF ("read |0: file already closed", runner d0cf886be).
	stdout, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close() //nolint:errcheck
	c.Stdout = w
	pp := startProc(t, "pipe", c)
	_ = w.Close() // the pipe holds its own copy: EOF once it exits
	roundTrip := func(s string) {
		t.Helper()
		_, _ = stdin.Write([]byte(s))
		b := make([]byte, len(s))
		if _, err := io.ReadFull(stdout, b); err != nil || string(b) != s {
			t.Fatalf("echo %q: %q, %v\n%s", s, b, err, pp.output())
		}
	}
	roundTrip("before")
	pp.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, `"path":"direct"`) })
	// SIGTERM, as a deploy (and the NAT lab's docker restart) stops it: the
	// relay drains, so the session's relayed stream ends with an EOF.
	_ = r.proc.cmd.Process.Signal(syscall.SIGTERM)
	r.proc.exitCode(t, 2*relayDrainWindow)
	r.start(t)
	roundTrip("after the relay restart")
	_ = stdin.Close()
	if rest, err := io.ReadAll(stdout); err != nil || len(rest) != 0 {
		t.Fatalf("after the half close: %q, %v", rest, err)
	}
	if code := pp.exitCode(t, 30*time.Second); code != 0 {
		t.Fatalf("pipe: exit %d, want 0 (the session ended cleanly on its direct path)\n%s", code, pp.output())
	}
	if paths := pp.events("path"); len(paths) != 1 {
		t.Errorf("path events %v, want the one move to direct", paths)
	}
	// Framed for direct paths, the far end's acknowledgement of the
	// session's end is inside its TLS: the one pipe that says delivered.
	if c := pp.events("close"); len(c) != 1 || c[0].Message != "delivered, confirmed by the far end" {
		t.Errorf("close events %v (message %q), want one saying delivered, confirmed by the far end\n%s", c, func() string {
			if len(c) == 1 {
				return c[0].Message
			}
			return ""
		}(), pp.output())
	}
}
