// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// TestOrgPipeSignalExitsPromptly: a pipe on an organisation (end to
// end encrypted) session whose far direction is still open exits within
// a second or two of SIGINT, as a plain one does (measured 30 s): a user's interrupt ends the session, it never
// waits for the peer.
func TestOrgPipeSignalExitsPromptly(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startRelay(t)
	now := time.Now()
	o := orgmachinetest.New(t, now)
	o.Allow(t, now, orgid.Rule{Who: "group:db", Where: "machine:web", Service: "pg"}) // the root's rule: cli may use web/pg
	base := t.TempDir()
	envs := map[string][]string{}
	for m, g := range map[string]string{"web": "web", "cli": "db"} {
		o.Enrol(t, orgmachine.Dir(filepath.Join(base, m)), m, now, g)
		envs[m] = r.enrol(t, filepath.Join(base, m, "config.yaml"), m, "admin")
	}
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	// The service reads to the client's end and never ends its own direction.
	svc := serve(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c); <-hold })
	cfg := writeFile(t, t.TempDir(), "agent.yaml",
		fmt.Sprintf("agent: web\nservices:\n  pg: { tcp: %d, e2ee: true }\n", svc.port()))
	up := r.nfltr("up", "-c", cfg, "--server", "127.0.0.1:"+strconv.Itoa(r.port), "--http-addr", "https://"+r.httpAddr())
	up.Env = append(up.Env, envs["web"]...)
	agent := startProc(t, "agent web", up)
	agent.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, "web/") })

	t.Run("pipe at SIGINT", func(t *testing.T) {
		cmd := r.dial("web/pg")
		cmd.Env, cmd.Stdin = append(cmd.Env, envs["cli"]...), strings.NewReader("hello")
		p := startProc(t, "dial cli", cmd)
		p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, `"event":"open"`) })
		time.Sleep(500 * time.Millisecond) // stdin's end sent: only the far direction is open
		start := stalltest.Start(t)
		if err := p.cmd.Process.Signal(syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
		code := p.exitCode(t, 60*time.Second)
		if took := start.Ran(); took > 3*time.Second || code != 0 {
			t.Fatalf("pipe exited %d %s after SIGINT, want 0 within 3 s\n%s", code, took.Round(10*time.Millisecond), p.output())
		}
		if c := p.events("close"); len(c) != 1 || c[0].Reason != "signal" {
			t.Errorf("close events %v, want one with reason signal\n%s", c, p.output())
		}
	})

	// nfltr up's connect: mapping resets the sessions still open at its
	// drain deadline (5 s by default), never waiting for their peers.
	t.Run("connect mapping at SIGTERM", func(t *testing.T) {
		ccfg := writeFile(t, t.TempDir(), "client.yaml", "connect:\n  pg: { target: web/pg, listen: \"127.0.0.1:0\" }\n")
		cmd := r.nfltr("up", "-c", ccfg, "--http-addr", "https://"+r.httpAddr(), "--log-format", "json")
		cmd.Env = append(cmd.Env, envs["cli"]...)
		client := startProc(t, "client cli", cmd)
		client.waitFor(t, 30*time.Second, func(string) bool { return len(client.events("listening")) >= 1 })
		held, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(client.boundPort(t, "pg")))
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()                   //nolint:errcheck
		_, _ = held.Write([]byte("x"))       // an open session
		_ = held.(*net.TCPConn).CloseWrite() // only the far direction stays open
		client.waitFor(t, 30*time.Second, func(string) bool { return len(client.events("open")) >= 1 })
		start := stalltest.Start(t)
		_ = client.cmd.Process.Signal(syscall.SIGTERM)
		code := client.exitCode(t, 60*time.Second)
		if took := start.Ran(); took > 10*time.Second || code != 0 {
			t.Fatalf("nfltr up exited %d %s after SIGTERM, want 0 within the 5 s drain + 5 s\n%s", code, took.Round(10*time.Millisecond), client.output())
		}
	})
}
