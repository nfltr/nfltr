// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestAgentRestartEndsOpenSessions: the nfltr of a serving machine is
// killed, or stopped as a service manager does, and started again while an
// nfltr forward, pipe and ssh each hold an open session to it, its agent
// link over TCP and over QUIC. A session on a direct path (--direct=on) asks
// the machine again once it finds the path dead (some 4 s); the machine says
// that it holds no such session, and each command ends at once with that
// reason and what to do, not silent until the client's own bound of 30 s. A
// session with no direct paths ends with the relay's connection to the
// machine. The forward keeps listening, and its next connection works.
func TestAgentRestartEndsOpenSessions(t *testing.T) {
	t.Parallel() // its own relays, agents and ports
	key := filepath.Join(t.TempDir(), "id_ed25519")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil { // #nosec G204 -- the test's own path
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub") // #nosec G304 -- the test's own path
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		transport, direct string
		stop              syscall.Signal
	}{
		{"tcp", "on", syscall.SIGKILL},
		{"tcp", "on", syscall.SIGTERM},
		{"tcp", "off", syscall.SIGKILL},
		{"quic", "on", syscall.SIGKILL},
		{"quic", "off", syscall.SIGKILL},
	} {
		t.Run(fmt.Sprintf("%s direct=%s %s", tc.transport, tc.direct, tc.stop), func(t *testing.T) {
			t.Parallel()
			agentRestart(t, tc.transport, tc.direct, tc.stop, key, string(pub))
		})
	}
}

func agentRestart(t *testing.T, transport, direct string, stop syscall.Signal, key, pub string) {
	var env []string
	if transport == "quic" {
		env = []string{"AGENT_LINK_QUIC_LISTEN=127.0.0.1:0"} // apart from the relay's own port, whose UDP carries clients
	}
	r := startRelay(t, env...)
	web, box, cli := r.as(t, "web", "web"), r.as(t, "box", "web"), r.as(t, "cli", "db")
	svc := serve(t, echo)
	keys := writeFile(t, t.TempDir(), "authorized_keys", pub)
	server := "127.0.0.1:" + strconv.Itoa(r.port)
	cfg := writeFile(t, t.TempDir(), "agent.yaml",
		fmt.Sprintf("agent: web\ntransport: %s\nservices:\n  echo: { tcp: %d, e2ee: true }\n", transport, svc.port()))
	serving := func() (echoAgent, sshAgent *proc) { // nfltr serve has no --transport: nfltr ssh's agent is on its default
		start := func(m *relay, args ...string) *proc {
			cmd := m.nfltr(append(args, "--server", server)...)
			cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), "NFLTR_SHELL=/bin/sh", "LOG_LEVEL=info")
			return startProc(t, "nfltr "+args[0], cmd)
		}
		echoAgent, sshAgent = start(web, "up", "-c", cfg, "--http-addr", "https://"+r.httpAddr()), start(box, "serve", "ssh", "--ssh", "--authorized-keys", keys)
		echoAgent.waitFor(t, 30*time.Second, func(out string) bool {
			return strings.Contains(out, "web/echo") && strings.Contains(out, "agent link connected") && strings.Contains(out, "transport="+transport)
		})
		sshAgent.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "box/ssh") })
		return echoAgent, sshAgent
	}
	echoAgent, sshAgent := serving()

	fw := startProc(t, "forward", cli.nfltr("forward", "--server", r.httpAddr(), "--log-format", "json", "--direct="+direct, "--listen", "127.0.0.1:0", "web/echo"))
	fw.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, `"event":"listening"`) })
	connect := func() net.Conn {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", fw.boundPort(t, "forward")))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatalf("forward write: %v\n%s", err, fw.output())
		}
		if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
			t.Fatalf("forward read: %v\n%s", err, fw.output())
		}
		return c
	}
	held := connect()

	// Input held open: only the restart ends these.
	hold := func(name string, cmd *exec.Cmd) *proc {
		in, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = w.Close() })
		cmd.Stdin = in
		p := startProc(t, name, cmd)
		_ = in.Close()
		return p
	}
	pipe := hold("pipe", cli.dial("--direct="+direct, "web/echo"))
	ssh := hold("ssh", cli.nfltr("ssh", "--server", r.httpAddr(), "--direct="+direct, "t@box/ssh", "--",
		"-F", "/dev/null", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "echo in; sleep 300"))
	ssh.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "in\n") })
	for _, p := range []*proc{fw, pipe, ssh} {
		p.waitFor(t, 60*time.Second, func(string) bool {
			moved := false
			for _, e := range p.events("path") {
				moved = moved || e.Path == "direct" || e.Path == "punched"
			}
			return len(p.events("open")) > 0 && (moved || direct == "off")
		})
	}

	for _, p := range []*proc{echoAgent, sshAgent} {
		if err := p.cmd.Process.Signal(stop); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []*proc{echoAgent, sshAgent} {
		_ = p.exitCode(t, 30*time.Second)
	}
	serving()
	back := stalltest.Start(t)
	const bound = 20 * time.Second // below the client's own 30 s; the relay finds a killed QUIC link dead after some 10 s
	_ = stalltest.SetReadDeadline(held, bound)
	if _, err := held.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Errorf("the forward's connection %s after the machine was back: %v, want it ended", bound, err)
	}
	t.Logf("forward's connection ended %s after the machine was back", back.Ran().Round(time.Millisecond))
	for _, p := range []*proc{pipe, ssh} {
		if code := p.exitCode(t, back.Left(bound)); code == 0 {
			t.Errorf("%s exited 0\n%s", p.name, p.output())
		}
		t.Logf("%s ended %s after the machine was back", p.name, back.Ran().Round(time.Millisecond))
	}
	for _, p := range []*proc{fw, pipe, ssh} {
		waitUntil(t, 5*time.Second, func() bool { return len(p.events("error")) > 0 || ended(p) })
		errs := p.events("error")
		if len(errs) != 1 || errs[0].Code != "reset" || direct == "on" && !strings.Contains(errs[0].Message, "open it again") {
			t.Errorf("%s says %v, want one reset, on a direct path one that names the next step\n%s", p.name, errs, p.output())
			continue
		}
		if direct == "on" && stop == syscall.SIGKILL && errs[0].Reason != "holder_gone" { // stopped, the machine ends its sessions itself
			t.Errorf("%s: reason %q, want holder_gone", p.name, errs[0].Reason)
		}
		t.Logf("%s: %s %q", p.name, errs[0].Reason, errs[0].Message)
	}
	_ = connect() // the same forward, the machine back
}
