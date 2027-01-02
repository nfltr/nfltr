// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestAKilledStartBlocksNoLaterOne: nfltr up is killed (SIGKILL: no
// cleanup) at each step of its start, by the lines it printed and by the
// time since it began. Whatever that leaves (the agent's lock and its
// holder's name, a socket, a file half written), the next start needs no
// help and no --replace, and the last one serves.
func TestAKilledStartBlocksNoLaterOne(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startRelay(t)
	web, cli := r.as(t, "web", "web"), r.as(t, "cli", "db")
	svc := serve(t, echo)
	socks, err := os.MkdirTemp("", "k") // a socket's path is short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socks) })
	cfg := writeFile(t, t.TempDir(), "agent.yaml", fmt.Sprintf("agent: web\nstatus: \"127.0.0.1:0\"\nservices:\n  echo: { tcp: %d, e2ee: true }\nconnect:\n  back: { target: web/echo, listen: \"unix:%s\" }\n",
		svc.port(), filepath.Join(socks, "back.sock")))
	up := func(name string) *proc {
		return startProc(t, name, web.nfltr("up", "-c", cfg, "--server", "127.0.0.1:"+strconv.Itoa(r.port), "--http-addr", "https://"+r.httpAddr()))
	}
	serving := func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, "web/echo") }
	first := up("the first start")
	first.waitFor(t, 30*time.Second, serving)
	lines := strings.Count(first.output(), "\n")
	first.kill()
	for n := 1; n <= lines; n++ {
		p := up(fmt.Sprintf("the start killed at line %d", n))
		p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Count(out, "\n") >= n })
		p.kill()
	}
	for d := time.Duration(0); d < 400*time.Millisecond; d += 40 * time.Millisecond {
		p := up(fmt.Sprintf("the start killed after %s", d))
		time.Sleep(d) //realclock: a real process, killed wherever its start is by then
		if ended(p) {
			t.Fatalf("%s ended by itself:\n%s", p.name, p.output())
		}
		p.kill()
	}
	up("the last start").waitFor(t, 30*time.Second, serving)
	if out, p := cli.dialRun(t, "hello", 0, "", "web/echo"); out != "hello" {
		t.Fatalf("the last start serves %q\n%s", out, p.output())
	}
}
