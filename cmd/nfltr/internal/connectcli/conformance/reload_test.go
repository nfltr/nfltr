// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package conformance

import (
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestUpReload: nfltr up reloads its file on SIGHUP. A mapping whose entry
// is unchanged keeps its endpoint and its open session; a removed one
// closes; an added one listens; a changed one restarts. A file that does
// not load is refused with a log line and changes nothing.
func TestUpReload(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startRelay(t)
	svc := serve(t, echo)
	r.startAgent(t, "home", map[string]int{"echo": svc.port()})
	const keep = "  a: { target: home/echo, listen: \"127.0.0.1:0\" }\n"
	client := r.startClient(t, "connect:\n"+keep+"  b: { target: home/echo, listen: \"127.0.0.1:0\" }\n", "--drain", "1s")
	cfg := client.cmd.Args[slices.Index(client.cmd.Args, "-c")+1]
	aPort, bPort := client.boundPort(t, "a"), client.boundPort(t, "b")

	open := func(port int) net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(time.Minute))
		return c
	}
	ping := func(c net.Conn, msg string) error {
		if _, err := c.Write([]byte(msg)); err != nil {
			return err
		}
		got := make([]byte, len(msg))
		_, err := io.ReadFull(c, got)
		return err
	}
	heldA, heldB := open(aPort), open(bPort)
	for _, c := range []net.Conn{heldA, heldB} {
		if err := ping(c, "before"); err != nil {
			t.Fatal(err)
		}
	}
	reload := func(body string) {
		t.Helper()
		if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := client.cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
	}
	listening := func(m string) int {
		n := 0
		for _, e := range client.events("listening") {
			if e.Mapping == m {
				n++
			}
		}
		return n
	}

	// b removed, c added, a unchanged.
	reload("connect:\n" + keep + "  c: { target: home/echo, listen: \"127.0.0.1:0\" }\n")
	client.waitFor(t, 30*time.Second, func(string) bool { return listening("c") == 1 })
	if err := ping(open(client.boundPort(t, "c")), "added"); err != nil {
		t.Fatalf("the added mapping c: %v", err)
	}
	if err := ping(heldA, "across the reload"); err != nil {
		t.Fatalf("a's open session across the reload: %v\n%s", err, client.output())
	}
	if n := listening("a"); n != 1 {
		t.Fatalf("a listened %d times, want once: an unchanged mapping keeps its endpoint", n)
	}
	waitUntil(t, 15*time.Second, func() bool { return ping(heldB, "x") != nil })
	if _, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(bPort)); err == nil {
		t.Fatalf("the removed mapping b still listens on %d", bPort)
	}

	// A file that does not load: refused, nothing changes.
	reload("connect:\n  a: { target: \"no slash\" }\n")
	client.waitFor(t, 15*time.Second, func(out string) bool { return strings.Contains(out, "reload refused") })
	if err := ping(heldA, "after a refused reload"); err != nil {
		t.Fatalf("a after a refused reload: %v", err)
	}

	// approvals: is served once, at the start: a file that changes it is
	// refused too.
	reload("approvals: \"127.0.0.1:0\"\nconnect:\n" + keep + "  c: { target: home/echo, listen: \"127.0.0.1:0\" }\n")
	client.waitFor(t, 15*time.Second, func(out string) bool { return strings.Contains(out, "approvals: change only at a restart") })

	// c changed (verbose): it restarts; a is still untouched.
	reload("connect:\n" + keep + "  c: { target: home/echo, listen: \"127.0.0.1:0\", verbose: true }\n")
	client.waitFor(t, 30*time.Second, func(string) bool { return listening("c") == 2 })
	if err := ping(heldA, "after c changed"); err != nil || listening("a") != 1 {
		t.Fatalf("a after c changed: %v, listened %d times", err, listening("a"))
	}
}
