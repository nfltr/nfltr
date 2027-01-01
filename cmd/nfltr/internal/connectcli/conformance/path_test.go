// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestForwardSaysItsPath: an nfltr forward to an organisation service
// says each session's path, as cp's (TestCpPathDirect): its open event
// relayed, then with --direct=on a path event moving it direct while the
// connection is in use; with --direct=off it stays relayed.
func TestForwardSaysItsPath(t *testing.T) {
	r := startNF1Relay(t)
	web, cli := r.as(t, "web", "web"), r.as(t, "cli", "db")
	echoSvc := serve(t, echo)
	cmd := web.nfltr("serve", "echo", "--agent", "echo", "--e2ee", "--server", "127.0.0.1:"+fmt.Sprint(r.port), "--forward", fmt.Sprintf("127.0.0.1:%d", echoSvc.port()))
	cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr())
	p := startProc(t, "serve echo", cmd)
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "echo/echo") })

	for _, direct := range []string{"on", "off"} {
		// Again, from a new forward, if the machine stalled: a session's
		// open has 10 s.
		if err := stalltest.Try(t, func() error { return forwardSaysItsPath(t, cli, direct) }); err != nil {
			t.Error(err)
		}
	}
}

func forwardSaysItsPath(t *testing.T, cli *relay, direct string) error {
	t.Helper()
	fw := startProc(t, "forward --direct="+direct, cli.nfltr("forward", "--server", cli.httpAddr(), "--log-format", "json",
		"--direct="+direct, "--listen", "127.0.0.1:0", "web/echo"))
	fw.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, `"event":"listening"`) })
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", fw.boundPort(t, "forward")))
	if err != nil {
		return err
	}
	defer c.Close()
	// Echo traffic until a direct path event, or 10 s (off: 3 s).
	wentDirect := func() bool {
		for _, e := range fw.events("path") {
			if e.Path == "direct" || e.Path == "punched" {
				return true
			}
		}
		return false
	}
	buf := make([]byte, 1024)
	hold := 10 * time.Second
	if direct == "off" {
		hold = 3 * time.Second
	}
	for end := stalltest.NewDeadline(hold); !end.Passed() && !wentDirect(); {
		_ = stalltest.SetDeadline(c, 5*time.Second)
		if _, err := c.Write(buf); err != nil {
			return fmt.Errorf("--direct=%s write: %v\n%s", direct, err, tail(fw.output(), 20))
		}
		if _, err := io.ReadFull(c, buf); err != nil {
			return fmt.Errorf("--direct=%s read: %v\n%s", direct, err, tail(fw.output(), 20))
		}
		time.Sleep(50 * time.Millisecond) //realclock: real processes and sockets
	}
	_ = c.Close()
	for _, l := range strings.Split(fw.output(), "\n") {
		if strings.Contains(l, `"event":"open"`) || strings.Contains(l, `"event":"path"`) {
			t.Logf("forward --direct=%s: %s", direct, l)
		}
	}
	opens := fw.events("open")
	if len(opens) != 1 || opens[0].Path != "relayed" {
		return fmt.Errorf("--direct=%s: open events %+v, want one, path relayed\n%s", direct, opens, tail(fw.output(), 20))
	}
	if got, want := wentDirect(), direct == "on"; got != want {
		return fmt.Errorf("--direct=%s: a direct path event %v, want %v\n%s", direct, got, want, tail(fw.output(), 20))
	}
	return nil
}
