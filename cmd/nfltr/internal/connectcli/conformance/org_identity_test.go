// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// TestOrgIdentityHTTP is identity to the app end to end
// (the public organisations guide "Who called"): web serves crm in organisation mode
// with identity: http, cli (group db) sends a request carrying made-up
// identity headers, and the app gets cli's name and groups from its
// certificate, none of cli's own.
func TestOrgIdentityHTTP(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startRelay(t)
	now := time.Now()
	o := orgmachinetest.New(t, now)
	// The root's rule: group db (cli) may use web's crm.
	o.Allow(t, now, orgid.Rule{Who: "group:db", Where: "machine:web", Service: "crm"})
	base := t.TempDir()
	envs := map[string][]string{}
	for m, g := range map[string]string{"web": "web", "cli": "db"} {
		o.Enrol(t, orgmachine.Dir(filepath.Join(base, m)), m, now, g)
		envs[m] = r.enrol(t, filepath.Join(base, m, "config.yaml"), m, "admin")
	}
	app := serve(t, func(c net.Conn) {
		defer c.Close() //nolint:errcheck
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		body := strings.Join([]string{req.Header.Get("Nfltr-Machine"), req.Header.Get("Nfltr-Groups"), req.Header.Get("Nfltr-Service"),
			req.Header.Get("X-Nfltr-Caller"), req.Header.Get("Nfltr_person")}, "|")
		_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	})
	cfg := writeFile(t, t.TempDir(), "agent.yaml",
		fmt.Sprintf("agent: web\nservices:\n  crm: { tcp: %d, e2ee: true, identity: http }\n", app.port()))
	up := r.nfltr("up", "-c", cfg, "--server", "127.0.0.1:"+strconv.Itoa(r.port), "--http-addr", "https://"+r.httpAddr())
	up.Env = append(up.Env, envs["web"]...)
	agent := startProc(t, "agent web", up)
	agent.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, "web/") })

	var out bytes.Buffer
	p, code := finished(t, 30*time.Second, func() *proc {
		cmd := r.dial("web/crm")
		cmd.Env = append(cmd.Env, envs["cli"]...)
		cmd.Stdin = strings.NewReader("GET / HTTP/1.1\r\nHost: crm\r\nNfltr-Machine: eve\r\nNfltr-Groups: ops\r\nX-Nfltr-Caller: eve\r\nNfltr_Person: eve@example.com\r\nConnection: close\r\n\r\n")
		out.Reset()
		cmd.Stdout = &out
		return startProc(t, "dial cli", cmd)
	})
	if code != 0 {
		t.Fatalf("dial: exit %d\n%s", code, p.output())
	}
	resp, err := http.ReadResponse(bufio.NewReader(&out), nil)
	if err != nil {
		t.Fatalf("response %q: %v", out.String(), err)
	}
	got, _ := io.ReadAll(resp.Body)
	if want := "cli|db|crm||"; string(got) != want {
		t.Errorf("the app got %q, want %q (machine|groups|service|X-Nfltr-Caller|Nfltr_Person)", got, want)
	}
}
