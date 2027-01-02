// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// TestOrgMode is organisation enrolment end to end: machines web, cli and eve enrolled
// by one organisation, web serving pg in organisation mode to group db.
// cli (db) dials web/pg by name, organisation mode by default on an
// enrolled machine; eve (ci) is refused as e2ee_client_refused (exit 10);
// cli's dial --plain is refused (no downgrade); and cli's open session is
// cut once web takes the CRL that revokes it.
func TestOrgMode(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startRelay(t)
	now := time.Now()
	o := orgmachinetest.New(t, now)
	o.Allow(t, now, orgid.Rule{Who: "group:db", Where: "machine:web", Service: "pg"}) // the root's rule: cli may use web/pg
	base := t.TempDir()
	envs := map[string][]string{} // each machine a relay machine of its own (by code), named as the machine
	conf := func(m string) []string { return envs[m] }
	for m, g := range map[string]string{"web": "web", "cli": "db", "eve": "ci"} {
		o.Enrol(t, orgmachine.Dir(filepath.Join(base, m)), m, now, g)
		envs[m] = r.enrol(t, filepath.Join(base, m, "config.yaml"), m, "admin")
	}
	svc := serve(t, echo)
	cfg := writeFile(t, t.TempDir(), "agent.yaml",
		fmt.Sprintf("agent: web\nservices:\n  pg: { tcp: %d, e2ee: true }\n", svc.port()))
	up := r.nfltr("up", "-c", cfg, "--server", "127.0.0.1:"+strconv.Itoa(r.port), "--http-addr", "https://"+r.httpAddr())
	up.Env = append(up.Env, conf("web")...)
	agent := startProc(t, "agent web", up)
	agent.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, "web/") })

	dial := func(m string, in io.Reader, args ...string) (*proc, *bytes.Buffer) {
		cmd := r.dial(append([]string{"web/pg"}, args...)...)
		cmd.Env = append(cmd.Env, conf(m)...)
		cmd.Stdin = in
		var out bytes.Buffer
		cmd.Stdout = &out
		return startProc(t, "dial "+m, cmd), &out
	}

	// Each again if the machine stalled: a session's open has 10 s.
	step(t, func() error {
		if p, out := dial("cli", strings.NewReader("hello")); p.exitCode(t, 30*time.Second) != 0 || out.String() != "hello" {
			return fmt.Errorf("cli: exit %d, read %q\n%s", p.exitCode(t, time.Second), out.String(), p.output())
		}
		return nil
	})
	step(t, func() error {
		p, out := dial("eve", strings.NewReader("hello"))
		if p.exitCode(t, 30*time.Second) != 10 || out.Len() != 0 || len(p.events("error")) != 1 || p.events("error")[0].Code != "e2ee_client_refused" {
			return fmt.Errorf("eve (group ci): read %q, want exit 10 e2ee_client_refused\n%s", out.String(), p.output())
		}
		if m := p.events("error")[0].Message; !strings.Contains(m, ": no rule lets this machine use it") || !strings.Contains(m, "nfltr access request ") {
			return fmt.Errorf("eve's refusal %q names no way in", m)
		}
		return nil
	})
	step(t, func() error {
		if p, _ := dial("cli", strings.NewReader("hello"), "--plain"); p.exitCode(t, 30*time.Second) != 4 || len(p.events("error")) != 1 ||
			p.events("error")[0].Reason != "ERROR_REASON_E2EE_REQUIRED" {
			return fmt.Errorf("a dial --plain was not refused as E2EE_REQUIRED\n%s", p.output())
		}
		return nil
	})

	// An *os.File stdin: the child holds it, so Wait (and the cleanup's
	// kill) does not wait on a copy from an open pipe.
	in, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	// stdout into the proc's own (locked) output: it is read while dial runs.
	cmd := r.dial("web/pg", "--open-timeout", "30s")
	cmd.Env, cmd.Stdin = append(cmd.Env, conf("cli")...), in
	held := startProc(t, "dial cli held", cmd)
	_ = in.Close()
	if _, err := w.Write([]byte("zq7")); err != nil {
		t.Fatal(err)
	}
	held.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "zq7") })
	o.Revoke(t, "cli", time.Now())
	// web rereads its CRL every 10 s (orgmachine.Watch; a push would replace it).
	if code := held.exitCode(t, 30*time.Second); code == 0 {
		t.Errorf("the revoked client's session ended cleanly, want a cut\n%s", held.output())
	}
}

// An organisation machine runs only under its own account machine's
// certificate (the strict rule): web enrolled, its agent
// started with machine rig's certificate is refused at start, exit 1,
// naming web, the certificate's machine and the fix; with web's own it
// serves.
func TestOrgNameIsTheAccountMachineName(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startRelay(t)
	svc := serve(t, echo)
	cfg := writeFile(t, t.TempDir(), "agent.yaml",
		fmt.Sprintf("agent: web\nservices:\n  pg: { tcp: %d, e2ee: true }\n", svc.port()))
	args := []string{"up", "-c", cfg, "--server", "127.0.0.1:" + strconv.Itoa(r.port), "--http-addr", "https://" + r.httpAddr()}
	web := r.as(t, "web", "web")
	shared := web.nfltr(args...)
	// web's organisation enrolment with the rig's machine certificate, not
	// web's: a config of its own holding web's org/ and the rig's machine.
	sharedDir := t.TempDir()
	rigDir := filepath.Join(r.dir, "rig")
	for _, l := range [][2]string{{filepath.Join(r.org.base, "web", "org"), "org"},
		{filepath.Join(rigDir, "config.yaml"), "config.yaml"}, {machinecert.CertPath(rigDir), machinecert.CertFile}, {machinecert.KeyPath(rigDir), machinecert.KeyFile}} {
		if err := os.Symlink(l[0], filepath.Join(sharedDir, l[1])); err != nil {
			t.Fatal(err)
		}
	}
	shared.Env = append(shared.Env, "NFLTR_CONFIG="+filepath.Join(sharedDir, "config.yaml"))
	p := startProc(t, "agent web on the rig's certificate", shared)
	if code := p.exitCode(t, 60*time.Second); code != 1 ||
		!strings.Contains(p.output(), "this machine is web in its organisation") || !strings.Contains(p.output(), "its own certificate") {
		t.Fatalf("exit %d, want 1 and the refusal\n%s", code, tail(p.output(), 20))
	}
	own := startProc(t, "agent web", web.nfltr(args...))
	own.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, "web/") })
}
