// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// orgDir is the organisation directory of the machine r's processes are.
func (r *relay) orgDir(t *testing.T) string {
	t.Helper()
	for _, e := range slices.Backward(r.extra) {
		if c, ok := strings.CutPrefix(e, "NFLTR_CONFIG="); ok {
			return orgmachine.Dir(filepath.Dir(c))
		}
	}
	t.Fatal("no NFLTR_CONFIG: not one machine's processes")
	return ""
}

// TestOrgSessionBetweenVersions: an organisation session between the nfltr
// that NFLTR_SKEW_OLD names, an earlier release, and this tree's, through
// this tree's relay: nfltr pipe to a tcp service that nfltr up serves, each
// way, relayed and with direct paths. The two agree in the session's TLS
// on whether the agent tells its instance (client agent
// InstanceALPNSuffix); old to old and new to new are the controls. A relay
// updates its own machines over such a session. A machine whose nfltr is
// from before v2.1.142 takes no checkpoint of the form since: it holds the
// one of its own form from before the others were updated, by which it goes
// on until that lapses. The organisation is one that a release before
// v2.1.146 made: no older nfltr reads the log of one made since.
// make smoke-test-share-skew builds the old one and runs it.
func TestOrgSessionBetweenVersions(t *testing.T) {
	t.Parallel()
	old := os.Getenv("NFLTR_SKEW_OLD")
	if old == "" {
		t.Skip("NFLTR_SKEW_OLD names no nfltr of an earlier release (make smoke-test-share-skew)")
	}
	r := newRelayOf(t, nil, orgmachinetest.NewOneKey(t, time.Now()))
	r.start(t)
	svc := serve(t, echo)
	version := func(cmd *exec.Cmd, v string) *exec.Cmd {
		if v == "old" {
			cmd.Path = old
		}
		return cmd
	}
	clis := map[string]*relay{"old": r.as(t, "cli-old", "db"), "new": r.as(t, "cli-new", "db")}
	webs := map[string]*relay{"old": r.as(t, "web-old", "web"), "new": r.as(t, "web-new", "web")}
	bin, err := os.ReadFile(old) // #nosec G304 -- the binary the test runs
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(bin, []byte("nfltr-org-checkpoint-v2")) {
		cp := r.org.o.OldCheckpoint(t)
		for _, m := range []*relay{clis["old"], webs["old"]} { // after the last machine joined: a join writes every machine's files
			if err := os.WriteFile(filepath.Join(m.orgDir(t), orgid.CheckpointFile), cp, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, agent := range []string{"old", "new"} {
		m := webs[agent]
		cfg := writeFile(t, t.TempDir(), "agent.yaml", fmt.Sprintf("agent: web-%s\nservices:\n  echo: { tcp: %d, e2ee: true }\n", agent, svc.port()))
		cmd := version(m.nfltr("up", "-c", cfg, "--http-addr", "https://"+r.httpAddr(), "--server", "127.0.0.1:"+strconv.Itoa(r.port)), agent)
		cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), "LOG_LEVEL=info")
		p := startProc(t, "nfltr up "+agent, cmd)
		p.waitFor(t, 30*time.Second, func(out string) bool {
			return strings.Contains(out, "web-"+agent+"/echo") && strings.Contains(out, "agent link connected")
		})
	}
	for _, agent := range []string{"old", "new"} {
		for _, client := range []string{"old", "new"} {
			for _, direct := range []string{"on", "off"} {
				t.Run(fmt.Sprintf("client %s, agent %s, direct %s", client, agent, direct), func(t *testing.T) {
					t.Parallel()
					in, w, err := os.Pipe()
					if err != nil {
						t.Fatal(err)
					}
					defer w.Close() //nolint:errcheck
					cmd := version(clis[client].dial("--direct="+direct, "web-"+agent+"/echo"), client)
					cmd.Stdin = in
					p := startProc(t, "pipe", cmd)
					_ = in.Close()
					said := func(s string) {
						if _, err := w.WriteString(s + "\n"); err != nil {
							t.Fatalf("%v\n%s", err, p.output())
						}
						p.waitFor(t, 20*time.Second, func(out string) bool { return strings.Contains(out, s+"\n") })
					}
					said("said-first")
					if direct == "on" {
						p.waitFor(t, 40*time.Second, func(string) bool {
							for _, e := range p.events("path") {
								if e.Path == "direct" || e.Path == "punched" {
									return true
								}
							}
							return false
						})
					}
					said("said-then")
					_ = w.Close()
					if code := p.exitCode(t, 20*time.Second); code != 0 {
						t.Errorf("exit %d\n%s", code, p.output())
					}
				})
			}
		}
	}
}
