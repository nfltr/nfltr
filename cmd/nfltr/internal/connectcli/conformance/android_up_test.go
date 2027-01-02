// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package conformance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// TestAndroidUpReloadListens: the Android app's forwards on a phone that
// joined its organisation with nfltr join (a code of nfltr machines add):
// nfltr up on an empty file beside nfltr serve inbox --recv --e2ee, then,
// once up says it serves nothing, the file holds two connect: mappings and
// a SIGHUP reloads it: both listen within 30 s (the app's
// ForwardService.startUp and reload). Android starts nfltr with SIGHUP
// ignored (inherited from the app's process): up must still take it.
func TestAndroidUpReloadListens(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	o := orgRig{t: t, r: startRelay(t)}
	laptop := filepath.Join(t.TempDir(), "nfltr.json")
	o.login(laptop, "laptop")
	box := filepath.Join(t.TempDir(), "nfltr.json")
	boxID := o.login(box, "box")
	rootFP, recFP, laptopCode := pastOrg(t, filepath.Join(filepath.Dir(laptop), "org"), orgmachine.Dir(filepath.Dir(box)), "box", boxID, time.Now(), "ops")
	issuerLog, _ := o.daemon("issuer", laptop)
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(500 * time.Millisecond) {
		out, err := o.cmd(laptop, laptopCode, "nfltr", "org", "join", "--root", rootFP, "--recovery", recFP, "--token-file", "-").CombinedOutput()
		if err == nil {
			break
		}
		if !strings.Contains(string(out), "the relay holds none yet") || time.Now().After(deadline) {
			t.Fatalf("nfltr org join: %v\n%s\nissuer: %s", err, out, readFile(issuerLog))
		}
	}
	out, err := o.cmd(laptop, "", "nfltr", "machines", "add", "phone", "--group", "ops").Output()
	m, perr := orgcli.ParseMachineCode(out)
	if err != nil || perr != nil || m.Join == nil {
		t.Fatalf("nfltr machines add phone: %v %v\n%s", err, perr, out)
	}
	rc, err := exec.Command(nfltrtestbin.Relay(t), "machines", "code", "--data-dir", filepath.Join(o.r.dir, "relay"), "--name", "phone", "--account", "admin").Output()
	if err != nil {
		t.Fatalf("nfltr-relay machines code: %v", err)
	}
	m.Code = strings.TrimSpace(string(rc))
	if rm, err := orgcli.ParseMachineCode(rc); err == nil {
		m.Code = rm.Code
	}
	phone := filepath.Join(t.TempDir(), "nfltr.json")
	if out, err := o.cmd(phone, orgcli.FormatMachineCode(m)+"\n", "nfltr", "join", "--code-file", "-").CombinedOutput(); err != nil {
		t.Fatalf("nfltr join: %v\n%s\nissuer: %s", err, out, readFile(issuerLog))
	}

	dir := filepath.Dir(phone)
	inbox := filepath.Join(dir, "inbox")
	if err := os.MkdirAll(inbox, 0o700); err != nil {
		t.Fatal(err)
	}
	startProc(t, "serve inbox", o.cmd(phone, "", "nfltr", "serve", "inbox", "--recv", inbox, "--e2ee"))
	cfg := writeFile(t, dir, "forwards.yaml", "# no forward on\n")
	upCmd := o.cmd(phone, "", "nfltr", "up", "-c", cfg, "--log-format", "json")
	upCmd.Stdin = nil
	// As Android starts it: the app's process (a zygote child) has SIGHUP
	// ignored, which every process it starts inherits; the shell execs nfltr.
	upCmd.Args = append([]string{"/bin/sh", "-c", `trap '' HUP; exec "$@"`, "sh"}, upCmd.Args...)
	upCmd.Path = "/bin/sh"
	up := startProc(t, "up", upCmd)
	up.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "nothing to publish or reach") })
	if err := os.WriteFile(cfg, []byte("connect:\n"+
		"  f-8000: { target: \"laptop/dvr\", listen: \"127.0.0.1:0\" }\n"+
		"  f-8001: { target: \"laptop/movies\", listen: \"127.0.0.1:0\" }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := upCmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	// The app reads stdout and stderr as one stream (redirectErrorStream),
	// where an event can follow a part of up's stdout table on its line
	// ("SERVICE{"event":"listening",...}", make ci 2026-12-04): it reads
	// each event from its {"event": on.
	up.waitFor(t, 30*time.Second, func(out string) bool { return strings.Count(out, `{"event":"listening"`) == 2 })
}
