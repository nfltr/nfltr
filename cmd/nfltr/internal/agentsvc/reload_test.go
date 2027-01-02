// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentsvc

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func plist(label string, args ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + label + `</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>HOME</key>
		<string>/Users/x</string>
	</dict>
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range args {
		b.WriteString("\t\t<string>" + a + "</string>\n")
	}
	b.WriteString("\t</array>\n\t<key>KeepAlive</key>\n\t<true/>\n</dict>\n</plist>\n")
	return b.String()
}

func TestParsePlist(t *testing.T) {
	for _, tc := range []struct {
		name, body, label, program string
		bad                        bool
	}{
		{"args", plist("xyz.me.fwd", "/u/.local/bin/nfltr", "cat", "forward", "home/db"), "xyz.me.fwd", "/u/.local/bin/nfltr", false},
		{"program key wins", strings.Replace(plist("a", "/bin/sh", "-c", "x"), "<key>KeepAlive</key>", "<key>Program</key><string>/u/nfltr</string><key>KeepAlive</key>", 1), "a", "/u/nfltr", false},
		{"daemon's own", string(launchd(Spec{GOOS: "darwin", Exe: "/u/nfltr", UpFile: "/u/d.yaml", Config: "/u/c.json", Home: "/u", UID: 501}).Body), Label, "/u/nfltr", false},
		{"no label", "<plist><dict><key>Program</key><string>/x</string></dict></plist>", "", "", true},
		{"not xml", "bplist00", "", "", true},
	} {
		label, program, err := ParsePlist([]byte(tc.body))
		if (err != nil) != tc.bad || label != tc.label || program != tc.program {
			t.Errorf("%s: %q %q %v; want %q %q bad=%v", tc.name, label, program, err, tc.label, tc.program, tc.bad)
		}
	}
}

func TestReloadPlan(t *testing.T) {
	exe := "/u/.local/bin/nfltr"
	jobs := []LaunchJob{
		{Path: "/a/z.fwd.plist", Label: "z.fwd", Program: exe, Loaded: true},
		{Path: "/a/other.plist", Label: "other", Program: "/usr/bin/true", Loaded: true},
		{Path: "/a/off.plist", Label: "off", Program: exe, Loaded: false}, // the user unloaded it: stays so
		{Path: "/a/agent.plist", Label: Label, Program: exe, Loaded: true},
		{Path: "/a/b.fwd.plist", Label: "b.fwd", Program: "/u/.local/bin/../bin/nfltr", Loaded: true},
	}
	got := ReloadPlan(jobs, exe, "gui/501")
	want := []Reload{
		{Label: Label, Path: "/a/agent.plist", Bootout: []string{"launchctl", "bootout", "gui/501/" + Label}, Bootstrap: []string{"launchctl", "bootstrap", "gui/501", "/a/agent.plist"}},
		{Label: "b.fwd", Path: "/a/b.fwd.plist", Bootout: []string{"launchctl", "bootout", "gui/501/b.fwd"}, Bootstrap: []string{"launchctl", "bootstrap", "gui/501", "/a/b.fwd.plist"}},
		{Label: "z.fwd", Path: "/a/z.fwd.plist", Bootout: []string{"launchctl", "bootout", "gui/501/z.fwd"}, Bootstrap: []string{"launchctl", "bootstrap", "gui/501", "/a/z.fwd.plist"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan:\n got %+v\nwant %+v", got, want)
	}
	if f := want[2].Fix(true); f != "sudo launchctl bootout gui/501/z.fwd ; sudo launchctl bootstrap gui/501 /a/z.fwd.plist" {
		t.Errorf("Fix = %q", f)
	}
	if got := ReloadPlan(jobs, "/other/nfltr", "gui/501"); len(got) != 0 {
		t.Errorf("another binary's update reloads %+v", got)
	}
}

// The owner's machine: a LaunchAgent running `nfltr cat forward` and nfltr
// daemon's job are reloaded with bootout and bootstrap (a bootstrap
// launchd refuses at first is retried), each step named before it runs; a
// failed reload names the command that loads it; the system job, not
// ours to reload, gets the sudo line.
func TestReloadLaunchdEdge(t *testing.T) {
	home, sys, bin := t.TempDir(), t.TempDir(), t.TempDir()
	bin, _ = filepath.EvalSymlinks(bin) // the update's exe is resolved
	exe := filepath.Join(bin, "nfltr")
	if err := os.WriteFile(exe, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(bin, "nfltr-link")
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	agents := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(agents, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(dir, label string, args ...string) string {
		p := filepath.Join(dir, label+".plist")
		if err := os.WriteFile(p, []byte(plist(label, args...)), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	fwd := write(agents, "xyz.me.fwd", link, "cat", "forward", "home/db")
	own := write(agents, Label, exe, "up", "-c", "/x/daemon.yaml")
	bad := write(agents, "xyz.me.bad", exe, "serve", "x")
	write(agents, "xyz.me.other", "/usr/bin/true")
	write(agents, "xyz.me.off", exe, "up")
	sysJob := write(sys, Label, exe, "up")

	var ran []string
	tries := map[string]int{}
	run := func(argv []string) (string, error) {
		s := strings.Join(argv, " ")
		ran = append(ran, s)
		switch {
		case argv[1] == "print" && strings.HasSuffix(s, "xyz.me.off"):
			return "", errors.New("exit status 113")
		case argv[1] == "bootstrap" && strings.HasSuffix(s, fwd):
			if tries[s]++; tries[s] < 3 {
				return "Bootstrap failed: 5: Input/output error", errors.New("exit status 5")
			}
		case argv[1] == "bootstrap" && strings.HasSuffix(s, bad):
			return "Bootstrap failed: 37", errors.New("exit status 37")
		}
		return "", nil
	}
	var out bytes.Buffer
	reloadLaunchd(&out, exe, reloadEnv{uid: 501, euid: 501, home: home, systemDir: sys, run: run, sleep: func(time.Duration) {}})

	var acts []string
	for _, r := range ran {
		if !strings.Contains(r, " print ") {
			acts = append(acts, r)
		}
	}
	want := []string{
		"launchctl bootout gui/501/" + Label, "launchctl bootstrap gui/501 " + own,
		"launchctl bootout gui/501/xyz.me.bad",
		"launchctl bootstrap gui/501 " + bad, "launchctl bootstrap gui/501 " + bad, "launchctl bootstrap gui/501 " + bad, "launchctl bootstrap gui/501 " + bad, "launchctl bootstrap gui/501 " + bad,
		"launchctl bootstrap gui/501 " + bad, "launchctl bootstrap gui/501 " + bad, "launchctl bootstrap gui/501 " + bad, "launchctl bootstrap gui/501 " + bad, "launchctl bootstrap gui/501 " + bad,
		"launchctl bootout gui/501/xyz.me.fwd",
		"launchctl bootstrap gui/501 " + fwd, "launchctl bootstrap gui/501 " + fwd, "launchctl bootstrap gui/501 " + fwd,
	}
	if !reflect.DeepEqual(acts, want) {
		t.Fatalf("ran:\n%s\nwant:\n%s", strings.Join(acts, "\n"), strings.Join(want, "\n"))
	}
	for _, line := range []string{
		"nfltr update: reloading " + Label + " on the new binary: launchctl bootout gui/501/" + Label + " ; launchctl bootstrap gui/501 " + own + "\n",
		"nfltr update: reloaded " + Label + " on the new binary (" + own + ")\n",
		"nfltr update: reloaded xyz.me.fwd on the new binary (" + fwd + ")\n",
		"Warning: xyz.me.bad is not running the new binary: exit status 37: Bootstrap failed: 37\n  reload it: launchctl bootout gui/501/xyz.me.bad ; launchctl bootstrap gui/501 " + bad + "\n",
		"nfltr update: " + Label + " still runs the old binary; reload it: sudo launchctl bootout system/" + Label + " ; sudo launchctl bootstrap system " + sysJob + "\n",
	} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("output lacks %q:\n%s", line, out.String())
		}
	}
	if strings.Contains(out.String(), "xyz.me.off") || strings.Contains(out.String(), "xyz.me.other") {
		t.Errorf("touched a job it must leave:\n%s", out.String())
	}
}
