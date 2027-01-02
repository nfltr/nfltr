// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package agentsvc is `nfltr daemon`: nfltr installed as this machine's
// service, so one process keeps its relay certificate, its organisation
// certificate, the CRL and (on the issuer's machine) the issuer, across
// sleep, reboot, upgrade and days offline, with no terminal open
// (spec/identity/Keep.tla).
//
// The job runs `nfltr up -c <file>`: the up file given to install, or
// daemon.yaml in nfltr's config directory, which install writes empty
// (an empty up file publishes nothing and keeps the machine). Plan is
// pure (the job's file and the service manager's commands for a GOOS);
// Cmd writes the file and runs the commands.
package agentsvc

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Label is the launchd label; the single agent takes it over.
const Label = "xyz.nfltr.agent"

const unit = "nfltr.service"

// NotInstalled is what a command says where only the service keeps the
// machine's credentials and none is installed.
const NotInstalled = "nfltr is not installed as a service on this machine: nfltr daemon install"

// Spec is what a job is made from; every path is absolute.
type Spec struct {
	GOOS   string
	System bool // a system job (root) run as User, not the user's own
	Exe    string
	Config string // NFLTR_CONFIG of the job: the config the install resolved
	UpFile string
	Home   string // User's home
	User   string
	UID    int
	GID    int
	// XDGConfig is $XDG_CONFIG_HOME ("" for Home/.config): where a systemd
	// user unit goes.
	XDGConfig string
}

// Job is the service manager's job for a Spec.
type Job struct {
	Path string // the plist or unit install writes and uninstall removes
	Body []byte
	// Stop stops and unloads the job (its error ignored: it may not be
	// loaded); Start loads and starts it once Path is written; Forget runs
	// after Path is removed; Linger (Linux user jobs) keeps it running
	// with nobody logged in: a failure is a warning.
	Stop, Restart, Status, Linger []string
	Start, Forget                 [][]string
	Pause                         []string // Stop, the job left for the next start
	// Running is the word Status prints for a running job ("": its exit
	// status alone says).
	Running string
	Log     string // where its output goes ("" the journal)
}

func (s Spec) argv() []string { return []string{s.Exe, "up", "-c", s.UpFile} }

// Plan is s's job.
func Plan(s Spec) (Job, error) {
	switch s.GOOS {
	case "darwin":
		return launchd(s), nil
	case "linux":
		return systemd(s), nil
	}
	return Job{}, fmt.Errorf("nfltr daemon: not yet on %s (run nfltr up -c FILE at logon meanwhile)", s.GOOS)
}

// JobPath is where s's job file goes ("" where nfltr daemon has none).
func JobPath(s Spec) string {
	j, _ := Plan(s)
	return j.Path
}

func launchd(s Spec) Job {
	domain, path := fmt.Sprintf("gui/%d", s.UID), PlistPath(s.Home)
	if s.System {
		domain, path = "system", filepath.Join("/Library", "LaunchDaemons", Label+".plist")
	}
	target := domain + "/" + Label
	log := logPath(s.Config)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + Label + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range s.argv() {
		b.WriteString("\t\t<string>" + esc(a) + "</string>\n")
	}
	b.WriteString("\t</array>\n\t<key>EnvironmentVariables</key>\n\t<dict>\n")
	if s.System {
		b.WriteString("\t\t<key>HOME</key>\n\t\t<string>" + esc(s.Home) + "</string>\n")
	}
	b.WriteString("\t\t<key>NFLTR_CONFIG</key>\n\t\t<string>" + esc(s.Config) + "</string>\n\t</dict>\n")
	if s.System {
		b.WriteString("\t<key>UserName</key>\n\t<string>" + esc(s.User) + "</string>\n")
	}
	b.WriteString("\t<key>WorkingDirectory</key>\n\t<string>" + esc(filepath.Dir(s.UpFile)) + `</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>` + esc(log) + `</string>
	<key>StandardErrorPath</key>
	<string>` + esc(log) + `</string>
</dict>
</plist>
`)
	return Job{
		Path: path, Body: []byte(b.String()), Log: log,
		Stop:    []string{"launchctl", "bootout", target},
		Pause:   []string{"launchctl", "bootout", target},
		Start:   [][]string{{"launchctl", "bootstrap", domain, path}},
		Restart: []string{"launchctl", "kickstart", "-k", target},
		Status:  []string{"launchctl", "print", target},
		Running: "state = running",
	}
}

func systemd(s Spec) Job {
	ctl := []string{"systemctl", "--user"}
	dir := filepath.Join(s.Home, ".config", "systemd", "user")
	if s.XDGConfig != "" {
		dir = filepath.Join(s.XDGConfig, "systemd", "user")
	}
	if s.System {
		ctl, dir = []string{"systemctl"}, "/etc/systemd/system"
	}
	cmd := func(args ...string) []string { return append(append([]string{}, ctl...), args...) }
	var b strings.Builder
	b.WriteString("[Unit]\nDescription=nfltr: this machine's relay certificate, organisation identity and services (nfltr daemon)\n")
	if s.System {
		b.WriteString("Wants=network-online.target\nAfter=network-online.target\n")
	}
	q := make([]string, 0, 4)
	for _, a := range s.argv() {
		q = append(q, sdQuote(a))
	}
	b.WriteString("\n[Service]\nExecStart=" + strings.Join(q, " ") + "\n")
	b.WriteString("Environment=" + sdQuote("NFLTR_CONFIG="+s.Config) + "\n")
	// WorkingDirectory= and User= take no quotes, only specifiers.
	b.WriteString("WorkingDirectory=" + strings.ReplaceAll(filepath.Dir(s.UpFile), "%", "%%") + "\nRestart=always\nRestartSec=10\n")
	want := "default.target"
	if s.System {
		b.WriteString("User=" + strings.ReplaceAll(s.User, "%", "%%") + "\n")
		want = "multi-user.target"
	}
	b.WriteString("\n[Install]\nWantedBy=" + want + "\n")
	j := Job{
		Path: filepath.Join(dir, unit), Body: []byte(b.String()),
		Stop:    cmd("disable", "--now", unit),
		Pause:   cmd("stop", unit),
		Start:   [][]string{cmd("daemon-reload"), cmd("enable", unit), cmd("restart", unit)},
		Forget:  [][]string{cmd("daemon-reload")},
		Restart: cmd("restart", unit),
		Status:  cmd("is-active", unit),
	}
	if !s.System {
		j.Linger = []string{"loginctl", "enable-linger", s.User}
	}
	return j
}

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// sdQuote is one systemd unit word: double-quoted, with \ and " escaped
// and the specifiers % and $ doubled (systemd.service "Command lines").
func sdQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`)
	return `"` + r.Replace(s) + `"`
}

// Installed: this user's job or the system job of nfltr daemon is on
// this machine (nfltr status, nfltr org status).
func Installed() bool {
	home, _ := os.UserHomeDir()
	for _, s := range []Spec{{GOOS: runtime.GOOS, Home: home, XDGConfig: os.Getenv("XDG_CONFIG_HOME")}, {GOOS: runtime.GOOS, System: true}} {
		if p := JobPath(s); p != "" {
			if _, err := os.Stat(p); err == nil {
				return true
			}
		}
	}
	return false
}

var errNotRoot = errors.New("--system writes the machine's service: run it with sudo from the account it runs as")
