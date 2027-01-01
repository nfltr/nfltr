// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentsvc

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// On a Linux machine with no systemd user session (a service user over
// sudo or ssh, a container), nfltr daemon install, which nfltr join and
// org init name as the fix, names the one command that works there, and
// leaves no unit behind that later commands take for an installed
// service.
func TestInstallWithoutAUserSessionNamesWhatWorks(t *testing.T) {
	//serial: testEnv sets NFLTR_CONFIG (t.Setenv)
	bus := errors.New("exit status 1")
	for _, c := range []struct {
		name   string
		booted bool
		err    error
		out    string
		config bool // NFLTR_CONFIG is set
		file   string
		next   string
	}{
		{"a service user", true, bus, "Failed to connect to bus: No medium found", false, "", "sudo nfltr daemon install --system"},
		{"newer systemd's words", true, bus, "Failed to connect to user scope bus via local transport: $DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR not defined", false, "", "sudo nfltr daemon install --system"},
		{"its own config and file", true, bus, "Failed to connect to bus: No medium found", true, "up.yaml", "sudo NFLTR_CONFIG=CONFIG nfltr daemon install --system -c FILE"},
		{"a container with systemctl", false, bus, "System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down", false, "", "nfltr up -c DAEMON"},
		{"a container without", false, &exec.Error{Name: "systemctl", Err: exec.ErrNotFound}, "", false, "", "nfltr up -c DAEMON"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, m, _, errb := testEnv(t, "linux")
			e.booted = func() bool { return c.booted }
			s, _ := e.spec(false, "")
			if !c.config {
				get := e.getenv
				e.getenv = func(k string) string {
					if k == "NFLTR_CONFIG" {
						return ""
					}
					return get(k)
				}
			}
			m.fail["systemctl --user daemon-reload"], m.outputs["systemctl --user daemon-reload"] = c.err, c.out
			args := []string{"install"}
			file := filepath.Join(filepath.Dir(s.Config), c.file)
			if c.file != "" {
				if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "-c", file)
			}
			if err := e.startFailed(s, []string{"systemctl", "--user", "daemon-reload"}, c.out, c.err); Foreground(err) == c.booted {
				t.Errorf("Foreground(%v) = %v: systemd runs this machine: %v", err, !c.booted, c.booted)
			}
			if code := e.cmd(args); code != 1 {
				t.Fatalf("install without a service manager: exit %d", code)
			}
			next := "\nNext: " + strings.NewReplacer("CONFIG=CONFIG", "CONFIG="+s.Config, "FILE", file, "DAEMON", s.UpFile).Replace(c.next) + "\n"
			if !strings.HasSuffix(errb.String(), next) || strings.Count(errb.String(), "Next: ") != 1 {
				t.Errorf("the failure does not end in the one next command %q:\n%s", next, errb)
			}
			if _, err := os.Stat(JobPath(s)); err == nil {
				t.Errorf("the failed install left %s: nfltr join then says the daemon is installed here", JobPath(s))
			}
		})
	}
}

// A reinstall the service manager refuses at once keeps the job as it
// was, and one it refuses later (the job loaded, its start failing) keeps
// the new one, for nfltr daemon status to show.
func TestFailedReinstallKeepsAJob(t *testing.T) {
	//serial: testEnv sets NFLTR_CONFIG (t.Setenv)
	for _, c := range []struct {
		refused string
		kept    string
	}{{"systemctl --user daemon-reload", "old"}, {"systemctl --user restart nfltr.service", "new"}} {
		e, m, _, errb := testEnv(t, "linux")
		s, _ := e.spec(false, "")
		j, _ := Plan(s)
		old := append([]byte("# old\n"), j.Body...)
		if err := os.MkdirAll(filepath.Dir(j.Path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(j.Path, old, 0o644); err != nil {
			t.Fatal(err)
		}
		m.fail[c.refused] = errors.New("exit status 1")
		if code := e.cmd([]string{"install"}); code != 1 || strings.Contains(errb.String(), "Next: ") {
			t.Fatalf("%s refused: exit %d\n%s", c.refused, code, errb)
		}
		b, err := os.ReadFile(j.Path)
		if want := map[string]string{"old": string(old), "new": string(j.Body)}[c.kept]; err != nil || string(b) != want {
			t.Errorf("%s refused: %v, the job is\n%s\nwant the %s one", c.refused, err, b, c.kept)
		}
	}
}
