// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentsvc

import (
	"bytes"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = os.Getenv("NFLTR_GOLDEN_UPDATE") != ""

// The job files install writes are the golden files.
func TestPlanWritesTheGoldenJob(t *testing.T) {
	base := Spec{Exe: "/usr/local/bin/nfltr", Config: "/Users/ann/.config/nfltr/nfltr.json", UpFile: "/Users/ann/.config/nfltr/daemon.yaml", Home: "/Users/ann", User: "ann", UID: 501}
	for _, c := range []struct {
		name   string
		goos   string
		system bool
	}{{"darwin-user.plist", "darwin", false}, {"darwin-system.plist", "darwin", true}, {"linux-user.service", "linux", false}, {"linux-system.service", "linux", true}} {
		t.Run(c.name, func(t *testing.T) {
			s := base
			s.GOOS, s.System = c.goos, c.system
			j, err := Plan(s)
			if err != nil {
				t.Fatal(err)
			}
			golden := filepath.Join("testdata", c.name+".golden")
			if update {
				if err := os.WriteFile(golden, j.Body, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(j.Body, want) {
				t.Fatalf("%s differs from %s (NFLTR_GOLDEN_UPDATE=1 rewrites it):\n%s", c.name, golden, j.Body)
			}
		})
	}
}

func TestPlanRefusesWindowsForNow(t *testing.T) {
	if _, err := Plan(Spec{GOOS: "windows"}); err == nil || !strings.Contains(err.Error(), "not yet on windows") {
		t.Fatalf("err = %v, want not yet on windows", err)
	}
}

func TestSystemdWordsAreQuoted(t *testing.T) {
	if got, want := sdQuote(`/a b/"x"\%$`), `"/a b/\"x\"\\%%$$"`; got != want {
		t.Fatalf("sdQuote = %s, want %s", got, want)
	}
}

type fakeManager struct {
	ran     [][]string
	fail    map[string]error
	outputs map[string]string
}

func (f *fakeManager) run(argv []string) (string, error) {
	f.ran = append(f.ran, argv)
	k := strings.Join(argv, " ")
	return f.outputs[k], f.fail[k]
}

func testEnv(t *testing.T, goos string) (env, *fakeManager, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	home := t.TempDir()
	conf := filepath.Join(home, ".config", "nfltr", "nfltr.json")
	t.Setenv("NFLTR_CONFIG", conf)
	m := &fakeManager{fail: map[string]error{}, outputs: map[string]string{}}
	var out, errb bytes.Buffer
	vars := map[string]string{"NFLTR_CONFIG": conf, "HOME": home}
	return env{
		goos: goos, exe: func() (string, error) { return "/opt/nfltr/nfltr", nil },
		getenv: func(k string) string { return vars[k] }, euid: 501,
		self: func() (*user.User, error) {
			return &user.User{Uid: "501", Gid: "20", Username: "ann", HomeDir: "/Users/ann-passwd"}, nil
		},
		lookup: func(string) (*user.User, error) { return nil, errors.New("no lookup") },
		run:    m.run, stdout: &out, stderr: &errb,
	}, m, &out, &errb
}

func TestServiceInstallWritesTheJobAndStartsIt(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			e, m, out, errb := testEnv(t, goos)
			if code := e.cmd([]string{"install"}); code != 0 {
				t.Fatalf("install = %d: %s", code, errb)
			}
			s, _ := e.spec(false, "")
			j, _ := Plan(s)
			body, err := os.ReadFile(j.Path)
			if err != nil || !bytes.Equal(body, j.Body) {
				t.Fatalf("job file %s: %v\n%s", j.Path, err, body)
			}
			up, err := os.ReadFile(s.UpFile)
			if err != nil || string(up) != emptyUp {
				t.Fatalf("daemon.yaml: %v %q", err, up)
			}
			want := append(append([][]string{j.Stop}, j.Start...), j.Linger)
			if goos == "darwin" {
				want = want[:len(want)-1]
			}
			if !slices.EqualFunc(m.ran, want, slices.Equal) {
				t.Fatalf("ran %q, want %q", m.ran, want)
			}
			if !strings.Contains(out.String(), "/opt/nfltr/nfltr up -c "+s.UpFile) {
				t.Fatalf("stdout does not name the command:\n%s", out)
			}
		})
	}
}

// Another program's unit at the job's path (the relay's nfltr.service on
// the standalone VM) is neither replaced by install nor removed by uninstall.
func TestServiceLeavesAJobItDidNotWrite(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			e, m, _, errb := testEnv(t, goos)
			s, _ := e.spec(false, "")
			j, _ := Plan(s)
			other := []byte("[Unit]\nDescription=a relay\n[Service]\nExecStart=/opt/relay\n")
			if err := os.MkdirAll(filepath.Dir(j.Path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(j.Path, other, 0o600); err != nil {
				t.Fatal(err)
			}
			for _, verb := range []string{"install", "uninstall"} {
				if code := e.cmd([]string{verb}); code != 1 || !strings.Contains(errb.String(), "is not nfltr daemon's job") {
					t.Fatalf("%s = %d: %s", verb, code, errb)
				}
			}
			if body, _ := os.ReadFile(j.Path); !bytes.Equal(body, other) || len(m.ran) != 0 {
				t.Fatalf("the other job changed or the manager ran %q:\n%s", m.ran, body)
			}
		})
	}
}

func TestServiceInstallRefusesAnUpFileUpWouldRefuse(t *testing.T) {
	e, m, _, errb := testEnv(t, "darwin")
	e.validate = func(string) error { return errors.New("line 1: unknown top-level key") }
	if code := e.cmd([]string{"install"}); code != 1 || !strings.Contains(errb.String(), "the service would stop at once") {
		t.Fatalf("install = %d: %s", code, errb)
	}
	if len(m.ran) != 0 {
		t.Fatalf("ran %q before the file was checked", m.ran)
	}
}

func TestServiceInstallLingerFailureWarns(t *testing.T) {
	e, m, _, errb := testEnv(t, "linux")
	m.fail["loginctl enable-linger ann"] = errors.New("exit status 1")
	if code := e.cmd([]string{"install"}); code != 0 || !strings.Contains(errb.String(), "sudo loginctl enable-linger ann") {
		t.Fatalf("install = %d: %s", code, errb)
	}
}

// uninstall stops the job, then removes exactly its file: daemon.yaml
// and everything else in the config directory stay.
func TestServiceUninstallRemovesExactlyItsJob(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			e, m, _, errb := testEnv(t, goos)
			if code := e.cmd([]string{"install"}); code != 0 {
				t.Fatalf("install = %d: %s", code, errb)
			}
			s, _ := e.spec(false, "")
			j, _ := Plan(s)
			before := tree(t, s.Home)
			m.ran = nil
			if code := e.cmd([]string{"uninstall"}); code != 0 {
				t.Fatalf("uninstall = %d: %s", code, errb)
			}
			after := tree(t, s.Home)
			gone := slices.DeleteFunc(before, func(p string) bool { return slices.Contains(after, p) })
			if !slices.Equal(gone, []string{j.Path}) {
				t.Fatalf("uninstall removed %q, want exactly %s", gone, j.Path)
			}
			if want := append([][]string{j.Stop}, j.Forget...); !slices.EqualFunc(m.ran, want, slices.Equal) {
				t.Fatalf("ran %q, want %q", m.ran, want)
			}
			if code := e.cmd([]string{"uninstall"}); code != 0 {
				t.Fatalf("a second uninstall = %d", code)
			}
		})
	}
}

func tree(t *testing.T, dir string) []string {
	var files []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	})
	return files
}

func TestServiceStatusExitCodes(t *testing.T) {
	e, m, out, _ := testEnv(t, "darwin")
	if code := e.cmd([]string{"status"}); code != ExitNotInstalled || !strings.Contains(out.String(), NotInstalled) {
		t.Fatalf("status before install = %d:\n%s", code, out)
	}
	if code := e.cmd([]string{"install"}); code != 0 {
		t.Fatal(code)
	}
	s, _ := e.spec(false, "")
	j, _ := Plan(s)
	print := strings.Join(j.Status, " ")
	m.outputs[print] = "gui/501/xyz.nfltr.agent = {\n\tstate = running\n"
	out.Reset()
	if code := e.cmd([]string{"status"}); code != 0 || !strings.Contains(out.String(), "running  yes") || !strings.Contains(out.String(), "command  /opt/nfltr/nfltr up -c "+s.UpFile) {
		t.Fatalf("status running = %d:\n%s", code, out)
	}
	m.outputs[print] = "gui/501/xyz.nfltr.agent = {\n\tstate = not running\n"
	if code := e.cmd([]string{"status"}); code != ExitNotRunning {
		t.Fatalf("status not running = %d", code)
	}
	m.fail[print] = errors.New("exit status 113")
	if code := e.cmd([]string{"status"}); code != ExitNotRunning {
		t.Fatalf("status not loaded = %d", code)
	}
}

func TestServiceSystemNeedsRoot(t *testing.T) {
	e, _, _, errb := testEnv(t, "linux")
	if code := e.cmd([]string{"install", "--system"}); code != 1 || !strings.Contains(errb.String(), "sudo") {
		t.Fatalf("install --system as a user = %d: %s", code, errb)
	}
}

// Under sudo the system job is the sudo user's: its config and home,
// also where the account lookup fails (no cgo on a Mac).
func TestServiceSystemIsTheSudoUsers(t *testing.T) {
	e, _, _, _ := testEnv(t, "darwin")
	vars := map[string]string{"SUDO_USER": "ann", "SUDO_UID": "501", "SUDO_GID": "20", "HOME": "/Users/ann"}
	e.euid, e.getenv = 0, func(k string) string { return vars[k] }
	s, err := e.spec(true, "")
	if err != nil {
		t.Fatal(err)
	}
	if s.User != "ann" || s.Home != "/Users/ann" || s.Config != "/Users/ann/.config/nfltr/nfltr.json" || s.UpFile != "/Users/ann/.config/nfltr/daemon.yaml" {
		t.Fatalf("spec = %+v", s)
	}
	vars["HOME"] = "/var/root"
	if _, err := e.spec(true, ""); err == nil {
		t.Fatal("no account and root's HOME: want an error")
	}
}

// nfltr update --apply restarts an installed service on the new binary,
// and does nothing without one.
func TestRestartRestartsAnInstalledService(t *testing.T) {
	e, m, _, errb := testEnv(t, "linux")
	e.restart()
	if len(m.ran) != 0 {
		t.Fatalf("restart with no service ran %q", m.ran)
	}
	if code := e.cmd([]string{"install"}); code != 0 {
		t.Fatal(code)
	}
	m.ran = nil
	e.restart()
	if want := [][]string{{"systemctl", "--user", "restart", "nfltr.service"}}; !slices.EqualFunc(m.ran, want, slices.Equal) {
		t.Fatalf("ran %q, want %q (%s)", m.ran, want, errb)
	}
}

func TestServiceMistypedSubcommandSuggestsOne(t *testing.T) {
	e, _, _, errb := testEnv(t, "darwin")
	if code := e.cmd([]string{"instal"}); code != 1 || !strings.Contains(errb.String(), "did you mean `nfltr daemon install`") {
		t.Fatalf("instal = %d: %s", code, errb)
	}
}

// A paused service is stopped and stays installed, and names the file it runs,
// whatever is in its name; start starts it. None installed, or no service
// manager, is nothing to do.
func TestPauseStopsAndLeavesTheJob(t *testing.T) {
	//serial: testEnv sets the environment
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			e, m, _, _ := testEnv(t, goos)
			if up, start, err := e.pause(); up != "" || err != nil || len(m.ran) != 0 {
				t.Fatalf("none: %q %v %q", up, err, m.ran)
			} else if start(); len(m.ran) != 0 {
				t.Fatalf("started %q", m.ran)
			}
			if goos == "windows" {
				return
			}
			file := filepath.Join(t.TempDir(), `a <b> & "c" 100% $x.yaml`)
			if err := os.WriteFile(file, []byte(emptyUp), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := e.install(false, file); err != nil {
				t.Fatal(err)
			}
			s, _ := e.spec(false, file)
			j, _ := Plan(s)
			m.ran = nil
			up, start, err := e.pause()
			if up != file || err != nil || !slices.EqualFunc(m.ran, [][]string{j.Pause}, slices.Equal) {
				t.Fatalf("paused %q %v, ran %q", up, err, m.ran)
			}
			if b, _ := os.ReadFile(j.Path); !bytes.Equal(b, j.Body) {
				t.Fatal("the job is not as it was")
			}
			if start(); !slices.Equal(m.ran[len(m.ran)-1], j.Start[len(j.Start)-1]) {
				t.Fatalf("start ran %q", m.ran)
			}
		})
	}
}
