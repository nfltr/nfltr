// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentsvc

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// Exit statuses of nfltr daemon status (systemctl's).
const (
	ExitNotRunning   = 3
	ExitNotInstalled = 4
)

// emptyUp is daemon.yaml as install writes it: no services, so nfltr up
// publishes nothing and keeps the machine's certificates.
const emptyUp = `# nfltr daemon runs nfltr up with this file (nfltr daemon install).
# With nothing in it, it publishes nothing and keeps this machine's
# certificates, organisation identity and (on the issuer's machine) the
# issuer. Add services: or connect: here (nfltr up --help), then run
# nfltr daemon install again to restart it on the new file.
`

type env struct {
	goos   string
	exe    func() (string, error)
	getenv func(string) string
	euid   int
	// self is the user running the command; lookup another one (the
	// account --system runs as).
	self   func() (*user.User, error)
	lookup func(name string) (*user.User, error)
	// run runs a service manager command, returning its combined output.
	run func(argv []string) (string, error)
	// chown gives an open file or directory to a user (root only).
	chown func(f *os.File, uid, gid int) error
	// booted: systemd runs this machine (sd_booted(3)).
	booted func() bool
	// validate checks an up file as nfltr up loads it (upcli.Load).
	validate       func(path string) error
	stdout, stderr io.Writer
}

func defaultEnv() env {
	return env{
		goos: runtime.GOOS, exe: os.Executable, getenv: os.Getenv, euid: os.Geteuid(),
		self: user.Current, lookup: user.Lookup,
		run: func(argv []string) (string, error) {
			out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput() // #nosec G204 -- argv is Plan's fixed service manager commands // nosemgrep: dangerous-exec-command -- same reason
			return string(out), err
		},
		chown:  (*os.File).Chown,
		booted: func() bool { _, err := os.Stat("/run/systemd/system"); return err == nil },
		stdout: os.Stdout, stderr: os.Stderr,
	}
}

// noUserSession is install's failure on a Linux machine with no systemd
// user session (a service user over sudo or ssh, a container): next is
// what keeps nfltr running there.
type noUserSession struct{ why, next string }

func (e *noUserSession) Error() string { return e.why }

// Next is the command that gets this machine kept running after install
// failed with err: install again, or what works where it cannot.
func Next(err error) string {
	if n := (*noUserSession)(nil); errors.As(err, &n) {
		return n.next
	}
	return "nfltr daemon install"
}

// Foreground reports whether install failed with err where nothing runs a
// service (a container): Next's command then runs in a terminal of its own.
func Foreground(err error) bool {
	n := (*noUserSession)(nil)
	return errors.As(err, &n) && strings.HasPrefix(n.next, "nfltr up ")
}

// startFailed is the error of the service manager command c of s's job,
// which printed out.
func (e env) startFailed(s Spec, c []string, out string, err error) error {
	out = strings.TrimSpace(out)
	said := fmt.Sprintf("%s: %v: %s", strings.Join(c, " "), err, out)
	if s.GOOS != "linux" || s.System || !errors.Is(err, exec.ErrNotFound) && !strings.Contains(said, "connect to bus") && !strings.Contains(said, "connect to user scope bus") {
		return errors.New(said)
	}
	if !e.booted() {
		return &noUserSession{why: "systemd does not run this machine (" + said + ")", next: "nfltr up -c " + cliutil.ShellQuote(s.UpFile)}
	}
	next := "sudo "
	if c := e.getenv("NFLTR_CONFIG"); c != "" { // sudo drops the environment
		next += "NFLTR_CONFIG=" + cliutil.ShellQuote(s.Config) + " "
	}
	next += "nfltr daemon install --system"
	if s.UpFile != filepath.Join(filepath.Dir(s.Config), "daemon.yaml") {
		next += " -c " + cliutil.ShellQuote(s.UpFile)
	}
	return &noUserSession{why: "user " + s.User + " has no systemd session here (" + said + ")", next: next}
}

// Cmd is `nfltr daemon`; validate checks an up file (upcli.Load).
func Cmd(args []string, validate func(path string) error) int {
	e := defaultEnv()
	e.validate = validate
	return e.cmd(args)
}

const usage = `Usage: nfltr daemon install|uninstall|status [--system] [-c FILE]

Installs nfltr as this machine's service: a launchd job (macOS) or a
systemd unit (Linux) that runs nfltr up -c FILE now, at every boot or
login and after any exit, so this machine keeps its relay certificate,
its organisation certificate, the revocation list and, on the issuer's
machine, the issuer, with no terminal open. Without -c it runs
daemon.yaml in nfltr's config directory, which install writes empty
(it publishes nothing). nfltr update --apply restarts it on the new
binary.

  install     write the job and start it (again: restart it on the new file)
  uninstall   stop the job and remove its file
  status      the job file, whether it runs, its command; exit 0 running,
              3 installed and not running, 4 not installed

Flags:
`

// HelpDoc is nfltr daemon's help in the CLI reference.
func HelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr daemon install|uninstall|status [--system] [-c FILE]",
		SubCommands: []cliutil.SubCmd{
			{Name: "install", Usage: "install [--system] [-c FILE]", Desc: "Run nfltr up -c FILE (default: an empty daemon.yaml) as this machine's service, now and at every boot"},
			{Name: "uninstall", Usage: "uninstall [--system]", Desc: "Stop the service and remove its job file"},
			{Name: "status", Usage: "status [--system]", Desc: "Whether the service is installed and running (exit 0 running, 3 not running, 4 not installed)"},
		},
		Examples: []string{
			"nfltr daemon install                       Keep this machine's certificates with no terminal open",
			"nfltr daemon install -c ~/nfltr.yaml       Run these services as the machine's service",
			"sudo nfltr daemon install --system         A system job for the sudo user (Linux servers)",
		},
	}
}

// Install is nfltr daemon install of this user's job on the default
// daemon.yaml (nfltr org init's last step): its report to
// stdout, validate as Cmd's.
func Install(validate func(path string) error, stdout io.Writer) error {
	return InstallOn("", validate, stdout)
}

// InstallOn is Install on the up file upFile ("": the default).
func InstallOn(upFile string, validate func(path string) error, stdout io.Writer) error {
	e := defaultEnv()
	e.validate, e.stdout = validate, stdout
	return e.install(false, upFile)
}

// Uninstall is nfltr daemon uninstall of this user's job (nfltr logout's
// first step: the job runs on the machine's certificate); nothing when
// none is installed.
func Uninstall(stdout io.Writer) error {
	e := defaultEnv()
	e.stdout = stdout
	s, err := e.spec(false, "")
	if err != nil {
		return err
	}
	if _, err := os.Stat(JobPath(s)); err != nil {
		return nil
	}
	return e.uninstall(false)
}

// Pause stops this user's service and leaves it installed, so that a computer
// that stops here has it again at its next start (nfltr logout on the computer
// that runs its organisation: it stops first and is removed last). upFile is
// the file it runs, start starts it again; both are empty with none installed.
func Pause() (upFile string, start func(), err error) { return defaultEnv().pause() }

func (e env) pause() (upFile string, start func(), err error) {
	start = func() {}
	s, err := e.spec(false, "")
	if err != nil {
		return "", start, err
	}
	j, err := Plan(s)
	if err != nil {
		return "", start, nil // no service on this system
	}
	body, err := os.ReadFile(j.Path)
	if errors.Is(err, os.ErrNotExist) {
		return "", start, nil
	}
	if err == nil {
		err = notOurs(j.Path)
	}
	if err != nil {
		return "", start, err
	}
	_, _ = e.run(j.Pause) // not loaded: stopped already; the issuer's lock says whether it ended
	return upFileOf(body), func() { _, _ = e.run(j.Start[len(j.Start)-1]) }, nil
}

// upFileOf is the up file that a job of install's runs ("": not found).
func upFileOf(body []byte) string {
	if _, after, ok := strings.Cut(string(body), "<string>-c</string>"); ok {
		_, after, _ = strings.Cut(after, "<string>")
		v, _, _ := strings.Cut(after, "</string>")
		return html.UnescapeString(v)
	}
	_, after, _ := strings.Cut(string(body), `"up" "-c" "`)
	v, _, _ := strings.Cut(after, "\"\n")
	return strings.NewReplacer(`\\`, `\`, `\"`, `"`, `%%`, `%`, `$$`, `$`).Replace(v)
}

func (e env) cmd(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(e.stderr, usage)
		return 0
	}
	verb := args[0]
	if verb != "install" && verb != "uninstall" && verb != "status" {
		cliutil.UnknownSubcommand(e.stderr, "daemon", verb, []string{"install", "uninstall", "status"})
		return 1
	}
	fs := flag.NewFlagSet("nfltr daemon "+verb, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	system := fs.Bool("system", false, "the machine's system job (root, run as the sudo user), not this user's")
	file := ""
	if verb == "install" {
		fs.StringVar(&file, "c", "", "the up `file` the service runs (default: daemon.yaml in nfltr's config directory, written empty)")
	}
	fs.Usage = func() { fmt.Fprint(e.stderr, usage); fs.PrintDefaults() }
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(e.stderr, "Error: unexpected argument %q\n", fs.Arg(0))
		return 1
	}
	var err error
	code := 0
	switch verb {
	case "install":
		err = e.install(*system, file)
	case "uninstall":
		err = e.uninstall(*system)
	case "status":
		code, err = e.status(*system)
	}
	if err != nil {
		fmt.Fprintf(e.stderr, "Error: %v\n", err)
		if n := (*noUserSession)(nil); errors.As(err, &n) {
			fmt.Fprintf(e.stderr, "Next: %s\n", n.next)
		}
		return 1
	}
	return code
}

// spec is the job for this machine: the user's, or (system) the system
// job run as the sudo user. upFile "" is the default daemon.yaml.
func (e env) spec(system bool, upFile string) (Spec, error) {
	u, err := e.self()
	if err != nil {
		return Spec{}, err
	}
	if system {
		if e.euid != 0 {
			return Spec{}, errNotRoot
		}
		name := e.getenv("SUDO_USER")
		if name == "" {
			return Spec{}, errNotRoot
		}
		if u, err = e.lookup(name); err != nil {
			// A build without cgo reads /etc/passwd, which a Mac's
			// accounts are not in: sudo's HOME and SUDO_UID say the same.
			h := e.getenv("HOME")
			if h == "" || h == "/var/root" || h == "/root" {
				return Spec{}, fmt.Errorf("the account %s: %w", name, err)
			}
			u = &user.User{Username: name, HomeDir: h, Uid: e.getenv("SUDO_UID"), Gid: e.getenv("SUDO_GID")}
		}
	}
	config := e.getenv("NFLTR_CONFIG")
	if config == "" {
		config = filepath.Join(u.HomeDir, ".config", "nfltr", "nfltr.json") // cliconfig.ConfigPath's default, for u
		if !system {
			config = cliconfig.ConfigPath()
		}
	}
	if config, err = filepath.Abs(config); err != nil {
		return Spec{}, err
	}
	if upFile == "" {
		upFile = filepath.Join(filepath.Dir(config), "daemon.yaml")
	}
	if upFile, err = filepath.Abs(upFile); err != nil {
		return Spec{}, err
	}
	exe, err := e.exe()
	if err != nil {
		return Spec{}, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return Spec{}, fmt.Errorf("the account %s: user id %q: %w", u.Username, u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return Spec{}, fmt.Errorf("the account %s: group id %q: %w", u.Username, u.Gid, err)
	}
	s := Spec{GOOS: e.goos, System: system, Exe: exe, Config: config, UpFile: upFile, Home: u.HomeDir, User: u.Username, UID: uid, GID: gid}
	if !system { // $HOME, as launchd and systemd give the user's job, and as Installed reads it
		s.XDGConfig = e.getenv("XDG_CONFIG_HOME")
		if h := e.getenv("HOME"); h != "" {
			s.Home = h
		}
	}
	return s, nil
}

func (e env) install(system bool, file string) error {
	s, err := e.spec(system, file)
	if err != nil {
		return err
	}
	j, err := Plan(s)
	if err != nil {
		return err
	}
	if file == "" {
		if err := e.writeUpFile(s); err != nil {
			return err
		}
	}
	if e.validate != nil {
		if err := e.validate(s.UpFile); err != nil {
			return fmt.Errorf("%s: %w (the service would stop at once)", s.UpFile, err)
		}
	}
	if err := notOurs(j.Path); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(j.Path), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only (LaunchAgents, systemd/user; the system ones exist)
		return err
	}
	before, berr := os.ReadFile(j.Path)
	if err := os.WriteFile(j.Path, j.Body, 0o644); err != nil { // #nosec G306 -- launchd and systemd read job files; they hold no secret
		return err
	}
	_, _ = e.run(j.Stop) // a reinstall: the job loaded with the old file
	for i, c := range j.Start {
		if out, err := e.run(c); err != nil {
			if i == 0 { // the manager took nothing: a job file left behind would read as an installed service (Installed)
				if berr == nil {
					_ = os.WriteFile(j.Path, before, 0o644) // #nosec G306 G703 -- as above
				} else {
					_ = os.Remove(j.Path)
				}
			}
			return e.startFailed(s, c, out, err)
		}
	}
	if j.Linger != nil {
		if out, err := e.run(j.Linger); err != nil {
			fmt.Fprintf(e.stderr, "Warning: %s: %v: %s\n  the service runs while %s is logged in; to run it from boot: sudo loginctl enable-linger %s\n", strings.Join(j.Linger, " "), err, strings.TrimSpace(out), s.User, s.User)
		}
	}
	where := j.Log
	if where == "" {
		where = "journalctl --user -u " + unit
		if system {
			where = "journalctl -u " + unit
		}
	}
	fmt.Fprintf(e.stdout, "installed %s\nit runs %s now, at every boot and after any exit\nlog: %s\nnfltr daemon status shows it; nfltr daemon uninstall removes it\n", j.Path, strings.Join(s.argv(), " "), where)
	return nil
}

// writeUpFile writes s's up file (emptyUp) where there is none. A system
// job is installed by root and runs as s.User: the file, and each directory
// made for it, is that user's and no one else's. So is an empty one that an
// earlier install left root's.
func (e env) writeUpFile(s Spec) error {
	give := func(f *os.File) error {
		if !s.System {
			return nil
		}
		return e.chown(f, s.UID, s.GID)
	}
	// The user can change these directories while root works in them. So a
	// file is read and given through one handle, and what is made is opened
	// through top, which no link leads out of.
	if f, err := os.Open(s.UpFile); err == nil {
		b, err := io.ReadAll(f)
		if err == nil && string(b) == emptyUp {
			err = give(f)
		}
		return errors.Join(err, f.Close())
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var made []string // the innermost first
	dir := filepath.Dir(s.UpFile)
	top := dir
	for ; top != filepath.Dir(top); top = filepath.Dir(top) {
		if _, err := os.Stat(top); err == nil {
			break
		}
		made = append(made, top)
	}
	root, err := os.OpenRoot(top)
	if err != nil {
		return err
	}
	defer root.Close()
	in := func(path string) string { return strings.TrimPrefix(path[len(top):], string(filepath.Separator)) }
	if len(made) > 0 {
		if err := root.MkdirAll(in(dir), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
			return err
		}
	}
	f, err := root.OpenFile(in(s.UpFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(emptyUp)
	if err := errors.Join(err, give(f), f.Close()); err != nil {
		return err
	}
	for _, name := range made {
		d, err := root.Open(in(name))
		if err != nil {
			return err
		}
		if err := errors.Join(give(d), d.Close()); err != nil {
			return err
		}
	}
	return nil
}

// notOurs refuses a job file at path that install did not write: another
// program's nfltr.service (a relay host's own unit) is never replaced or
// removed. A missing file is fine.
func notOurs(path string) error {
	b, err := os.ReadFile(path) // #nosec G304 -- the job file path install itself builds (launchd/systemd unit path), read to check it is ours
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if bytes.Contains(b, []byte("(nfltr daemon)")) || bytes.Contains(b, []byte("<string>"+Label+"</string>")) {
		return nil
	}
	return fmt.Errorf("%s is not nfltr daemon's job: it is left as it is (move it away to install nfltr daemon here)", path)
}

func (e env) uninstall(system bool) error {
	s, err := e.spec(system, "")
	if err != nil {
		return err
	}
	j, err := Plan(s)
	if err != nil {
		return err
	}
	if _, err := os.Stat(j.Path); errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(e.stdout, "nfltr is not installed as a service on this machine")
		return nil
	}
	if err := notOurs(j.Path); err != nil {
		return err
	}
	_, _ = e.run(j.Stop) // its process stops with it
	if err := os.Remove(j.Path); err != nil {
		return err
	}
	for _, c := range j.Forget {
		_, _ = e.run(c)
	}
	fmt.Fprintf(e.stdout, "removed %s; its process is stopped (%s and the log stay)\n", j.Path, s.UpFile)
	return nil
}

func (e env) status(system bool) (int, error) {
	s, err := e.spec(system, "")
	if err != nil {
		return 0, err
	}
	j, err := Plan(s)
	if err != nil {
		return 0, err
	}
	body, err := os.ReadFile(j.Path)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(e.stdout, NotInstalled)
		return ExitNotInstalled, nil
	}
	if err != nil {
		return 0, err
	}
	out, err := e.run(j.Status)
	running := err == nil && (j.Running == "" || strings.Contains(out, j.Running))
	state, code := "yes", 0
	if !running {
		state, code = "no (nfltr daemon install starts it again; its log says why it stopped)", ExitNotRunning
	}
	fmt.Fprintf(e.stdout, "job      %s\nrunning  %s\ncommand  %s\n", j.Path, state, command(s.GOOS, body))
	if j.Log != "" {
		fmt.Fprintf(e.stdout, "log      %s\n", j.Log)
	}
	return code, nil
}

// command is the command line a job file runs: its ExecStart, or its
// ProgramArguments joined.
func command(goos string, body []byte) string {
	b := string(body)
	if goos == "linux" {
		for _, l := range strings.Split(b, "\n") {
			if v, ok := strings.CutPrefix(l, "ExecStart="); ok {
				return v
			}
		}
		return "?"
	}
	_, args, _ := strings.Cut(b, "<array>")
	args, _, _ = strings.Cut(args, "</array>")
	var words []string
	for _, l := range strings.Split(args, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "<string>"); ok {
			words = append(words, strings.TrimSuffix(v, "</string>"))
		}
	}
	return strings.Join(words, " ")
}

// Restart restarts an installed service on the binary nfltr update just
// wrote; nothing when none is installed. A system job needs root: the
// warning names the command.
func Restart(stderr io.Writer) {
	e := defaultEnv()
	e.stderr = stderr
	e.restart()
}

func (e env) restart() {
	for _, system := range []bool{false, true} {
		s, err := e.spec(false, "")
		if err != nil {
			return
		}
		s.System = system
		j, err := Plan(s)
		if err != nil {
			return
		}
		if _, err := os.Stat(j.Path); err != nil {
			continue
		}
		if out, err := e.run(j.Restart); err != nil {
			fix := strings.Join(j.Restart, " ")
			if system {
				fix = "sudo " + fix
			}
			fmt.Fprintf(e.stderr, "Warning: the nfltr daemon still runs the old binary: %v: %s\n  restart it: %s\n", err, strings.TrimSpace(out), fix)
			continue
		}
		fmt.Fprintf(e.stderr, "restarted the nfltr daemon on the new binary (%s)\n", j.Path)
	}
}
