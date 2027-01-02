// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// sshHome is a person's home on machine m, whose OpenSSH reads its
// ~/.ssh/config (the real one reads the account's home, not $HOME's).
type sshHome struct {
	m         *relay
	dir, path string
}

func newSSHHome(t *testing.T, m *relay) sshHome {
	t.Helper()
	real, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no OpenSSH client on PATH")
	}
	h := sshHome{m: m, dir: t.TempDir()}
	bin := filepath.Join(h.dir, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nexec '" + real + "' -F \"$HOME/.ssh/config\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o700); err != nil { // #nosec G306 -- the test's own script
		t.Fatal(err)
	}
	h.path = bin + string(os.PathListSeparator) + os.Getenv("PATH")
	return h
}

// run is a command in h; its output is both streams', stdin empty.
func (h sshHome) run(t *testing.T, name string, args ...string) (string, int) {
	t.Helper()
	if name == "ssh" {
		name = filepath.Join(h.dir, "bin", "ssh")
	}
	var out string
	var code int
	_ = stalltest.Try(t, func() error { // a stall uses up the 10 s a session may take to open
		cmd := exec.Command(name, args...) // #nosec G204 -- the test's own arguments
		cmd.Env = h.m.env("HOME="+h.dir, "PATH="+h.path)
		p := startProc(t, filepath.Base(name), cmd)
		code = p.exitCode(t, 60*time.Second)
		if out = p.output(); code != 0 && strings.Contains(out, "deadline exceeded") {
			return errors.New(out)
		}
		return nil
	})
	return out, code
}

func (h sshHome) nfltr(t *testing.T, args ...string) (string, int) {
	t.Helper()
	return h.run(t, h.m.bin, args...)
}

// add saves name; it must work.
func (h sshHome) add(t *testing.T, args ...string) {
	t.Helper()
	if out, code := h.nfltr(t, append([]string{"ssh", "add"}, args...)...); code != 0 || !strings.Contains(out, "Next: ssh "+args[0]) {
		t.Fatalf("nfltr ssh add %v: exit %d\n%s", args, code, out)
	}
}

// config is the directory of h's nfltr files.
func (h sshHome) config(t *testing.T) string {
	t.Helper()
	for _, kv := range h.m.extra {
		if p, ok := strings.CutPrefix(kv, "NFLTR_CONFIG="); ok {
			return filepath.Dir(p)
		}
	}
	t.Fatal("no NFLTR_CONFIG")
	return ""
}

// TestSSHAdd: after nfltr ssh add, OpenSSH itself opens a machine of the
// organisation by the saved name: its host certificate checked with no
// question, though the user's own settings check none, from files made
// anew by then. An entry whose machine was replaced under its name runs
// nothing and says so; a machine with no rule is refused at each
// connection with the next command, before SSH and by the SSH server; a
// machine called add is still reached.
func TestSSHAdd(t *testing.T) {
	t.Parallel() // its own relay and agents
	r := startRelay(t, "TCP_E2EE_POLICY=require")
	web, addM := r.as(t, "web", "web"), r.as(t, "add", "web")
	cli, eve := newSSHHome(t, r.as(t, "cli", "db")), newSSHHome(t, r.as(t, "eve", "ci"))
	key := filepath.Join(cli.dir, "id")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil { // #nosec G204 -- the test's own path
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	for name, m := range map[string]*relay{"web": web, "add": addM} {
		cmd := m.nfltr("serve", "ssh", "--ssh", "--authorized-keys", key+".pub", "--server", "127.0.0.1:"+strconv.Itoa(r.port))
		cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), "NFLTR_SHELL=/bin/sh")
		startProc(t, "serve ssh "+name, cmd).waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, name+"/ssh") })
	}
	if err := os.Mkdir(filepath.Join(cli.dir, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	mine := "Host *\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  IdentitiesOnly yes\n  IdentityFile " + key + "\n"
	writeFile(t, filepath.Join(cli.dir, ".ssh"), "config", mine)

	cli.add(t, "box", "u@web/ssh")
	hello := func(name string) {
		t.Helper()
		if out, code := cli.run(t, "ssh", name, "echo hello from there"); code != 0 || out != "hello from there\n" {
			t.Fatalf("ssh %s: exit %d\n%s", name, code, out)
		}
	}
	hello("box")
	cli.add(t, "other", "add/ssh")
	hello("other")
	if out, code := cli.nfltr(t, "ssh", "add/ssh", "--", "echo", "hello"); code != 0 || !strings.Contains(out, "hello") {
		t.Fatalf("nfltr ssh add/ssh, a machine called add: exit %d\n%s", code, out)
	}
	if b, _ := os.ReadFile(filepath.Join(cli.dir, ".ssh", "config")); strings.Count(string(b), "Include") != 1 || !strings.HasSuffix(string(b), "\n"+mine) {
		t.Errorf("~/.ssh/config:\n%s", b)
	}

	org := filepath.Join(cli.config(t), "org", "machine")
	for _, f := range []string{"ssh_known_hosts", "revoked-hosts.krl"} { // the issuer's key changed, a machine was revoked
		if err := os.WriteFile(filepath.Join(org, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hello("box")

	// The machine that answers as web is another than the one saved.
	entry := filepath.Join(cli.config(t), "ssh", "box.json")
	b, err := os.ReadFile(entry)
	if err != nil || !strings.Contains(string(b), `"m-web"`) {
		t.Fatalf("%s: %v\n%s", entry, err, b)
	}
	writeFile(t, filepath.Dir(entry), "box.json", strings.Replace(string(b), `"m-web"`, `"m-web-before"`, 1))
	out, code := cli.run(t, "ssh", "box", "echo hello")
	if code == 0 || strings.Contains(out, "hello") || !strings.Contains(out, "renamed or replaced") || !strings.Contains(out, "save it again: nfltr ssh rm box, then nfltr ssh add box u@web/ssh") {
		t.Fatalf("ssh to a replaced machine: exit %d\n%s", code, out)
	}
	writeFile(t, filepath.Dir(entry), "box.json", string(b))

	// The SSH server takes no key of this one and no rule names it.
	stranger := strings.Replace(mine, key, filepath.Join(cli.dir, "none"), 1)
	writeFile(t, filepath.Join(cli.dir, ".ssh"), "config", "Include \""+filepath.Join(cli.config(t), "ssh", "config")+"\"\n"+stranger)
	if out, code := cli.run(t, "ssh", "box", "echo hello"); code != 255 || strings.Count(out, "\n  nfltr access allow cli web/ssh") != 1 {
		t.Fatalf("ssh with no rule and no key: exit %d\n%s", code, out)
	}
	if out, _ := cli.nfltr(t, "ssh", "web/ssh", "--", "echo", "hello"); strings.Count(out, "\n  nfltr access allow cli web/ssh") != 1 {
		t.Fatalf("nfltr ssh says the next step other than once:\n%s", out)
	}

	// No rule admits eve to the service: nothing is saved.
	out, code = eve.nfltr(t, "ssh", "add", "box", "web/ssh")
	if code != 10 || !strings.Contains(out, "nfltr access allow <who> web/ssh") {
		t.Fatalf("nfltr ssh add with no rule: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(eve.dir, ".ssh")); err == nil {
		t.Error("a refused add wrote ~/.ssh")
	}

	// Revoked: the entry is there, and the next ssh is refused with the
	// next command, whatever cli's files still say.
	r.org.o.Revoke(t, "cli", time.Now())
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(time.Second) { //realclock: real nfltr and relay processes
		out, code = cli.run(t, "ssh", "other", "echo hello")
		if code == 255 && strings.Contains(out, "nfltr access allow <who> add/ssh") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ssh after the revoke: exit %d\n%s", code, out)
		}
	}
	if out, code := cli.nfltr(t, "ssh", "rm", "box"); code != 0 {
		t.Fatalf("nfltr ssh rm: exit %d\n%s", code, out)
	}
	if out, _ := cli.nfltr(t, "ssh", "ls"); strings.Contains(out, "box") || !strings.Contains(out, "other") {
		t.Errorf("nfltr ssh ls after rm box:\n%s", out)
	}
}

// TestSSHAddAddress: an nf1 address is saved from a file, and OpenSSH opens
// it by name; its text is in one 0600 file of nfltr's and nowhere else: no
// other file, no output, no argument or environment of any process of the
// connection. On the command line it is refused.
func TestSSHAddAddress(t *testing.T) {
	t.Parallel() // its own relay and agent
	sshd := "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		t.Skip("no OpenSSH server")
	}
	r := startNF1Relay(t, "NF1_SOURCE_BURST=100", "NF1_OPEN_BURST=100")
	h := newSSHHome(t, r)
	h.m = &relay{}
	*h.m = *r
	h.m.extra = []string{"NFLTR_CONFIG=" + filepath.Join(h.dir, "nfltr", "config.yaml")} // no account
	for _, k := range []string{"host", "id"} {
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(h.dir, k)).CombinedOutput(); err != nil { // #nosec G204 -- the test's own path
			t.Fatalf("ssh-keygen: %v\n%s", err, out)
		}
	}
	server := serve(t, func(c net.Conn) {
		f, err := c.(*net.TCPConn).File()
		if err != nil {
			return
		}
		defer f.Close() //nolint:errcheck
		cmd := exec.Command(sshd, "-i", "-f", "/dev/null", "-h", filepath.Join(h.dir, "host"),
			"-o", "AuthorizedKeysFile="+filepath.Join(h.dir, "id.pub"), "-o", "StrictModes=no", "-o", "UsePAM=no", "-o", "PidFile=none") // #nosec G204 -- the test's own arguments
		cmd.Stdin, cmd.Stdout = f, f
		_ = cmd.Run()
	})
	addrFile := filepath.Join(t.TempDir(), "ssh.addr")
	serveCmd := r.nfltr("serve", "ssh", "--agent", "nfa", "--address", "--address-file", addrFile, "--forward", "127.0.0.1:"+strconv.Itoa(server.port()), "--server", "127.0.0.1:"+strconv.Itoa(r.port))
	serveCmd.Env = append(serveCmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), r.own(t, filepath.Join(t.TempDir(), "nfltr.json")))
	startProc(t, "serve", serveCmd).waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "nfa/ssh") && strings.Contains(out, "SERVICE") })
	b, err := os.ReadFile(addrFile)
	if err != nil {
		t.Fatal(err)
	}
	addr := strings.TrimSpace(string(b))

	if out, code := h.nfltr(t, "ssh", "add", "lab", addr); code != 1 || strings.Contains(out, addr) || !strings.Contains(out, "--address-file") {
		t.Fatalf("an address as an argument: exit %d\n%s", code, strings.ReplaceAll(out, addr, "<THE ADDRESS>"))
	}
	saved, code := h.nfltr(t, "ssh", "add", "lab", "--address-file", addrFile)
	if code != 0 || strings.Contains(saved, addr) {
		t.Fatalf("nfltr ssh add lab: exit %d, or the address printed\n%s", code, strings.ReplaceAll(saved, addr, "<THE ADDRESS>"))
	}
	first := []string{"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", filepath.Join(h.dir, "id"), "-o", "UserKnownHostsFile=" + filepath.Join(h.dir, "known"), "lab"}
	if out, code := h.run(t, "ssh", append(first, "true")...); code != 255 || !strings.Contains(out, "Host key verification failed") {
		t.Fatalf("the first connection asked nothing: exit %d\n%s", code, out)
	}
	pub, err := os.ReadFile(filepath.Join(h.dir, "host.pub"))
	if err != nil {
		t.Fatal(err)
	}
	alias := ""
	dump, _ := h.run(t, "ssh", "-G", "lab")
	for line := range strings.Lines(dump) {
		if a, ok := strings.CutPrefix(line, "hostkeyalias "); ok {
			alias = strings.TrimSpace(a)
		}
	}
	writeFile(t, h.dir, "known", alias+" "+string(pub)) // the answer: yes
	// While it runs, no process shows the address.
	ssh := exec.Command(filepath.Join(h.dir, "bin", "ssh"), append(first, "echo up; cat")...) // #nosec G204 -- the test's own arguments
	ssh.Env = h.m.env("HOME="+h.dir, "PATH="+h.path)
	stdin, err := ssh.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	live := startProc(t, "ssh", ssh)
	live.waitFor(t, 60*time.Second, func(out string) bool { return strings.Contains(out, "up\n") })
	proxies := 0
	files, _ := filepath.Glob("/proc/[0-9]*/*")
	for _, f := range files {
		if b := filepath.Base(f); b != "cmdline" && b != "environ" {
			continue
		}
		b, _ := os.ReadFile(f) // #nosec G304 -- a process that ended, or is another user's, reads empty
		if strings.Contains(string(b), addr) {
			t.Errorf("%s holds the address", f)
		}
		if strings.HasSuffix(string(b), "\x00ssh\x00proxy\x00lab\x00") {
			proxies++
		}
	}
	if proxies == 0 && runtime.GOOS == "linux" {
		t.Error("no process nfltr ssh proxy lab: the check looked at nothing")
	}
	_ = stdin.Close()
	if code := live.exitCode(t, 60*time.Second); code != 0 || strings.Contains(live.output(), addr) {
		t.Fatalf("ssh lab: exit %d\n%s", code, strings.ReplaceAll(live.output(), addr, "<THE ADDRESS>"))
	}
	err = filepath.WalkDir(h.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(path) // #nosec G122 G304 -- the test's own directory
		if err != nil || !strings.Contains(string(b), addr) {
			return err
		}
		if fi, _ := d.Info(); filepath.Base(path) != "lab.addr" || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s (%v) holds the address", path, fi.Mode())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
