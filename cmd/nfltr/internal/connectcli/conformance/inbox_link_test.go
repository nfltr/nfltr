// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package conformance

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/relay/client/capaddr"
)

// inboxMachine is a machine of its own: config, home, and its service run by
// the fake service manager.
type inboxMachine struct {
	*relay
	home, path string
	config     string
}

func newInboxMachine(t *testing.T, r *relay, name string, groups ...string) *inboxMachine {
	t.Helper()
	m := &inboxMachine{relay: r.as(t, name, groups...), home: t.TempDir()}
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	fake := t.TempDir()
	for _, b := range []string{"launchctl", "systemctl", "loginctl"} {
		if err := os.Symlink(filepath.Join(root, "scripts", "lib", "fake-service-manager.sh"), filepath.Join(fake, b)); err != nil {
			t.Fatal(err)
		}
	}
	m.path = "PATH=" + fake + string(os.PathListSeparator) + filepath.Dir(r.bin) + string(os.PathListSeparator) + os.Getenv("PATH")
	for _, e := range m.env() {
		if v, ok := strings.CutPrefix(e, "NFLTR_CONFIG="); ok {
			m.config = v
		}
	}
	t.Cleanup(func() { m.stop(t) })
	return m
}

func (m *inboxMachine) cmd(args ...string) *exec.Cmd {
	c := m.nfltr(args...)
	c.Env = append(c.Env, "NFLTR_TEST_FAKE_ENCLAVE=1", "HTTP_SERVER_ADDR=https://"+m.httpAddr(), "HOME="+m.home, m.path)
	return c
}

// run is nfltr args on m: its exit code, stdout and stderr.
func (m *inboxMachine) run(args ...string) (int, string, string) {
	return ran(m.cmd(args...))
}

func ran(c *exec.Cmd) (int, string, string) {
	var out, errb strings.Builder
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	return exitCode(err), out.String(), errb.String()
}

func (m *inboxMachine) ok(t *testing.T, args ...string) (string, string) {
	t.Helper()
	code, out, errb := m.run(args...)
	if code != 0 {
		t.Fatalf("nfltr %v: exit %d\n%s%s\nits service:\n%s", args, code, out, tail(errb, 10), m.log())
	}
	return out, errb
}

func (m *inboxMachine) log() string {
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(m.config), "daemon.log")) // #nosec G304 -- the test's own file
	return tail(string(b), 30)
}

// stop ends m's service, as a machine that is switched off, and waits.
func (m *inboxMachine) stop(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(filepath.Dir(m.config), "fake-daemon.pid"))
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	_ = p.Kill()
	c := exec.Command("sh", "-c", `while kill -0 "$1" 2>/dev/null; do sleep 0.05; done`, "sh", strconv.Itoa(pid)) // #nosec G204 -- the test's own pid
	if err := c.Run(); err != nil {
		t.Logf("wait for the service %d: %v", pid, err)
	}
}

type listedItem struct {
	Item   int    `json:"item"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Sent   []struct {
		To string `json:"to"`
	} `json:"sent"`
	Link *struct {
		State     string `json:"state"`
		Downloads int    `json:"downloads"`
	} `json:"link"`
}

func (m *inboxMachine) item(t *testing.T, name string) listedItem {
	t.Helper()
	out, _ := m.ok(t, "inbox", "--json")
	var es []listedItem
	if err := json.Unmarshal([]byte(out), &es); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, e := range es {
		if e.Name == name {
			return e
		}
	}
	t.Fatalf("no item %s: %s", name, out)
	return listedItem{}
}

// sameTree wants each file of a in b, by its checksum.
func sameTree(t *testing.T, a, b string, names ...string) {
	t.Helper()
	for _, n := range names {
		if sha256File(t, filepath.Join(a, n)) != sha256File(t, filepath.Join(b, n)) {
			t.Fatalf("%s differs in %s", n, b)
		}
	}
}

// TestInboxLinkAndSend: three machines, and one with no account. cli
// sends one file, several and a directory to nas/inbox, the file with
// --link; nas sends each on to lap/inbox, whole; with cli gone and nas's
// service started again, the link still downloads, by nfltr receive and by
// nfltr-send receive, with no account; ended and expired, it is refused, and
// a new one works.
func TestInboxLinkAndSend(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	// Every machine here is 127.0.0.1: the caps per source address are off.
	r := startNF1Relay(t, "NF1_SOURCE_MAX=0", "NF1_SOURCE_RATE=0", "NF1_OPEN_RATE=0")
	cli, nas, lap := newInboxMachine(t, r, "cli", "db"), newInboxMachine(t, r, "web", "web", "db"), newInboxMachine(t, r, "lap", "web")
	nasIn, lapIn := filepath.Join(t.TempDir(), "in"), filepath.Join(t.TempDir(), "in")
	nas.ok(t, "inbox", "on", "--dir", nasIn)
	lap.ok(t, "inbox", "on", "--dir", lapIn)

	src := t.TempDir()
	report := randomFile(t, src, "report.bin", 3_000_000)
	a, b := randomFile(t, src, "a.bin", 200_000), randomFile(t, src, "b.bin", 700_000)
	photos := filepath.Join(src, "photos")
	if err := os.MkdirAll(filepath.Join(photos, "2026"), 0o700); err != nil {
		t.Fatal(err)
	}
	randomFile(t, photos, "one.bin", 100_000)
	randomFile(t, filepath.Join(photos, "2026"), "two.bin", 400_000)

	// Links are off until nas's owner allows them: said before a byte goes.
	cp := func(args ...string) (int, string, string) {
		return cli.run(append([]string{"cp", "--server", r.httpAddr()}, args...)...)
	}
	eventually := func(what string, f func() bool) {
		t.Helper()
		for deadline := time.Now().Add(40 * time.Second); !f(); time.Sleep(500 * time.Millisecond) { //realclock: real nfltr and relay processes
			if !time.Now().Before(deadline) {
				t.Fatalf("not within 40 s: %s\nnas:\n%s\nlap:\n%s", what, nas.log(), lap.log())
			}
		}
	}
	var code int
	var out, errb string
	eventually("cp --link refused, links being off", func() bool {
		code, out, errb = cp(report, "web/inbox", "--link")
		return code != 0 && strings.Contains(errb, "nfltr inbox on --links")
	})
	if _, err := os.Stat(filepath.Join(nasIn, "report.bin")); err == nil || out != "" {
		t.Fatalf("a refused cp --link sent the file, or printed %q", out)
	}
	nas.ok(t, "inbox", "on", "--links")
	start := time.Now()
	eventually("cp --link", func() bool { code, out, errb = cp(report, "web/inbox", "--link"); return code == 0 })
	t.Logf("cp --link took %s:\n%s", time.Since(start), errb)
	link := strings.TrimSpace(out)
	if !strings.HasPrefix(link, capaddr.LinkBase+"g1.nf1") || strings.ContainsAny(link, " \n") || strings.Contains(errb, link) {
		t.Fatalf("cp --link: stdout must be the link alone, stderr without it:\n%s", errb)
	}
	if code, _, errb := cp(a, b, "web/inbox"); code != 0 {
		t.Fatalf("cp of two files: exit %d\n%s", code, errb)
	}
	if code, _, errb := cp(photos, "web/inbox"); code != 0 {
		t.Fatalf("cp of a directory: exit %d\n%s", code, errb)
	}

	// Sent on: exactly what each transfer brought.
	for _, name := range []string{"report.bin", "a.bin, b.bin", "photos"} {
		n := strconv.Itoa(nas.item(t, name).Item)
		eventually("inbox send "+name, func() bool {
			code, _, errb = nas.run("inbox", "send", n, "lap", "--server", r.httpAddr())
			return code == 0 || !strings.Contains(errb, "nfltr inbox on") && !strings.Contains(errb, "not_found")
		})
		if code != 0 {
			t.Fatalf("inbox send %s (%s): exit %d\n%s", n, name, code, errb)
		}
		if sent := nas.item(t, name).Sent; len(sent) != 1 || sent[0].To != "lap" {
			t.Fatalf("%s: the list says it was sent to %+v, want lap", name, sent)
		}
	}
	all := []string{"report.bin", "a.bin", "b.bin", "photos/one.bin", "photos/2026/two.bin"}
	sameTree(t, src, lapIn, all...)
	sameTree(t, src, nasIn, all...) // nothing is deleted

	// cli and lap are off, and nas's service starts again.
	cli.stop(t)
	lap.stop(t)
	nas.stop(t)
	guest := func(bin string, link string, args ...string) (int, string, string) {
		c := exec.Command(bin, append(args, "--to", ".")...) // #nosec G204 -- the test's own binaries
		c.Dir = t.TempDir()
		for _, kv := range r.env("NFLTR_CONFIG="+filepath.Join(t.TempDir(), "nfltr.json"), "HOME="+t.TempDir()) {
			if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
				c.Env = append(c.Env, kv)
			}
		}
		c.Stdin = strings.NewReader(link + "\n")
		code, out, errb := ran(c)
		if code == 0 {
			sameTree(t, src, c.Dir, "report.bin")
		}
		return code, out, errb
	}
	receive := func(link string) (int, string, string) { return guest(r.bin, link, "receive", "--yes") }
	if code, _, errb := receive(link); code == 0 || !strings.Contains(errb, "is off or offline now") {
		t.Fatalf("with nas off: exit %d\n%s", code, errb)
	}
	restart := nas.cmd("daemon", "install")
	if code, out, errb := ran(restart); code != 0 {
		t.Fatalf("start nas's service again: exit %d\n%s%s", code, out, errb)
	}
	eventually("a download after the restart", func() bool { code, out, errb = receive(link); return code == 0 })
	t.Logf("nfltr receive: %s%s", out, errb)
	send, _ := nfltrtestbin.Standalone(t)
	if code, out, errb := guest(send, link, "receive"); code != 0 {
		t.Fatalf("nfltr-send receive: exit %d\n%s%s", code, out, errb)
	}
	item := strconv.Itoa(nas.item(t, "report.bin").Item)
	eventually("two downloads counted", func() bool { l := nas.item(t, "report.bin").Link; return l != nil && l.Downloads == 2 })
	if again, _ := nas.ok(t, "inbox", "send", item); strings.TrimSpace(again) != link {
		t.Fatal("nfltr inbox send of an item with a live link gave another")
	}
	plain, _ := nas.ok(t, "inbox", "send", item, "--address") // for a script: the same link, bare
	if plain = strings.TrimSpace(plain); !strings.HasSuffix(link, "."+plain) || !strings.HasPrefix(plain, "nf1") {
		t.Fatal("--address gives another address than the link's")
	}
	if code, out, errb := receive(plain); code != 0 {
		t.Fatalf("nfltr receive of the plain address: exit %d\n%s%s", code, out, errb)
	}

	// Ended: refused; a new link is another one, and works.
	nas.ok(t, "inbox", "revoke", item)
	eventually("the ended link refused", func() bool {
		code, _, errb = receive(link)
		return code != 0 && strings.Contains(errb, "ended by the owner")
	})
	out, _ = nas.ok(t, "inbox", "send", item)
	second := strings.TrimSpace(out)
	if second == link {
		t.Fatal("the new link is the ended one")
	}
	if code, out, errb := receive(second); code != 0 {
		t.Fatalf("the new link: exit %d\n%s%s", code, out, errb)
	}
	if code, _, _ := receive(link); code == 0 {
		t.Fatal("the ended link works again beside the new one")
	}

	// Expired: its time put into the past, as seven days do.
	f := filepath.Join(filepath.Dir(nas.config), "inbox", item+".link")
	raw, err := os.ReadFile(f) // #nosec G304 -- the test's own file
	var l map[string]any
	if err != nil || json.Unmarshal(raw, &l) != nil {
		t.Fatalf("link file: %v", err)
	}
	l["expires"] = time.Now().Add(-time.Minute).UTC()
	raw, _ = json.Marshal(l)
	if err := os.WriteFile(f+".new", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f+".new", f); err != nil {
		t.Fatal(err)
	}
	eventually("the expired link refused", func() bool {
		code, _, errb = receive(second)
		return code != 0 && strings.Contains(errb, "this link has expired")
	})
	if s := nas.item(t, "report.bin").Link.State; s != "expired" {
		t.Fatalf("the list says the link is %s", s)
	}

	// For one device: the first that accepts has it, nas's service started
	// again in between too; the next reads that it was used, and so does nas.
	photosItem := strconv.Itoa(nas.item(t, "photos").Item)
	out, errb = nas.ok(t, "inbox", "send", photosItem, "--once")
	third := strings.TrimSpace(out)
	if !strings.Contains(errb, "for one device") {
		t.Fatalf("inbox send --once says:\n%s", errb)
	}
	first := t.TempDir()
	device := func(dir string) (int, string, string) {
		c := exec.Command(r.bin, "receive", "--yes", "--to", dir) // #nosec G204 -- the test's own binary
		for _, kv := range r.env("NFLTR_CONFIG="+filepath.Join(dir, "..", filepath.Base(dir)+".json"), "HOME="+dir) {
			if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
				c.Env = append(c.Env, kv)
			}
		}
		c.Stdin = strings.NewReader(third + "\n")
		return ran(c)
	}
	if code, out, errb := device(first); code != 0 || !strings.Contains(out, "for one device") {
		t.Fatalf("the first device: exit %d\n%s%s", code, out, errb)
	}
	sameTree(t, src, first, "photos/one.bin", "photos/2026/two.bin")
	nas.stop(t)
	if code, out, errb := ran(nas.cmd("daemon", "install")); code != 0 {
		t.Fatalf("start nas's service again: exit %d\n%s%s", code, out, errb)
	}
	eventually("the used link says so", func() bool {
		code, _, errb = device(t.TempDir())
		return code != 0 && strings.Contains(errb, "already used")
	})

	// The secret is in no log and no list.
	list, _ := nas.ok(t, "inbox")
	js, _ := nas.ok(t, "inbox", "--json")
	logs, _ := os.ReadFile(filepath.Join(filepath.Dir(nas.config), "daemon.log"))
	kept, _ := os.ReadFile(filepath.Join(filepath.Dir(nas.config), "inbox", item+".log"))
	relayLog := r.proc.output()
	for _, l := range []string{link, second, third} {
		for where, s := range map[string]string{"the list": list, "--json": js, "nas's log": string(logs), "the item's log": string(kept), "the relay's log": relayLog} {
			if strings.Contains(s, l[len(l)/2:]) {
				t.Fatalf("a link is in %s", where)
			}
		}
	}
	t.Logf("nfltr inbox:\n%s", list)
}
