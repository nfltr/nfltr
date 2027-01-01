// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package conformance

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

// outsideMachine is a machine in no organisation, with nfltr-send alone.
type outsideMachine struct {
	r      *relay
	home   string
	config string
}

func newOutsideMachine(t *testing.T, r *relay) *outsideMachine {
	h := t.TempDir()
	return &outsideMachine{r: r, home: h, config: filepath.Join(h, "nfltr", "nfltr.json")}
}

func (m *outsideMachine) cmd(t *testing.T, args ...string) *exec.Cmd {
	send, _ := nfltrtestbin.Standalone(t)
	c := exec.Command(send, args...) // #nosec G204 -- the test's own binary
	c.Dir = m.home
	for _, kv := range m.r.env("NFLTR_CONFIG="+m.config, "HOME="+m.home) {
		if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
			c.Env = append(c.Env, kv)
		}
	}
	return c
}

// pairAt pairs phone with nas's inbox, whose owner is at its terminal and
// presses Enter once too early, which pairs nobody. It is what phone calls nas.
func pairAt(t *testing.T, nas *inboxMachine, phone *outsideMachine, name string, eventually func(string, func() bool)) (called string) {
	t.Helper()
	argv := []string{nas.bin, "inbox", "pair"}
	if runtime.GOOS == "linux" {
		argv = []string{"script", "-qec", "'" + nas.bin + "' inbox pair", "/dev/null"}
	} else {
		argv = append([]string{"script", "-q", "/dev/null"}, argv...)
	}
	pair := nas.cmd("inbox", "pair")
	at := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- the test's own binary
	at.Env, at.Dir = pair.Env, nas.home
	keys, err := at.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	shown := startProc(t, "nfltr inbox pair", at)
	text := regexp.MustCompile(`https://\S+/d#\S+`)
	eventually("a QR", func() bool { return text.MatchString(shown.output()) })
	_, _ = io.WriteString(keys, "\n")
	time.Sleep(300 * time.Millisecond) //realclock: a real nfltr process
	reads := phone.cmd(t, "pair", "--name", name, text.FindString(shown.output()))
	pressed := make(chan struct{})
	go func() {
		defer close(pressed)
		for !strings.Contains(shown.output(), "read the QR") {
			time.Sleep(50 * time.Millisecond) //realclock: a real nfltr process
		}
		time.Sleep(300 * time.Millisecond) //realclock: a real nfltr process
		if strings.Contains(shown.output(), "Paired: ") {
			t.Errorf("paired by an Enter from before the question:\n%s", shown.output())
		}
		_, _ = io.WriteString(keys, "\n")
	}()
	if code, out, errb := ran(reads); code != 0 || !strings.Contains(errb, "--to ") {
		t.Fatalf("nfltr-send pair: exit %d\n%s%s\nnas:\n%s", code, out, errb, shown.output())
	}
	<-pressed
	eventually("nas says it paired", func() bool { return strings.Contains(shown.output(), "Paired: "+name+" (") })
	kept, err := os.ReadFile(filepath.Join(filepath.Dir(phone.config), "inboxes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var paired map[string]any
	if err := json.Unmarshal(kept, &paired); err != nil || len(paired) != 1 {
		t.Fatalf("%v: %d inboxes", err, len(paired))
	}
	for called = range paired {
	}
	host, _ := os.Hostname()
	if host, _, _ = strings.Cut(host, "."); runtime.GOOS == "linux" && host != "localhost" && called != host {
		t.Errorf("the phone calls the computer %q, want its host name %q, not the organisation's", called, host)
	}
	return called
}

// TestInboxGrants: two machines of no organisation send into nas/inbox: one
// with a link, one paired with a QR at nas's terminal. A receipt has the hash
// of what landed, in a directory of the grant's own; a copy of what the paired
// one keeps is worth nothing on the other; both ways last over a restart of
// nas's service, and end when revoked, told so; no address is in a list or a
// log.
func TestInboxGrants(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	r := startNF1Relay(t, "NF1_SOURCE_MAX=0", "NF1_SOURCE_RATE=0", "NF1_OPEN_RATE=0", "ANON_SHARE_ENABLED=true")
	nas := newInboxMachine(t, r, "web", "web")
	in := filepath.Join(t.TempDir(), "in")
	nas.ok(t, "inbox", "on", "--dir", in)
	src := t.TempDir()
	randomFile(t, src, "report.bin", 3_000_000)
	randomFile(t, src, "scan.bin", 400_000)
	report, scan := filepath.Join(src, "report.bin"), filepath.Join(src, "scan.bin")
	eventually := func(what string, f func() bool) {
		t.Helper()
		for deadline := time.Now().Add(40 * time.Second); !f(); time.Sleep(300 * time.Millisecond) { //realclock: real nfltr and relay processes
			if !time.Now().Before(deadline) {
				t.Fatalf("not within 40 s: %s\nnas:\n%s", what, nas.log())
			}
		}
	}
	var code int
	var out, errb string

	// A link.
	eventually("nfltr inbox link", func() bool { code, out, errb = nas.run("inbox", "link", "Support"); return code == 0 })
	link := strings.TrimSpace(out)
	if !strings.HasPrefix(link, "https://ferry.nfltr.xyz/i#p1.nf1") || strings.Contains(errb, link) {
		t.Fatalf("stdout must be the link alone:\n%s", errb)
	}
	guest, phone := newOutsideMachine(t, r), newOutsideMachine(t, r)
	receipt := regexp.MustCompile(`^g1-[0-9a-f]{8} [0-9a-f]{64}\n$`)
	eventually("a send with the link", func() bool { code, out, errb = ran(guest.cmd(t, "send", link, report)); return code == 0 })
	if !receipt.MatchString(out) || strings.Contains(errb, link[len(link)/2:]) {
		t.Fatalf("the receipt %q\n%s", out, errb)
	}
	t.Logf("nfltr-send send: %s%s", out, errb)
	landed := func(grant, name string) string {
		t.Helper()
		got, _ := filepath.Glob(filepath.Join(in, grant+" *", "* "+out[len(grant)+1:len(grant)+9], name))
		if len(got) != 1 {
			t.Fatalf("%s of %s: %v", name, grant, got)
		}
		if st, err := os.Stat(got[0]); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%v %v", st.Mode(), err)
		}
		return got[0]
	}
	if sha256File(t, landed("g1", "report.bin")) != sha256File(t, report) {
		t.Fatal("report.bin differs")
	}
	first := out
	if code, out, errb = ran(guest.cmd(t, "send", link, report)); code != 0 || out != first {
		t.Fatalf("the same again: exit %d, %q\n%s", code, out, errb)
	}

	// A device, paired at nas's terminal.
	called := pairAt(t, nas, phone, "Anna's phone", eventually)
	eventually("a send of the paired device", func() bool { code, out, errb = ran(phone.cmd(t, "send", "--to", called, scan)); return code == 0 })
	if sha256File(t, landed("g2", "scan.bin")) != sha256File(t, scan) {
		t.Fatal("scan.bin differs")
	}
	// What the phone keeps of the inbox, on another machine.
	kept, err := os.ReadFile(filepath.Join(filepath.Dir(phone.config), "inboxes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(guest.config), "inboxes.json"), kept, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errb = ran(guest.cmd(t, "send", "--to", called, scan)); code != 4 || !strings.Contains(errb, "not paired") {
		t.Fatalf("a copy of the pairing: exit %d\n%s", code, errb)
	}

	// nas's service starts again.
	nas.stop(t)
	if c, out, errb := ran(nas.cmd("daemon", "install")); c != 0 {
		t.Fatalf("start nas's service again: exit %d\n%s%s", c, out, errb)
	}
	eventually("the link after a restart", func() bool { code, out, errb = ran(guest.cmd(t, "send", link, scan)); return code == 0 })
	eventually("the device after a restart", func() bool { code, out, errb = ran(phone.cmd(t, "send", "--to", called, report)); return code == 0 })

	// The end of each.
	for _, c := range []struct {
		grant string
		send  func() *exec.Cmd
		next  string
	}{
		{"g1", func() *exec.Cmd { return guest.cmd(t, "send", link, src) }, "nfltr inbox link"},
		{"g2", func() *exec.Cmd { return phone.cmd(t, "send", "--to", called, src) }, "nfltr inbox pair"},
	} {
		if said, _ := nas.ok(t, "inbox", "revoke", c.grant); !strings.Contains(said, c.next) {
			t.Fatalf("revoke %s: %s", c.grant, said)
		}
		if code, out, errb = ran(c.send()); code != 4 || out != "" || !strings.Contains(errb, "ended this permission") {
			t.Fatalf("%s revoked: exit %d %q\n%s", c.grant, code, out, errb)
		}
		t.Logf("%s revoked: %s", c.grant, errb)
	}
	list, _ := nas.ok(t, "inbox", "grants")
	js, _ := nas.ok(t, "inbox", "grants", "--json")
	items, _ := nas.ok(t, "inbox", "--json")
	logs, _ := os.ReadFile(filepath.Join(filepath.Dir(nas.config), "daemon.log"))
	var paired map[string]struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(kept, &paired); err != nil || paired[called].Address == "" {
		t.Fatalf("%v: %s", err, kept)
	}
	for _, secret := range []string{link, paired[called].Address} {
		for where, s := range map[string]string{"the list": list, "--json": js, "the items": items, "nas's log": string(logs), "the relay's log": r.proc.output()} {
			if strings.Contains(s, secret[len(secret)/2:]) {
				t.Fatalf("an address is in %s", where)
			}
		}
	}
	t.Logf("nfltr inbox grants:\n%s", list)
}
