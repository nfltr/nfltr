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
)

// codeLab is an organisation's machine web with its inbox on, one that sends
// to it, cli, and a share relay that its codes are made at.
type codeLab struct {
	r        *relay
	cli, nas *inboxMachine
	in, src  string
	report   string
	codes    []string
}

// newCodeLab is one whose report is size bytes.
func newCodeLab(t *testing.T, size int) *codeLab {
	t.Helper()
	r := startNF1Relay(t, "NF1_SOURCE_MAX=0", "NF1_SOURCE_RATE=0", "NF1_OPEN_RATE=0", "NF1_ANON_ENABLED=true", "ANON_SHARE_ENABLED=true", "TCP_ENABLED=true",
		"NF1_ANON_SHARE_RATE=41943040") // 40 MiB/s: a fast machine has 200 MiB through the relay before a direct path is up
	r.rig = append(r.rig, "NFLTR_TEST_RELAY_LIST="+r.httpAddr(), "NFLTR_TEST_NF1="+r.httpAddr())
	l := &codeLab{r: r, cli: newInboxMachine(t, r, "cli", "db"), nas: newInboxMachine(t, r, "web", "web", "db"), in: filepath.Join(t.TempDir(), "in"), src: t.TempDir()}
	l.report = randomFile(t, l.src, "report.bin", size)
	l.nas.ok(t, "inbox", "on", "--dir", l.in)
	return l
}

func (l *codeLab) eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(40 * time.Second); !f(); time.Sleep(300 * time.Millisecond) { //realclock: real nfltr and relay processes
		if !time.Now().Before(deadline) {
			t.Fatalf("not within 40 s: %s\nnas:\n%s", what, l.nas.log())
		}
	}
}

func (l *codeLab) cp(args ...string) (int, string, string) {
	return l.cli.run(append([]string{"cp", "--server", l.r.httpAddr()}, args...)...)
}

// read is the code in out, and that out is the code and its link alone.
func (l *codeLab) read(t *testing.T, out, errb string) string {
	t.Helper()
	code, link, _ := strings.Cut(strings.TrimSpace(out), "\n")
	if strings.Count(code, "-") != 3 || link != "https://ferry.nfltr.xyz/s#"+code || strings.Contains(errb, code) {
		t.Fatalf("stdout must be the code and its link, stderr without them:\n%s\n%s", out, errb)
	}
	l.codes = append(l.codes, code)
	return code
}

func (l *codeLab) send(t *testing.T, item int) string {
	t.Helper()
	out, _ := l.nas.ok(t, "inbox", "send", strconv.Itoa(item), "--code")
	return l.read(t, out, "")
}

// receive is nfltr receive of code by somebody with no account, with bin; it
// wants the report's bytes when it exits 0, and no file otherwise.
func (l *codeLab) receive(t *testing.T, bin, code string, flags ...string) (int, string) {
	t.Helper()
	c := exec.Command(bin, append([]string{"receive", "--yes", "--to", ".", code}, flags...)...) // #nosec G204 -- the test's own binaries
	c.Dir = t.TempDir()
	for _, kv := range l.r.env("NFLTR_CONFIG="+filepath.Join(t.TempDir(), "nfltr.json"), "HOME="+t.TempDir()) {
		if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
			c.Env = append(c.Env, kv)
		}
	}
	exit, out, errb := ran(c)
	if _, err := os.Stat(filepath.Join(c.Dir, "report.bin")); (err == nil) != (exit == 0) {
		t.Fatalf("exit %d, and the file: %v\n%s%s", exit, err, out, errb)
	}
	if exit == 0 {
		sameTree(t, l.src, c.Dir, "report.bin")
	}
	return exit, out + errb
}

type listedCode struct {
	State, Message string
}

func (l *codeLab) state(t *testing.T, item int) listedCode {
	t.Helper()
	var es []struct {
		Item int         `json:"item"`
		Code *listedCode `json:"code"`
	}
	out, _ := l.nas.ok(t, "inbox", "--json")
	if err := json.Unmarshal([]byte(out), &es); err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if e.Item == item && e.Code != nil {
			return *e.Code
		}
	}
	return listedCode{}
}

func (l *codeLab) refused(t *testing.T, why, code string) {
	t.Helper()
	if exit, said := l.receive(t, l.r.bin, code); exit == 0 {
		t.Fatalf("%s: the code still gives the file\n%s", why, said)
	}
}

// TestInboxCode: with the sending machine off, one person with no account
// gets the file by the code that cp --code printed, whole; a second gets
// nothing. A code dies of a wrong try and of nfltr inbox revoke, and gives
// nothing once the file changed. No code is in a log or a list.
func TestInboxCode(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	l := newCodeLab(t, 3_000_000)
	var exit int
	var out, errb string
	l.eventually(t, "cp --code refused, codes being off", func() bool {
		exit, out, errb = l.cp(l.report, "web/inbox", "--code")
		return exit != 0 && strings.Contains(errb, "nfltr inbox on --links")
	})
	if _, err := os.Stat(filepath.Join(l.in, "report.bin")); err == nil || out != "" {
		t.Fatalf("a refused cp --code sent the file, or printed %q", out)
	}
	l.nas.ok(t, "inbox", "on", "--links")
	start := time.Now()
	l.eventually(t, "cp --code", func() bool { exit, out, errb = l.cp(l.report, "web/inbox", "--code"); return exit == 0 })
	t.Logf("cp --code took %s:\n%s", time.Since(start), errb)
	code := l.read(t, out, errb)
	l.cli.stop(t)
	item := l.nas.item(t, "report.bin").Item
	if s := l.state(t, item); s.State != "out" {
		t.Fatalf("the list says %+v, want out", s)
	}
	if again := l.send(t, item); again != code {
		t.Fatal("nfltr inbox send --code of an item whose code is out made another")
	}
	if exit, said := l.receive(t, l.r.bin, code); exit != 0 {
		t.Fatalf("receive: exit %d\n%s\nnas:\n%s", exit, said, l.nas.log())
	}
	l.eventually(t, "the list says downloaded", func() bool { return l.state(t, item).State == "downloaded" })
	l.refused(t, "a second person", code)

	code = l.send(t, item)
	wrong := code[:strings.LastIndex(code, "-")] + "-zoo"
	if wrong == code {
		wrong = code[:strings.LastIndex(code, "-")] + "-zone"
	}
	l.refused(t, "a wrong code", wrong)
	l.eventually(t, "the list says that a wrong code was tried", func() bool { return strings.Contains(l.state(t, item).Message, "wrong code") })
	l.refused(t, "after a wrong try", code)

	code = l.send(t, item)
	l.nas.ok(t, "inbox", "revoke", strconv.Itoa(item))
	if s := l.state(t, item); s.State != "ended" {
		t.Fatalf("the list says %+v, want ended", s)
	}
	l.refused(t, "after nfltr inbox revoke", code)

	code = l.send(t, item)
	f := filepath.Join(l.in, "report.bin")
	b, err := os.ReadFile(f) // #nosec G304 -- the test's own file
	if err != nil {
		t.Fatal(err)
	}
	for i := range b {
		b[i] ^= 1
	}
	if err := os.WriteFile(f, b, 0o600); err != nil {
		t.Fatal(err)
	}
	l.refused(t, "after the file changed", code)
	l.eventually(t, "the changed file ends the code", func() bool { return l.state(t, item).State == "failed" })
	if exit, _, errb := l.nas.run("inbox", "send", strconv.Itoa(item), "--code"); exit == 0 || !strings.Contains(errb, "was changed since it arrived") {
		t.Fatalf("a code for a changed item: exit %d\n%s", exit, errb)
	}

	list, _ := l.nas.ok(t, "inbox")
	js, _ := l.nas.ok(t, "inbox", "--json")
	logs, _ := os.ReadFile(filepath.Join(filepath.Dir(l.nas.config), "daemon.log"))
	kept, _ := os.ReadFile(filepath.Join(filepath.Dir(l.nas.config), "inbox", strconv.Itoa(item)+".log"))
	if !strings.Contains(string(logs), "a code ended") || !strings.Contains(string(kept), "wrong code") || l.r.proc.output() == "" {
		t.Fatalf("a log says nothing of the codes, so it proves nothing:\nnas: %s\nitem: %s", logs, kept)
	}
	for _, c := range l.codes {
		_, words, _ := strings.Cut(c, "-")
		for where, s := range map[string]string{"the list": list, "--json": js, "nas's log": string(logs), "the item's log": string(kept), "the relay's log": l.r.proc.output()} {
			if strings.Contains(s, words) {
				t.Fatalf("a code is in %s", where)
			}
		}
	}
	t.Logf("nfltr inbox:\n%s", list)
}

// TestInboxCodeRestart: a code goes with the service that shares it. The list
// says so while the service is gone and after it is back, the code gives
// nothing, and a new one works.
func TestInboxCodeRestart(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	l := newCodeLab(t, 3_000_000)
	l.eventually(t, "cp", func() bool { exit, _, _ := l.cp(l.report, "web/inbox"); return exit == 0 })
	item := l.nas.item(t, "report.bin").Item
	code := l.send(t, item)
	l.nas.stop(t)
	if s := l.state(t, item); s.State != "failed" || !strings.Contains(s.Message, "stopped or was started again") {
		t.Fatalf("with the service gone the list says %+v", s)
	}
	if exit, _, errb := l.nas.run("inbox", "send", strconv.Itoa(item), "--code"); exit == 0 || !strings.Contains(errb, "nfltr daemon install") {
		t.Fatalf("a code with no service: exit %d\n%s", exit, errb)
	}
	if exit, out, errb := ran(l.nas.cmd("daemon", "install")); exit != 0 {
		t.Fatalf("start nas's service again: exit %d\n%s%s", exit, out, errb)
	}
	var out, errb string
	l.eventually(t, "a code after the restart", func() bool {
		var exit int
		exit, out, errb = l.nas.run("inbox", "send", strconv.Itoa(item), "--code")
		return exit == 0
	})
	second := l.read(t, out, errb)
	l.refused(t, "after a restart", code)
	if exit, said := l.receive(t, l.r.bin, second); exit != 0 {
		t.Fatalf("the new code: exit %d\n%s", exit, said)
	}
}

// TestInboxCodeStoreEngine: the engine of the apps in the stores (the nfltr
// of the apps in the stores, NFLTR_SKEW_OLD) receives an inbox's code
// whole, on a direct path and with --relay-only.
func TestInboxCodeStoreEngine(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	old := os.Getenv("NFLTR_SKEW_OLD")
	if old == "" {
		t.Skip("NFLTR_SKEW_OLD names the pinned engine's nfltr")
	}
	l := newCodeLab(t, 200<<20) // 5 s through the relay (newCodeLab): the direct path is up before
	l.eventually(t, "cp", func() bool { exit, _, _ := l.cp(l.report, "web/inbox"); return exit == 0 })
	item := l.nas.item(t, "report.bin").Item
	for _, flags := range [][]string{nil, {"--relay-only"}} {
		exit, said := l.receive(t, old, l.send(t, item), flags...)
		if exit != 0 || len(flags) == 0 && !strings.Contains(said, "Direct connection") || len(flags) > 0 && strings.Contains(said, "Direct connection") {
			t.Fatalf("receive %v: exit %d\n%s\nnas:\n%s", flags, exit, said, l.nas.log())
		}
		l.eventually(t, "the list says downloaded", func() bool { return l.state(t, item).State == "downloaded" })
	}
}
