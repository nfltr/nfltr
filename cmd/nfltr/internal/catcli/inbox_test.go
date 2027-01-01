// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
	"github.com/nfltr/nfltr/send/xfer"
)

// inboxRun runs nfltr inbox args: its exit, stdout and stderr.
func inboxRun(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := inboxCmd(args, &out, &errb)
	return code, out.String(), errb.String()
}

// inboxMachine is a config dir of its own, this machine enrolled as
// web-1 when enrol (transportcli.OrgMachine is the process's first: web-1
// as TestServeSSHAgentIsTheOrganisationName's).
func inboxMachine(t *testing.T, enrol bool) {
	t.Helper()
	dir, err := os.MkdirTemp(machines, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "nfltr", "nfltr.json")
	t.Setenv("NFLTR_CONFIG", cfg)
	t.Setenv("HOME", t.TempDir())
	installs := 0
	oi, od := daemonInstalled, daemonInstall
	daemonInstalled = func() bool { return installs > 0 }
	daemonInstall = func(io.Writer) error { installs++; return nil }
	t.Cleanup(func() { daemonInstalled, daemonInstall = oi, od })
	if enrol {
		now := time.Now()
		orgmachinetest.New(t, now).Enrol(t, orgmachine.Dir(filepath.Dir(cfg)), "web-1", now, "web")
	}
}

// Receiving files is a security decision: off by default, and on only on
// a machine of an organisation (end to end, the access rules admit); the
// refusal names the command that fixes it and changes nothing.
func TestInboxOnNeedsAnOrganisation(t *testing.T) {
	inboxMachine(t, false)
	code, _, stderr := inboxRun("on")
	if code != 1 || !strings.Contains(stderr, "nfltr join") {
		t.Fatalf("exit %d, stderr %q; want 1 naming nfltr join", code, stderr)
	}
	if cliconfig.InboxDir() != "" {
		t.Fatal("a refused nfltr inbox on turned the inbox on")
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("HOME"), "Downloads", "nfltr")); err == nil {
		t.Fatal("a refused nfltr inbox on made the directory")
	}
	if code, stdout, _ := inboxRun(); code != 0 || !strings.Contains(stdout, "nfltr inbox on") {
		t.Fatalf("list with the inbox off: exit %d, %q; want the step that turns it on", code, stdout)
	}
}

// on makes the default directory 0700 and says the next step; a re-run is
// the same; off says what stays and how to turn it on again; off again is
// no change.
func TestInboxOnOff(t *testing.T) {
	inboxMachine(t, true)
	want := filepath.Join(os.Getenv("HOME"), "Downloads", "nfltr")
	for range 2 {
		code, stdout, stderr := inboxRun("on")
		if code != 0 || !strings.Contains(stdout, "web-1/inbox") || !strings.Contains(stdout, "nfltr cp <file> web-1/inbox") || !strings.Contains(stdout, "daemon") {
			t.Fatalf("on: exit %d, %q %q", code, stdout, stderr)
		}
	}
	if fi, err := os.Stat(want); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("inbox dir %v %v; want 0700", fi, err)
	}
	if got := cliconfig.InboxDir(); got != want {
		t.Fatalf("setting %q, want %q", got, want)
	}
	code, stdout, _ := inboxRun("off")
	if code != 0 || !strings.Contains(stdout, want) || !strings.Contains(stdout, "nfltr inbox on") {
		t.Fatalf("off: exit %d, %q", code, stdout)
	}
	if cliconfig.InboxDir() != "" {
		t.Fatal("off left the inbox on")
	}
	if code, stdout, _ := inboxRun("off"); code != 0 || !strings.Contains(stdout, "already off") {
		t.Fatalf("off again: exit %d, %q", code, stdout)
	}
	other := filepath.Join(t.TempDir(), "in")
	if code, _, _ := inboxRun("on", "--dir", other); code != 0 || cliconfig.InboxDir() != other {
		t.Fatalf("on --dir: exit %d, setting %q", code, cliconfig.InboxDir())
	}
}

// off, then on, receives into the directory that --dir chose, whether nfltr or
// the app switched it off; a new --dir still wins.
func TestInboxOnAgainKeepsTheDirectory(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, true)
	first, second := filepath.Join(t.TempDir(), "in"), filepath.Join(t.TempDir(), "in")
	on := func(want string, args ...string) {
		t.Helper()
		if code, stdout, stderr := inboxRun(append([]string{"on"}, args...)...); code != 0 || cliconfig.InboxDir() != want || !strings.Contains(stdout, want) {
			t.Fatalf("on %q: exit %d, %q %q, setting %q; want %q", args, code, stdout, stderr, cliconfig.InboxDir(), want)
		}
	}
	on(first, "--dir", first)
	for range 2 { // off again, when it is off already, forgets nothing either
		inboxRun("off")
	}
	on(first)
	must(t, AppInboxOff())
	must(t, AppInboxOff())
	on(first)
	inboxRun("off")
	on(second, "--dir", second)
	inboxRun("off")
	on(second)
	if _, err := os.Stat(filepath.Join(os.Getenv("HOME"), "Downloads", "nfltr")); err == nil {
		t.Error("the default directory was made too")
	}
}

// A --dir that is a file, an unknown verb or a stray argument is refused
// naming the command, and changes nothing.
func TestInboxRefusals(t *testing.T) {
	inboxMachine(t, true)
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"on", "--dir", file}, "nfltr inbox on --dir DIR"},
		{[]string{"start"}, "nfltr inbox --help"},
		{[]string{"on", "x"}, "nfltr inbox [on"},
	} {
		code, _, stderr := inboxRun(c.args...)
		if code != 1 || !strings.Contains(stderr, c.want) {
			t.Fatalf("%v: exit %d, %q; want 1 naming %q", c.args, code, stderr, c.want)
		}
	}
	if cliconfig.InboxDir() != "" {
		t.Fatal("a refused command turned the inbox on")
	}
}

// Each receive's end is listed newest first: a landed file done with its
// name and size, a name clash refused (the file there untouched), a cut
// transfer partial; --json says the same.
func TestInboxListsWhatArrived(t *testing.T) {
	inboxMachine(t, true)
	old := inboxd.RecvOpenWait
	inboxd.RecvOpenWait = 200 * time.Millisecond
	t.Cleanup(func() { inboxd.RecvOpenWait = old })
	src, a, b := twoFiles(t)
	dir := t.TempDir()
	serve := recvSession(dir, nil, nil, &inboxLog{path: inboxLogPath()})
	sa, err := xfer.NewSource([]string{filepath.Join(src, "a.bin")})
	if err != nil {
		t.Fatal(err)
	}
	if r := serveAll(sa, recvOver(t, serve, transferOf(t, sa, 1)))[0]; !r.a.OK {
		t.Fatalf("a.bin: %+v", r)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "a.bin")); !bytes.Equal(got, a) {
		t.Fatal("a.bin did not land")
	}
	// A receive that did not commit logs its entry after its answer: each is
	// awaited, or the next receive's entry can come first.
	var es []inboxEntry
	logged := func(n int) {
		t.Helper()
		for deadline := stalltest.NewDeadline(5 * time.Second); len(es) < n && !deadline.Passed(); time.Sleep(20 * time.Millisecond) {
			es, _ = readInboxLog(inboxLogPath())
		}
		if len(es) != n {
			t.Fatalf("log %+v, want %d entries", es, n)
		}
	}
	logged(1)
	serveAll(sa, recvOver(t, serve, transferOf(t, sa, 1))) // again: the name exists
	logged(2)
	sb, err := xfer.NewSource([]string{filepath.Join(src, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	c := recvOver(t, serve, transferOf(t, sb, 1))
	_, _, _ = sb.Serve(&cutWriter{Conn: c, left: 2 << 20})
	_ = c.Close()
	logged(3)
	if fi, err := os.Stat(inboxLogPath()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("log %v %v; want 0600", fi, err)
	}
	code, stdout, _ := inboxRun()
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if code != 0 || len(lines) != 5 || !strings.HasPrefix(lines[0], "ITEM") {
		t.Fatalf("list: exit %d\n%s", code, stdout)
	}
	for i, want := range [][]string{{"-", "partial"}, {"-", "refused"}, {"a.bin", fmt.Sprint(inboxd.Size(int64(len(a)))), "done"}} {
		for _, w := range want {
			if !strings.Contains(lines[i+1], w) {
				t.Fatalf("row %d %q lacks %q\n%s", i+1, lines[i+1], w, stdout)
			}
		}
	}
	_, stdout, _ = inboxRun("--json")
	var js []inboxEntry
	if err := json.Unmarshal([]byte(stdout), &js); err != nil || len(js) != 3 || js[2].Name != "a.bin" || js[2].Bytes != int64(len(a)) || js[1].Message == "" || js[0].Status != "partial" || js[0].Bytes <= 0 || js[0].Bytes >= int64(len(b)) {
		t.Fatalf("--json %v: %s", err, stdout)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "a.bin")); !bytes.Equal(got, a) {
		t.Fatal("the refused transfer changed a.bin")
	}
}

// A receive that committed is listed done even when a re-run of the
// same files (a new cp, its first session) takes its transfer over after
// its commit began (before: the receive counted as taken over and its entry
// was dropped; TestInboxListsWhatArrived lost its done row on CI). The
// takeover comes inside the commit.
func TestInboxListsACommitARerunTookOver(t *testing.T) {
	inboxMachine(t, true)
	src, a, _ := twoFiles(t)
	dir := t.TempDir()
	s := newRecvService(dir, nil, nil, &inboxLog{path: inboxLogPath()})
	sa, err := xfer.NewSource([]string{filepath.Join(src, "a.bin")})
	if err != nil {
		t.Fatal(err)
	}
	tr := transferOf(t, sa, 1)
	s.Writing = atCommit(func() {
		s.Mu.Lock()
		defer s.Mu.Unlock()
		s.More[tr.ID].Cancel(inboxd.ErrRerun)
	})
	if r := serveAll(sa, recvOver(t, s.Session, tr))[0]; !r.a.OK {
		t.Fatalf("a.bin: %+v", r)
	}
	es, err := readInboxLog(inboxLogPath())
	if err != nil || len(es) != 1 || es[0].Status != "done" || es[0].Name != "a.bin" || es[0].Bytes != int64(len(a)) {
		t.Fatalf("log %+v %v, want a.bin done", es, err)
	}
}

// The log keeps its newest inboxLogMax entries.
func TestInboxLogBounded(t *testing.T) {
	inboxMachine(t, false)
	l := &inboxLog{path: inboxLogPath()}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range inboxLogMax + 5 {
		if err := l.append(inboxEntry{Name: fmt.Sprint(i), Status: "done"}); err != nil {
			t.Fatal(err)
		}
	}
	es, err := readInboxLog(l.path)
	if err != nil || len(es) != inboxLogMax || es[0].Name != "5" {
		t.Fatalf("%d entries, first %+v, %v", len(es), es[0], err)
	}
}

// A failed install of the machine's service is said, naming the command
// that installs it; the setting stays (a re-run installs it).
func TestInboxOnInstallFails(t *testing.T) {
	inboxMachine(t, true)
	daemonInstall = func(io.Writer) error { return fmt.Errorf("no launchd") }
	code, _, stderr := inboxRun("on", "--dir", t.TempDir())
	if code != 1 || !strings.Contains(stderr, "nfltr daemon install") {
		t.Fatalf("exit %d, %q; want 1 naming nfltr daemon install", code, stderr)
	}
}

// serveRelay is the relay nfltr serve, and so the inbox, registers at
// with no --server.
func serveRelay() string {
	var v serveFlags
	_ = serveFlagSet(&v).Parse(nil)
	return v.server
}

// nfltr inbox on while a process on this machine serves the machine's
// name without the inbox (nfltr serve with no --agent) is refused before
// anything changes, naming the holder and the way out: one process serves
// an agent here, so the inbox would never start. Before, it said "Inbox
// on" and that the daemon serves it within 5 s, and nothing ever received.
// Once the agent is free, the same command turns it on.
func TestInboxOnRefusedWhileAnotherProcessServesItsAgent(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, true)
	release, err := agenthold.Hold(serveRelay(), "web-1", false) // as nfltr serve <service> does, with no --agent
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "in")
	code, stdout, stderr := inboxRun("on", "--dir", dir)
	release()
	if code != 1 || stdout != "" {
		t.Fatalf("on beside the agent's holder: exit %d, stdout %q, stderr %q; want 1 and no word of success", code, stdout, stderr)
	}
	for _, want := range []string{
		`the inbox serves as agent "web-1" (this machine's name), which process `,
		"serves on this machine already",
		"the inbox would never start, so nothing was changed",
		"nfltr serve <service> --agent <service>",
		"then run nfltr inbox on again",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("the refusal lacks %q:\n%s", want, stderr)
		}
	}
	if cliconfig.InboxDir() != "" {
		t.Fatal("a refused nfltr inbox on turned the inbox on")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("a refused nfltr inbox on made the directory")
	}
	if code, stdout, stderr := inboxRun("on", "--dir", dir); code != 0 || !strings.Contains(stdout, "Inbox on: web-1/inbox") || cliconfig.InboxDir() != dir {
		t.Fatalf("on with the agent free: exit %d, %q %q, setting %q", code, stdout, stderr, cliconfig.InboxDir())
	}
}

// The nfltr up that serves the inbox holds the same agent: nfltr inbox
// on again, or with another --dir, is no refusal.
func TestInboxOnAgainBesideTheInboxItself(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, true)
	release, err := agenthold.HoldInbox(serveRelay(), "web-1", false) // as nfltr up does for the inbox
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	dir := filepath.Join(t.TempDir(), "in")
	if code, _, stderr := inboxRun("on", "--dir", dir); code != 0 || cliconfig.InboxDir() != dir {
		t.Fatalf("on beside the inbox's own nfltr up: exit %d, %q, setting %q", code, stderr, cliconfig.InboxDir())
	}
}
