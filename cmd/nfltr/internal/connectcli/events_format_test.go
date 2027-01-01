// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/send/xfer"
	"golang.org/x/term"
)

// TestStderrFormat: a program reading pipe's stderr through a pipe gets
// JSON events; a person's terminal gets errors only, as text (ssh's
// ProxyCommand put open and path lines into the shell).
func TestStderrFormat(t *testing.T) {
	t.Parallel()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if got := StderrFormat(w); got != FormatJSON {
		t.Fatalf("StderrFormat(pipe) = %q, want %q", got, FormatJSON)
	}
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil || !term.IsTerminal(int(tty.Fd())) {
		t.Skip("no controlling terminal: the terminal case runs from a shell")
	}
	defer tty.Close()
	if got := StderrFormat(tty); got != FormatNone {
		t.Fatalf("StderrFormat(terminal) = %q, want %q", got, FormatNone)
	}
}

// TestStderrFormatUnderSSHAtATerminal: nfltr ssh reads ssh's stderr
// through a pipe and passes it on, so it tells the pipe ssh runs that a
// person reads it.
func TestStderrFormatUnderSSHAtATerminal(t *testing.T) {
	//serial: sets the process environment (t.Setenv), which StderrFormat reads
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	t.Setenv(StderrTerminalEnv, "1")
	if got := StderrFormat(w); got != FormatSSH {
		t.Fatalf("StderrFormat(pipe) with %s=1 = %q, want %q", StderrTerminalEnv, got, FormatSSH)
	}
}

// TestFormatSSHLeavesTheUploadToSSH: ssh ends its pipe's input as it
// exits, then the pipe with SIGHUP. When the end came first the session
// closed as an upload nothing confirmed, and nfltr ssh said so below the
// command's output (5 of 300 at a terminal). ssh's exit status is the
// answer there; an error is still said.
func TestFormatSSHLeavesTheUploadToSSH(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	ev := &Events{W: &b, Format: FormatSSH}
	ev.Emit(Event{Event: "open", Target: "box/ssh", Session: "s-1"})
	ev.Emit(Event{Event: "close", Session: "s-1", Reason: "closed", Message: SentUnconfirmed})
	ev.Emit(Event{Event: "close", Session: "s-2", Reason: "signal"})
	ev.Emit(Event{Event: "error", Code: "not_found", Message: "no such service"})
	if got, want := b.String(), "nfltr: not_found: no such service\n"; got != want {
		t.Fatalf("FormatSSH wrote %q, want %q", got, want)
	}
}

// TestFormatNoneWritesErrorsOnly: on a terminal, open and path events, and
// a close that says nothing of an upload, are silent and an error is one
// plain line. cp's progress and its end are one each, and so is an upload
// nothing confirmed: only the far end's own answer is called delivered.
func TestFormatNoneWritesErrorsOnly(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	ev := &Events{W: &b, Format: FormatNone}
	ev.Emit(Event{Event: "open", Target: "vm.access/ssh", Session: "s-1"})
	ev.Emit(Event{Event: "path", Target: "vm.access/ssh", Path: "relayed", Reason: "withheld"})
	ev.Emit(Event{Event: "error", Code: "not_found", Message: "no such service"})
	ev.Emit(Event{Event: "close", Session: "s-1", Reason: "closed"})
	ev.Emit(cpProgressEvent("desk/inbox", 3, 50))
	ev.Emit(cpCloseEvent("s-2", 50, xfer.Answer{OK: true, Files: 1, Bytes: 50}, nil))
	ev.Emit(Event{Event: "close", Session: "s-3", Reason: "closed", Message: SentUnconfirmed})
	ev.Emit(Event{Event: "close", Session: "s-4", Reason: "closed", Message: SentConfirmed})
	if got, want := b.String(), "nfltr: not_found: no such service\nnfltr: 3 of 50 bytes sent\nnfltr: delivered: 1 files, 50 bytes\nnfltr: sent, not confirmed by the far end\n"; got != want {
		t.Fatalf("FormatNone wrote %q, want %q", got, want)
	}
}

// TestCpSaysDeliveredOnlyOnTheServicesOK: a transfer the service refused,
// and one a changed source ended, landed nothing: a terminal reads the
// error alone, never delivered. A program reads the same close event.
func TestCpSaysDeliveredOnlyOnTheServicesOK(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		a    xfer.Answer
		err  error
		want string
	}{
		"landed":         {xfer.Answer{OK: true, Files: 2, Bytes: 7}, nil, "nfltr: delivered: 2 files, 7 bytes\n"},
		"refused":        {xfer.Answer{Message: "notes.txt exists"}, nil, ""},
		"source changed": {xfer.Answer{}, xfer.ErrChanged, ""},
		"changed, told":  {xfer.Answer{OK: true, Files: 2, Bytes: 7}, xfer.ErrChanged, ""},
	} {
		var term, prog bytes.Buffer
		ev := cpCloseEvent("s-1", 7, tc.a, tc.err)
		(&Events{W: &term, Format: FormatNone}).Emit(ev)
		(&Events{W: &prog, Format: FormatJSON}).Emit(ev)
		if term.String() != tc.want {
			t.Errorf("%s: a terminal reads %q, want %q", name, term.String(), tc.want)
		}
		if want := fmt.Sprintf(`"message":"%d files, %d bytes"`, tc.a.Files, tc.a.Bytes); !strings.Contains(prog.String(), want) || strings.Contains(prog.String(), "landed") {
			t.Errorf("%s: a program reads %s, want %s as before", name, prog.String(), want)
		}
	}
}

// TestJSONEventsAreReadable: a usage error's <target> stays as written in
// the JSON line a program reads.
func TestJSONEventsAreReadable(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	(&Events{W: &b, Format: FormatJSON}).Emit(Event{Event: "error", Code: "usage", Message: "want <file|dir>... <target> & more"})
	if s := b.String(); !bytes.Contains(b.Bytes(), []byte("<file|dir>... <target> & more")) {
		t.Fatalf("event %q escapes the message", s)
	}
}

// TestCpTargetFirstSaysTheOrder: cp with the target first and an existing
// file last says the target goes last (it used to report the file as an
// invalid service).
func TestCpTargetFirstSaysTheOrder(t *testing.T) {
	//serial: captures the process's stdio (os.Stderr)
	f := t.TempDir() + "/report.txt"
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, w, _ := os.Pipe()
	stderr := os.Stderr
	os.Stderr = w
	code := CpCmd([]string{"laptop/inbox", f})
	os.Stderr = stderr
	_ = w.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(r)
	if code != 1 || !bytes.Contains(b.Bytes(), []byte("the target comes last")) {
		t.Fatalf("exit %d, stderr %q: want a usage error naming the order", code, b.String())
	}
}

// TestCpProgressCarriesTheTotal: cp's progress event gives the transfer's
// bytes as a number (total), so a program draws a bar without parsing the
// message (the Android app's send screen).
func TestCpProgressCarriesTheTotal(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	(&Events{W: &b, Format: FormatJSON}).Emit(cpProgressEvent("desk/inbox", 3<<20, 50<<20))
	for _, want := range []string{`"event":"progress"`, `"bytes_out":3145728`, `"total":52428800`, `"message":"3145728 of 52428800 bytes sent"`} {
		if !bytes.Contains(b.Bytes(), []byte(want)) {
			t.Fatalf("progress event %s lacks %s", b.String(), want)
		}
	}
}

// TestTextLineNamesThePath: a text log says which path a session is on,
// at its open and at each move (it printed "path -> web/db (no_answer)",
// without direct or relayed).
func TestTextLineNamesThePath(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		ev   Event
		want string
	}{
		{Event{Event: "open", Target: "web/db", Session: "s-1", Path: "relayed"}, "open s-1 -> web/db relayed"},
		{Event{Event: "path", Target: "web/db", Path: "direct", Peer: "192.0.2.1:4433"}, "path -> web/db direct"},
		{Event{Event: "path", Target: "web/db", Path: "relayed", Reason: "direct_lost"}, "path -> web/db relayed (direct_lost)"},
	} {
		if got := textLine(c.ev); got != c.want {
			t.Errorf("textLine(%+v) = %q, want %q", c.ev, got, c.want)
		}
	}
}
