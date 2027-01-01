// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package execsvc

import (
	"bufio"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/catproto"
	"github.com/nfltr/nfltr/relay/client/tlsend"
)

// cutSession is an exec service's session whose carrier cuts the
// dialler's stream after sent: its reads give sent, then, once cut is
// closed, the cut's error (as the agent's end-to-end TLS reports a relay's
// clean end between two records, tlsend.ErrTruncated; never io.EOF, which
// is the dialler's own half close); its writes go to the pipe.
type cutSession struct {
	net.Conn
	sent []byte
	read atomic.Bool
	cut  chan struct{}
}

func (c *cutSession) Read(p []byte) (int, error) {
	if c.read.CompareAndSwap(false, true) {
		return copy(p, c.sent), nil
	}
	<-c.cut
	return 0, tlsend.ErrTruncated
}

// cutRun runs argv for one session whose stream is cut after sent, once
// the program printed its first line (it runs, its traps set), and
// returns the program's later output and its status as the dialler reads
// them.
func cutRun(t *testing.T, argv []string, sent string) (string, *catproto.Exit) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	c := &cutSession{Conn: a, sent: []byte(sent), cut: make(chan struct{})}
	go Service{Argv: argv}.session(c, make(chan struct{}), new(atomic.Bool), func() {})
	pr, pw := io.Pipe()
	d := &catproto.Decoder{Out: pw}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = io.Copy(d, b); _ = pw.Close() }()
	sc := bufio.NewScanner(pr)
	if !sc.Scan() || sc.Text() != "ready" {
		t.Fatalf("the program's first line: %q, want ready", sc.Text())
	}
	close(c.cut)
	var rest []string
	for sc.Scan() {
		rest = append(rest, sc.Text())
	}
	<-done
	return strings.Join(rest, "\n"), d.Exit()
}

// TestRelayCannotEndAnExecProgramsInputCleanly: an exec service's program
// reads the dialler's bytes on its stdin, and stdin's end means the
// dialler ended its stream (its close_notify). A stream the relay cut
// short must never reach the program as that end: a shell would run the
// half line it holds, a restore would commit half a dump. The cut kills
// the program's group; its stdin stays open until it is gone. The program
// puts off SIGTERM (as a program that cleans up does), so an end of input
// before the kill is seen in every run: with no such trap it is a race
// between the two.
func TestRelayCannotEndAnExecProgramsInputCleanly(t *testing.T) {
	t.Parallel()
	const sent = "rm -rf /srv/app/tmp" // of "rm -rf /srv/app/tmp/build-cache\n": cut by the relay
	out, x := cutRun(t, []string{"sh", "-c", `trap "" TERM; echo ready; line=$(cat); echo "input ended cleanly, running: $line"`}, sent)
	if strings.Contains(out, "input ended cleanly") {
		t.Fatalf("the relay cut the dialler's stream after %q and the program read a clean end of input and went on: output %q, status %+v", sent, out, x)
	}
	if x == nil || x.Status != -1 || x.Reason != "cut" {
		t.Fatalf("status %+v, want -1 cut: the dialler reads why the run ended", x)
	}
}

// TestRelayCannotReportSuccessForATruncatedExecInput: the status the
// dialler reads for a run whose input was cut (nfltr pipe returns it as
// its own exit code, ahead of any error on the session) is the cut, never
// the program's own: a program that exits 0 when it is told to stop (a
// handler that commits what it has and leaves) would otherwise report
// success for an input the relay ended short. Its cat reads the input as
// descriptor 3: a shell gives a background command /dev/null as its stdin.
// The background command says ready itself: a SIGTERM between its fork and
// the shell's reset of its traps is lost to it, and the shell waits on it
// until the group is killed.
func TestRelayCannotReportSuccessForATruncatedExecInput(t *testing.T) {
	t.Parallel()
	const sent = "DROP TABLE orders; -- " // of a longer SQL script the relay cut
	out, x := cutRun(t, []string{"sh", "-c", `trap "echo stopped; exit 0" TERM; exec 3<&0; { echo ready; exec cat >/dev/null; } <&3 & wait $!; echo "input ended cleanly"`}, sent)
	if strings.Contains(out, "input ended cleanly") {
		t.Fatalf("the program read a clean end of the cut input: output %q, status %+v", out, x)
	}
	if !strings.Contains(out, "stopped") {
		t.Fatalf("output %q, want stopped: the program was not told to stop (status %+v)", out, x)
	}
	if x == nil {
		t.Fatalf("the service sent no exit frame; output %q", out)
	}
	if x.Status == 0 || x.Reason != "cut" {
		t.Fatalf("the relay cut the dialler's upload after %q and the program exited 0 when told to stop; the exit frame says %+v, want status -1, reason cut: nfltr pipe would exit 0 for a truncated input", sent, *x)
	}
}
