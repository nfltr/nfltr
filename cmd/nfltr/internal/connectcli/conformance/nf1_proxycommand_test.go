// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bufio"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestNF1ProxyCommand (pubcheck 2026-11-18): ssh over an nf1 address the
// documented way. The server saves its address with serve --address
// --address-file (mode 0600, the address never printed); the client is
// ssh's ProxyCommand, nfltr pipe --address-file <file>, with no
// account: stdout carries exactly the service's bytes (the server speaks
// first, as sshd does), --plain is refused naming the form that works, and
// the SIGHUP ssh sends its ProxyCommand on exit ends the session with a
// close event (reason signal, both byte counts) and exit 0.
func TestNF1ProxyCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGHUP: ssh's ProxyCommand end on Unix")
	}
	t.Parallel() // its own relay, agent and ports
	r := startNF1Relay(t, "NF1_SOURCE_BURST=100", "NF1_OPEN_BURST=100")
	banner := "SSH-2.0-sshd-standin\r\n"
	sshd := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte(banner))
		_, _ = io.Copy(c, c)
	})
	dir := t.TempDir()
	addrFile := filepath.Join(dir, "ssh.addr")
	serveCmd := r.nfltr("serve", "ssh", "--agent", "nfa", "--address", "--address-file", addrFile,
		"--forward", "127.0.0.1:"+strconv.Itoa(sshd.port()), "--server", "127.0.0.1:"+strconv.Itoa(r.port))
	serveCmd.Env = append(serveCmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), r.own(t, filepath.Join(dir, "nfltr.json")))
	p := startProc(t, "serve", serveCmd)
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "nfa/ssh") && strings.Contains(out, "SERVICE") })
	fi, err := os.Stat(addrFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("--address-file %s: %v %v, want mode 0600", addrFile, fi, err)
	}
	b, _ := os.ReadFile(addrFile)
	addr := strings.TrimSpace(string(b))
	if !strings.HasPrefix(addr, "nf1") || strings.Contains(p.output(), addr) {
		t.Fatalf("address file %q; serve output must name the file, never the address", addr)
	}

	anon := func(args ...string) *exec.Cmd {
		c := exec.Command(r.bin, append([]string{"pipe", "--server", r.httpAddr(), "--address-file", addrFile}, args...)...)
		for _, kv := range r.env("NFLTR_CONFIG=" + filepath.Join(t.TempDir(), "none.json")) {
			if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
				c.Env = append(c.Env, kv)
			}
		}
		return c
	}
	if out, err := anon("--plain").CombinedOutput(); exitCode(err) != 1 || !strings.Contains(string(out), "drop --plain") {
		t.Fatalf("--plain with an address: exit %d, want 1 saying drop --plain\n%s", exitCode(err), out)
	}

	cmd := anon()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	pipe := startProc(t, "pipe", cmd)
	lines := make(chan string, 16) // stdout, drained always: exec's copy into pw never blocks Wait
	go func() {
		defer close(lines)
		br := bufio.NewReader(pr)
		for {
			l, err := br.ReadString('\n')
			if l != "" {
				lines <- l
			}
			if err != nil {
				return
			}
		}
	}()
	go func() { <-pipe.done; _ = pw.Close() }()
	readLine := func() string {
		t.Helper()
		select {
		case l := <-lines:
			return l
		case <-time.After(30 * time.Second):
			t.Fatalf("no line on stdout\n%s", pipe.output())
			return ""
		}
	}
	if got := readLine(); got != banner {
		t.Fatalf("stdout %q, want the service's banner %q only", got, banner)
	}
	hello := "SSH-2.0-client\r\n"
	_, _ = io.WriteString(stdin, hello)
	if got := readLine(); got != hello {
		t.Fatalf("stdout %q, want the echo %q", got, hello)
	}
	_ = cmd.Process.Signal(syscall.SIGHUP) // ssh ends its ProxyCommand so
	if code := pipe.exitCode(t, 30*time.Second); code != 0 {
		t.Fatalf("pipe after SIGHUP: exit %d, want 0\n%s", code, pipe.output())
	}
	for l := range lines {
		t.Fatalf("stdout carried %q beyond the session's bytes", l)
	}
	closes := pipe.events("close")
	in, sent := int64(len(banner)+len(hello)), int64(len(hello))
	if len(closes) != 1 || closes[0].Reason != "signal" || closes[0].BytesIn == nil || *closes[0].BytesIn != in || closes[0].BytesOut == nil || *closes[0].BytesOut != sent {
		t.Fatalf("close events %v, want one: reason signal, bytes_in %d, bytes_out %d\n%s", closes, in, sent, pipe.output())
	}
	if opens := pipe.events("open"); len(opens) != 1 || opens[0].E2EE == nil || !*opens[0].E2EE {
		t.Fatalf("open events %v, want one end to end", opens)
	}
}
