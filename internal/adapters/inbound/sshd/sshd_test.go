// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sshd

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestNew_NoAuth(t *testing.T) {
	srv, err := New(Config{NoAuth: true, HostSigner: testSigner(t)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if srv == nil {
		t.Fatal("New returned nil")
	}
}

func TestNew_RequiresAuth(t *testing.T) {
	_, err := New(Config{})
	if err == nil {
		t.Fatal("expected error when no auth method configured")
	}
	if !strings.Contains(err.Error(), "at least one") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNew_PasswordAuth(t *testing.T) {
	srv, err := New(Config{Password: "testpass", HostSigner: testSigner(t)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	addr := serveOn(t, srv)

	// Valid password should connect.
	cfg := &ssh.ClientConfig{
		User:            "testuser",
		Auth:            []ssh.AuthMethod{ssh.Password("testpass")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test only
		Timeout:         50 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatalf("ssh.Dial with valid password: %v", err)
	}
	client.Close() //nolint:errcheck

	// Invalid password should fail.
	badCfg := &ssh.ClientConfig{
		User:            "testuser",
		Auth:            []ssh.AuthMethod{ssh.Password("wrong")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test only
		Timeout:         50 * time.Second,
	}
	_, err = ssh.Dial("tcp", addr, badCfg)
	if err == nil {
		t.Fatal("expected error with wrong password")
	}
}

func TestExecCommand(t *testing.T) {
	srv, err := New(Config{NoAuth: true, Shell: "/bin/sh", HostSigner: testSigner(t)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	addr := serveOn(t, srv)

	cfg := &ssh.ClientConfig{
		User:            "testuser",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test only
		Timeout:         50 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatalf("ssh.Dial: %v", err)
	}
	defer client.Close() //nolint:errcheck

	tests := []struct {
		name    string
		command string
		expect  string
	}{
		{"echo", "echo hello-sshd", "hello-sshd"},
		{"uname", "uname -s", ""}, // just verify it runs
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			session, err := client.NewSession()
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			defer session.Close() //nolint:errcheck
			out, err := session.CombinedOutput(tc.command)
			if err != nil {
				t.Fatalf("exec %q: %v (output: %s)", tc.command, err, string(out))
			}
			got := strings.TrimSpace(string(out))
			if tc.expect != "" && got != tc.expect {
				t.Fatalf("expected %q, got %q", tc.expect, got)
			}
		})
	}
}

func TestResolveShell(t *testing.T) {
	tests := []struct {
		name   string
		shell  string
		expect string
	}{
		{"explicit", "/bin/bash", "/bin/bash"},
		{"default", "", ""}, // depends on $SHELL or falls back
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := &Server{cfg: Config{Shell: tc.shell}}
			got := srv.resolveShell()
			if tc.expect != "" && got != tc.expect {
				t.Fatalf("resolveShell() = %q, want %q", got, tc.expect)
			}
			if got == "" {
				t.Fatal("resolveShell() returned empty string")
			}
		})
	}
}

func TestPTYExec(t *testing.T) {
	srv, err := New(Config{NoAuth: true, Shell: "/bin/sh", HostSigner: testSigner(t)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	addr := serveOn(t, srv)

	cfg := &ssh.ClientConfig{
		User:            "testuser",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test only
		Timeout:         50 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatalf("ssh.Dial: %v", err)
	}
	defer client.Close() //nolint:errcheck

	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer session.Close() //nolint:errcheck

	// Request a PTY — this exercises openPTY() on the server side.
	if err := session.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{
		ssh.ECHO: 1,
	}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}

	// Run a command through the PTY.
	out, err := session.CombinedOutput("echo PTY_OK_TEST")
	if err != nil {
		t.Fatalf("exec with pty: %v (output: %s)", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if !strings.Contains(got, "PTY_OK_TEST") {
		t.Fatalf("expected PTY_OK_TEST in output, got: %q", got)
	}
}

// A command that ended ends its session with its status while the
// client's input is still open (a person's terminal, nfltr ssh box/ssh --
// COMMAND), with and without a terminal of its own. Before, the status
// came only once the client's input ended (Ctrl+D).
func TestCommandEndsTheSessionWithItsInputOpen(t *testing.T) {
	t.Parallel()
	srv, err := New(Config{NoAuth: true, Shell: "/bin/sh", HostSigner: testSigner(t)})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveOn(t, srv)
	for _, pty := range []bool{false, true} {
		client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "testuser", HostKeyCallback: ssh.InsecureIgnoreHostKey()}) //nolint:gosec // test only
		if err != nil {
			t.Fatal(err)
		}
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		in, err := session.StdinPipe() // never closed
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		session.Stdout = &out
		run := func() error { return session.Start("echo done; exit 3") }
		if pty { // an interactive shell, left with exit
			if err := session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
				t.Fatal(err)
			}
			run = func() error {
				if err := session.Shell(); err != nil {
					return err
				}
				_, err := io.WriteString(in, "echo done; exit 3\n")
				return err
			}
		}
		if err := run(); err != nil {
			t.Fatal(err)
		}
		hung := time.AfterFunc(100*time.Second, func() { _ = client.Close() }) // only against a hang
		err = session.Wait()
		if ee, ok := errors.AsType[*ssh.ExitError](err); !ok || ee.ExitStatus() != 3 || !strings.Contains(out.String(), "done") {
			t.Errorf("pty %v: ended %v after printing %q, want exit status 3 with the input open", pty, err, out.String())
		}
		hung.Stop()
		_ = client.Close()
	}
}

func BenchmarkSSHExec(b *testing.B) {
	srv, err := New(Config{NoAuth: true, Shell: "/bin/sh", HostSigner: testSigner(b)})
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	addr := serveOn(b, srv)

	cfg := &ssh.ClientConfig{
		User:            "testuser",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test only
		Timeout:         50 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		b.Fatalf("ssh.Dial: %v", err)
	}
	defer client.Close() //nolint:errcheck

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		session, err := client.NewSession()
		if err != nil {
			b.Fatalf("NewSession: %v", err)
		}
		_, _ = session.CombinedOutput("echo ok")
		session.Close() //nolint:errcheck
	}
}

// The host key of each handshake is the HostSigner's at that handshake
// (a renewal serves the next connection), and there is no other: New
// refuses a server without one (no file, no generated key, no first use).
func TestHostKeyIsTheSignersAtEachHandshake(t *testing.T) {
	if _, err := New(Config{NoAuth: true}); err == nil || !strings.Contains(err.Error(), "HostSigner") {
		t.Fatalf("New without a HostSigner: %v", err)
	}
	// The server's handshake goroutine reads the current signer while the
	// test renews it; a TCP handshake orders them, but the race detector
	// (rightly) sees no synchronisation through a socket.
	var cur atomic.Pointer[func() (ssh.Signer, error)]
	renew := func() { f := testSigner(t); cur.Store(&f) }
	renew()
	srv, err := New(Config{Password: "testpass", HostSigner: func() (ssh.Signer, error) { return (*cur.Load())() }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	addr := serveOn(t, srv)
	seen := func() string {
		var fp string
		cfg := &ssh.ClientConfig{
			User: "testuser",
			Auth: []ssh.AuthMethod{ssh.Password("testpass")},
			HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
				fp = ssh.FingerprintSHA256(key)
				return nil
			},
			Timeout: 50 * time.Second,
		}
		client, err := ssh.Dial("tcp", addr, cfg)
		if err != nil {
			t.Fatalf("ssh.Dial: %v", err)
		}
		client.Close() //nolint:errcheck
		return fp
	}
	for range 2 {
		k, _ := (*cur.Load())()
		if got, want := seen(), ssh.FingerprintSHA256(k.PublicKey()); got != want {
			t.Fatalf("client shown %q, the signer's key is %q", got, want)
		}
		renew() // a renewal: the next handshake's key
	}
	failing := func() (ssh.Signer, error) { return nil, errors.New("no key") }
	srv2, err := New(Config{NoAuth: true, HostSigner: failing})
	if err != nil {
		t.Fatal(err)
	}
	if err := dialWith(serveOn(t, srv2), ssh.Config{}, nil); err == nil {
		t.Fatal("handshake without a host key succeeded")
	}
}
