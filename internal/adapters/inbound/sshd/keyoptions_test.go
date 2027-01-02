// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sshd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// clientKey is a fresh Ed25519 client key and its authorized_keys body.
func clientKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func newWithKeys(t *testing.T, content string) (*Server, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return New(Config{AuthorizedKeysFile: p, Shell: "/bin/sh", HostSigner: testSigner(t)})
}

// dialKey serves an authorized_keys file of one line, opts + the client's
// key, and connects with that key.
func dialKey(t *testing.T, opts string) (*ssh.Client, error) {
	t.Helper()
	signer, pub := clientKey(t)
	line := pub
	if opts != "" {
		line = opts + " " + pub
	}
	srv, err := newWithKeys(t, line+"\n")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	c, err := ssh.Dial("tcp", serveOn(t, srv), &ssh.ClientConfig{
		User:            "t",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test only
		Timeout:         50 * time.Second,
	})
	if err == nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	return c, err
}

func mustDialKey(t *testing.T, opts string) *ssh.Client {
	t.Helper()
	c, err := dialKey(t, opts)
	if err != nil {
		t.Fatalf("ssh.Dial with %q: %v", opts, err)
	}
	return c
}

func session(t *testing.T, c *ssh.Client) *ssh.Session {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// runShell sends script to a shell session (no pty-req) and returns stdout.
func runShell(t *testing.T, c *ssh.Client, script string) string {
	t.Helper()
	s := session(t, c)
	var out bytes.Buffer
	s.Stdout = &out
	s.Stdin = strings.NewReader(script)
	if err := s.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	_ = s.Wait()
	return out.String()
}

// A line with an option the server does not implement, or cannot honour,
// is refused when the file is loaded: never a key with its limit dropped.
func TestAuthorizedKeysOptionsRefusedAtLoad(t *testing.T) {
	_, pub := clientKey(t)
	for _, tc := range []struct{ opts, want string }{
		{`from="10.0.0.1"`, `"from"`},
		{`cert-authority`, `"cert-authority"`},
		{`environment="A=B"`, `"environment"`},
		{`permitopen="localhost:80"`, `"permitopen"`},
		{`no-user-rc`, `"no-user-rc"`},
		{`restrict,tunnel="0"`, `"tunnel"`},
		{`expiry-time="2026"`, `expiry-time`},
		{`expiry-time`, `expiry-time`},
		{`command`, `command`},
		{`command="a",command="b"`, `command`},
	} {
		t.Run(tc.opts, func(t *testing.T) {
			_, err := newWithKeys(t, pub+"\n"+tc.opts+" "+pub+"\n")
			if err == nil {
				t.Fatalf("loaded a key with %s", tc.opts)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "line 2") {
				t.Fatalf("error %q does not name %s on line 2", err, tc.want)
			}
		})
	}
}

func TestAuthorizedKeysOptionsAccepted(t *testing.T) {
	_, pub := clientKey(t)
	for _, opts := range []string{
		`restrict`, `restrict,pty`, `no-pty`, `NO-PTY`, `no-port-forwarding,no-agent-forwarding,no-X11-forwarding`,
		`command="echo \"hi\""`, `expiry-time="20990101"`, `expiry-time="209901011200"`, `expiry-time="20990101120000Z"`,
	} {
		if _, err := newWithKeys(t, opts+" "+pub+"\n"); err != nil {
			t.Errorf("%s: %v", opts, err)
		}
	}
}

// command=: every session runs the forced command; the client's command is
// in SSH_ORIGINAL_COMMAND, and the client sets no environment.
func TestForcedCommand(t *testing.T) {
	c := mustDialKey(t, `command="echo forced:$SSH_ORIGINAL_COMMAND"`)
	out, err := session(t, c).Output("echo hi; id")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "forced:echo hi; id" {
		t.Fatalf("exec ran %q, want the forced command", got)
	}
	if got := strings.TrimSpace(runShell(t, mustDialKey(t, `command="echo forced",no-pty`), "echo escaped\n")); got != "forced" {
		t.Fatalf("shell ran %q, want the forced command", got)
	}
	if err := session(t, c).Setenv("SSH_ORIGINAL_COMMAND", "x"); err == nil {
		t.Fatal("env request accepted with a forced command")
	}
	if err := session(t, c).Setenv("BASH_ENV", "/tmp/x"); err == nil {
		t.Fatal("env request accepted with a forced command")
	}
}

// no-pty and restrict: no pty-req, and the shell runs without a terminal;
// restrict,pty gives the terminal back.
func TestNoPTY(t *testing.T) {
	for _, opts := range []string{`no-pty`, `restrict`, `pty,restrict`} {
		c := mustDialKey(t, opts)
		if err := session(t, c).RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
			t.Fatalf("%s: pty-req granted", opts)
		}
		if got := runShell(t, c, "tty\n"); !strings.Contains(got, "not a tty") {
			t.Fatalf("%s: shell has a terminal: %q", opts, got)
		}
	}
	c := mustDialKey(t, `restrict,pty`)
	if err := session(t, c).RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("restrict,pty: pty-req refused: %v", err)
	}
}

// no-port-forwarding, no-agent-forwarding, no-X11-forwarding (and
// restrict): the server never offers these, for any key.
func TestNoForwarding(t *testing.T) {
	for _, opts := range []string{``, `restrict`, `no-port-forwarding,no-agent-forwarding,no-X11-forwarding`} {
		c := mustDialKey(t, opts)
		if conn, err := c.Dial("tcp", "127.0.0.1:1"); err == nil {
			_ = conn.Close()
			t.Fatalf("%q: direct-tcpip channel opened", opts)
		}
		if ln, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
			_ = ln.Close()
			t.Fatalf("%q: tcpip-forward granted", opts)
		}
		for _, req := range []string{"auth-agent-req@openssh.com", "x11-req"} {
			if ok, err := session(t, c).SendRequest(req, true, nil); ok || err != nil {
				t.Fatalf("%q: %s granted (err %v)", opts, req, err)
			}
		}
	}
}

func TestExpiryTime(t *testing.T) {
	if _, err := dialKey(t, `expiry-time="20200101"`); err == nil {
		t.Fatal("expired key accepted")
	}
	mustDialKey(t, `expiry-time="20990101"`)
	future := time.Now().Add(time.Hour).UTC().Format("20060102150405") + "Z"
	mustDialKey(t, `expiry-time="`+future+`"`)
	past := time.Now().Add(-time.Minute).UTC().Format("20060102150405") + "Z"
	if _, err := dialKey(t, `expiry-time="`+past+`"`); err == nil {
		t.Fatal("expired key accepted")
	}
}

// Flag options take no value (OpenSSH refuses pty=no, restrict=0): such a
// line is refused, never read as the bare flag.
func TestFlagOptionWithValueRefused(t *testing.T) {
	_, pub := clientKey(t)
	for _, opts := range []string{`restrict,pty="no"`, `restrict,pty=no`, `restrict,PTY=0`, `no-pty,pty=`, `restrict=no`, `no-pty="false"`, `no-port-forwarding=1`} {
		_, err := newWithKeys(t, pub+"\n"+opts+" "+pub+"\n")
		if err == nil || !strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), "takes no value") {
			t.Errorf("%s: %v", opts, err)
		}
	}
}

// dialSigner connects to srv with signer as user.
func dialSigner(t *testing.T, srv *Server, user string, signer ssh.Signer) (*ssh.Client, error) {
	t.Helper()
	c, err := ssh.Dial("tcp", serveOn(t, srv), &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test only
		Timeout:         50 * time.Second,
	})
	if err == nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	return c, err
}

// authorized_keys is read at each authentication, as sshd does: a removed
// key is refused on the next connection, an added one accepted, and a file
// that becomes unreadable or malformed refuses every key.
func TestAuthorizedKeysReadAtEachLogin(t *testing.T) {
	signer, pub := clientKey(t)
	other, otherPub := clientKey(t)
	p := filepath.Join(t.TempDir(), "authorized_keys")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(pub + "\n")
	var logs syncBuffer
	srv, err := New(Config{AuthorizedKeysFile: p, Shell: "/bin/sh", HostSigner: testSigner(t), Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialSigner(t, srv, "t", signer); err != nil {
		t.Fatalf("listed key refused: %v", err)
	}
	write(otherPub + "\n")
	if _, err := dialSigner(t, srv, "t", signer); err == nil {
		t.Fatal("key removed from authorized_keys still accepted")
	}
	if _, err := dialSigner(t, srv, "t", other); err != nil {
		t.Fatalf("key added to authorized_keys refused: %v", err)
	}
	write(otherPub + "\n" + `restrict,pty=no ` + pub + "\n")
	if _, err := dialSigner(t, srv, "t", other); err == nil {
		t.Fatal("malformed file: key accepted")
	}
	if !strings.Contains(logs.String(), "refusing every key") || !strings.Contains(logs.String(), "line 2") {
		t.Fatalf("no log line naming the refused line: %q", logs.String())
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := dialSigner(t, srv, "t", other); err == nil {
		t.Fatal("missing file: key accepted")
	}
}

// syncBuffer is a bytes.Buffer safe for the server's goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// expiry-time of year 1 is expired, never "no expiry".
func TestExpiryYearOne(t *testing.T) {
	for _, opts := range []string{`expiry-time="00010101Z"`, `expiry-time="00010101000000Z"`, `expiry-time="00010101Z",expiry-time="20990101"`} {
		signer, pub := clientKey(t)
		srv, err := newWithKeys(t, opts+" "+pub+"\n")
		if err != nil {
			continue // refused at load
		}
		if _, err := dialSigner(t, srv, "t", signer); err == nil {
			t.Errorf("%s: key accepted as never expiring", opts)
		}
	}
}

// The client's user name is the client's to choose: no session reads it as
// USER/LOGNAME.
func TestForcedCommandUserNotClients(t *testing.T) {
	signer, pub := clientKey(t)
	srv, err := newWithKeys(t, `command="echo $USER:$LOGNAME"`+" "+pub+"\n")
	if err != nil {
		t.Fatal(err)
	}
	c, err := dialSigner(t, srv, "root; rm -rf /", signer)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := session(t, c).Output("x")
	if strings.Contains(string(out), "rm -rf") {
		t.Fatalf("forced command reads the client's user name as USER/LOGNAME: %q", out)
	}
}

// A shell session under a forced command has no SSH_ORIGINAL_COMMAND, also
// not one the server process inherited.
func TestShellNoInheritedOriginalCommand(t *testing.T) {
	t.Setenv("SSH_ORIGINAL_COMMAND", "stale")
	c := mustDialKey(t, `no-pty,command="echo [$SSH_ORIGINAL_COMMAND]"`)
	if got := strings.TrimSpace(runShell(t, c, "")); got != "[]" {
		t.Fatalf("shell session sees SSH_ORIGINAL_COMMAND %q", got)
	}
}
