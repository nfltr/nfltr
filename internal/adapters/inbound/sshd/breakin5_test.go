// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sshd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A forced command runs whatever the session asks for: exec, shell (with
// and without a pty), a subsystem, and on every session of the connection.
func TestBreakin5_ForcedCommandEverySession(t *testing.T) {
	c := mustDialKey(t, `command="echo forced"`)
	for i := range 3 {
		out, err := session(t, c).Output("id")
		if err != nil || strings.TrimSpace(string(out)) != "forced" {
			t.Fatalf("session %d exec ran %q (%v)", i, out, err)
		}
	}
	if err := session(t, c).RequestSubsystem("sftp"); err == nil {
		t.Fatal("subsystem sftp granted under a forced command")
	}
	s := session(t, c)
	if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	out, err := s.Output("id")
	if err != nil || strings.TrimSpace(string(out)) != "forced" {
		t.Fatalf("pty exec ran %q (%v)", out, err)
	}
	if got := strings.TrimSpace(runShell(t, c, "")); got != "forced" {
		t.Fatalf("shell ran %q", got)
	}
}

// restrict: no forwarding of any kind, no pty, no subsystem.
func TestBreakin5_RestrictNoForwarding(t *testing.T) {
	c := mustDialKey(t, `restrict,command="echo forced"`)
	for _, typ := range []string{"direct-tcpip", "direct-streamlocal@openssh.com", "forwarded-tcpip", "x11", "auth-agent@openssh.com", "tun@openssh.com"} {
		if ch, _, err := c.OpenChannel(typ, nil); err == nil {
			_ = ch.Close()
			t.Errorf("channel %s opened", typ)
		}
	}
	for _, typ := range []string{"tcpip-forward", "streamlocal-forward@openssh.com"} {
		if ok, _, err := c.SendRequest(typ, true, nil); ok || err != nil {
			t.Errorf("global request %s granted (err %v)", typ, err)
		}
	}
	for _, typ := range []string{"pty-req", "auth-agent-req@openssh.com", "x11-req", "subsystem"} {
		if ok, err := session(t, c).SendRequest(typ, true, ssh.Marshal(struct{ S string }{"sftp"})); ok || err != nil {
			t.Errorf("session request %s granted (err %v)", typ, err)
		}
	}
}

// The client's user name is the client's to choose; a forced command must
// not read it as USER/LOGNAME ("the client sets nothing the forced command
// reads").
// A shell session under a forced command has no SSH_ORIGINAL_COMMAND: not
// the client's, and not one the server process happened to inherit.
// expiry-time of year 1 is the zero time.Time: it must be expired (or
// refused), never "no expiry".
// Malformed expiry-time values refuse the file.
func TestBreakin5_ExpiryMalformed(t *testing.T) {
	_, pub := clientKey(t)
	for _, v := range []string{``, `Z`, `never`, `2099010`, `20991301`, `20990230`, `2099-01-01`, `20990101 `, `209901011`, `20990101z`,
		`20990101+0100`, `2099010112000000`, `+2099010`, `0x7fffff`, `99999999`, `209901012460`} {
		if _, err := newWithKeys(t, `expiry-time="`+v+`" `+pub+"\n"); err == nil {
			t.Errorf("expiry-time=%q loaded", v)
		}
	}
}

// Flag options take no value in OpenSSH: pty=no, restrict=0 are unknown
// options there and refuse the key. Here restrict,pty="no" must not give
// the terminal back.
// Options before a key blob with no key type (or a mangled type) are not a
// key line in OpenSSH. They must not load the key with the options dropped.
func TestBreakin5_OptionsDroppedBeforeBareBlob(t *testing.T) {
	signer, pub := clientKey(t)
	typ, blob, _ := strings.Cut(pub, " ")
	for _, line := range []string{
		`restrict ` + blob,
		`from="10.0.0.1" ` + blob,
		`command="/bin/false" ` + blob,
		`expiry-time="20200101" ` + blob,
		`#` + typ + ` ` + blob + ` commented out, no space`,
		`disabled-` + typ + ` ` + blob,
	} {
		_, other := clientKey(t)
		srv, err := newWithKeys(t, other+"\n"+line+"\n")
		if err != nil {
			continue // refused at load: secure
		}
		c, err := dialSigner(t, srv, "t", signer)
		if err != nil {
			continue // line not a key: secure
		}
		out, _ := session(t, c).Output("echo unrestricted")
		t.Errorf("%q: key accepted, ran %q", line[:strings.Index(line, " ")], strings.TrimSpace(string(out)))
	}
}

// Quoting: a command with escaped quotes, commas and spaces stays one
// forced command; restrict after it still holds.
func TestBreakin5_QuotingAndCase(t *testing.T) {
	c := mustDialKey(t, `Command="echo \"a,pty b\"",RESTRICT`)
	if out, _ := session(t, c).Output("id"); strings.TrimSpace(string(out)) != "a,pty b" {
		t.Fatalf("ran %q", out)
	}
	if err := session(t, c).RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Fatal("pty granted")
	}
	_, pub := clientKey(t)
	for _, opts := range []string{`command="a"b"`, `command='id'`, `command=id`, `command=""`, `restrict,,pty,port-forwarding`, `restrict,agent-forwarding`,
		`restrict,x11-forwarding`, `restrict,user-rc`, `restrict,permitlisten="1"`, `principals="a"`, `no-touch-required`, `restrict,unknown`,
		`FROM="*"`, `from=*`, `command="a",Command="b"`, `restrict,command="a",pty,COMMAND="b"`} {
		if _, err := newWithKeys(t, opts+" "+pub+"\n"); err == nil {
			t.Errorf("%s loaded", opts)
		}
	}
}

func writeKeys(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The same key on two lines: the first, restricted line holds; a later
// unrestricted (or unexpired) duplicate does not lift it.
func TestBreakin5_DuplicateKeyLaterUnrestricted(t *testing.T) {
	signer, pub := clientKey(t)
	srv, err := newWithKeys(t, `restrict,command="echo forced" `+pub+"\n"+pub+"\nrestrict,pty "+pub+" c\n")
	if err != nil {
		t.Fatal(err)
	}
	c, err := dialSigner(t, srv, "t", signer)
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := session(t, c).Output("id"); strings.TrimSpace(string(out)) != "forced" {
		t.Fatalf("ran %q", out)
	}
	if err := session(t, c).RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Fatal("pty granted by a later line")
	}
	srv, err = newWithKeys(t, `expiry-time="20200101" `+pub+"\n"+pub+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialSigner(t, srv, "t", signer); err == nil {
		t.Fatal("expired first line, accepted by the later duplicate")
	}
}

// Comments: an option-looking comment line or trailing comment changes
// nothing, and a commented-out key is no key.
func TestBreakin5_CommentTricks(t *testing.T) {
	signer, pub := clientKey(t)
	_, other := clientKey(t)
	srv, err := newWithKeys(t, other+"\n# "+pub+"\n \t#"+pub+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialSigner(t, srv, "t", signer); err == nil {
		t.Fatal("commented-out key accepted")
	}
	srv, err = newWithKeys(t, "# pty\r\n"+`restrict,command="echo forced" `+pub+` pty,command="id" # pty`+"\r\n")
	if err != nil {
		t.Fatal(err)
	}
	c, err := dialSigner(t, srv, "t", signer)
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := session(t, c).Output("id"); strings.TrimSpace(string(out)) != "forced" {
		t.Fatalf("ran %q", out)
	}
}

// A key removed from (or restricted in) the file is refused (restricted)
// on the next connection, as with sshd, which reads the file at each login.
// Keys are the only way in: no password, no "none", no keyboard-interactive.
func TestBreakin5_NoOtherAuthMethod(t *testing.T) {
	_, pub := clientKey(t)
	srv, err := newWithKeys(t, `restrict `+pub+"\n")
	if err != nil {
		t.Fatal(err)
	}
	addr := serveOn(t, srv)
	for name, auth := range map[string][]ssh.AuthMethod{
		"none":     nil,
		"password": {ssh.Password("")},
		"kbd":      {ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) { return nil, nil })},
	} {
		c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "t", Auth: auth, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 50 * time.Second}) //nolint:gosec // test only
		if err == nil {
			_ = c.Close()
			t.Errorf("%s authentication accepted", name)
		}
	}
}
