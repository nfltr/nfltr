// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sshd

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
)

// handoff is the agent's hand-off of a caller: a PROXY v2 header, command
// LOCAL, no addresses, the given TLVs (type, value pairs) in order.
func handoff(tlvs ...any) []byte {
	var body []byte
	for i := 0; i < len(tlvs); i += 2 {
		v := tlvs[i+1].(string)
		body = append(body, byte(tlvs[i].(int)))
		body = binary.BigEndian.AppendUint16(body, uint16(len(v)))
		body = append(body, v...)
	}
	h := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x20, 0x00)
	h = binary.BigEndian.AppendUint16(h, uint16(len(body)))
	return append(h, body...)
}

// laptopHandoff is the hand-off of machine laptop's session to ssh.
func laptopHandoff() []byte {
	return handoff(tlvMachine, "laptop", tlvGroups, "all,ops", tlvService, "ssh")
}

// rules is an OrgLogin's rules in a test: admit says whether the caller is
// named; change swaps it and signals the change.
type rules struct {
	mu      sync.Mutex
	admit   bool
	until   time.Time
	changed chan struct{}
	asked   []Caller
}

func newRules(admit bool) *rules {
	return &rules{admit: admit, until: time.Now().Add(24 * time.Hour), changed: make(chan struct{})}
}

func (r *rules) login() *OrgLogin {
	return &OrgLogin{Service: "ssh", Check: func(c Caller, _ time.Time) (time.Time, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.asked = append(r.asked, c)
		if !r.admit {
			return time.Time{}, errors.New("no access rule names " + c.Machine + " for build-box/ssh")
		}
		return r.until, nil
	}, Changed: func() <-chan struct{} {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.changed
	}}
}

func (r *rules) change(admit bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.admit = admit
	close(r.changed)
	r.changed = make(chan struct{})
}

func (r *rules) checks() []Caller {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Caller(nil), r.asked...)
}

// orgServer is a server with OrgLogin r and the authorized_keys content
// keys ("": no file).
func orgServer(t *testing.T, r *rules, keys string) *Server {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authorized_keys")
	if keys != "" {
		if err := os.WriteFile(path, []byte(keys), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := New(Config{AuthorizedKeysFile: path, OrgLogin: r.login(), Shell: "/bin/sh", HostSigner: testSigner(t)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return srv
}

// dialOrg serves one in-memory connection that starts with first (the
// agent's hand-off, or what stands in its place) and dials it as an ssh
// client with auth.
func dialOrg(t *testing.T, srv *Server, first []byte, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	t.Helper()
	return dialOrgServed(t, srv, first, make(chan struct{}), auth...)
}

// dialOrgServed is dialOrg; served is closed once the server left the
// connection.
func dialOrgServed(t *testing.T, srv *Server, first []byte, served chan struct{}, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	t.Helper()
	c, s := bufferedPipe()
	go func() { defer close(served); srv.ServeConn(s) }()
	t.Cleanup(func() { _ = c.Close(); <-served })
	if len(first) > 0 {
		if _, err := c.Write(first); err != nil {
			return nil, err
		}
	}
	cc, chans, reqs, err := ssh.NewClientConn(c, "build-box", &ssh.ClientConfig{User: "whoever", Auth: auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey()}) //nolint:gosec // test only
	if err != nil {
		return nil, err
	}
	return ssh.NewClient(cc, chans, reqs), nil
}

// bufferedPipe is an in-memory connection whose writes do not wait for the
// other end's read (SSH's two ends each send their banner first, which
// net.Pipe alone deadlocks on).
func bufferedPipe() (net.Conn, net.Conn) {
	a, b := net.Pipe()
	return newBuffered(a), newBuffered(b)
}

type buffered struct {
	net.Conn
	q    chan []byte
	once sync.Once
	done chan struct{}
}

func newBuffered(c net.Conn) *buffered {
	b := &buffered{Conn: c, q: make(chan []byte, 4096), done: make(chan struct{})}
	go func() {
		for {
			select {
			case p := <-b.q:
				if _, err := c.Write(p); err != nil {
					return
				}
			case <-b.done:
				return
			}
		}
	}()
	return b
}

func (b *buffered) Write(p []byte) (int, error) {
	select {
	case b.q <- append([]byte(nil), p...):
		return len(p), nil
	case <-b.done:
		return 0, net.ErrClosed
	}
}

func (b *buffered) Close() error {
	b.once.Do(func() { close(b.done) })
	return b.Conn.Close()
}

// TestOrgLoginByRuleNeedsNoKey: a caller the rules name is logged in with
// no SSH key, as the hand-off named it, and its command runs as the
// serving process's user whatever user name the client sent; a caller they
// do not name is refused without a key and logged in with one, the two
// ways side by side.
func TestOrgLoginByRuleNeedsNoKey(t *testing.T) {
	t.Parallel()
	signer, pub := clientKey(t)
	t.Run("named by a rule, no key", func(t *testing.T) {
		t.Parallel()
		r := newRules(true)
		c, err := dialOrg(t, orgServer(t, r, ""), handoff(tlvMachine, "laptop", tlvPerson, "ann@example.com", tlvGroups, "all,ops", tlvService, "ssh"))
		if err != nil {
			t.Fatalf("a caller the rules name, no key: %v", err)
		}
		defer c.Close() //nolint:errcheck
		want := Caller{Machine: "laptop", Person: "ann@example.com", Groups: []string{"all", "ops"}, Service: "ssh"}
		if got := r.checks(); len(got) != 1 || got[0].Machine != want.Machine || got[0].Person != want.Person || strings.Join(got[0].Groups, ",") != "all,ops" || got[0].Service != "ssh" {
			t.Fatalf("the rules were asked of %+v, want once of %+v", got, want)
		}
		out, err := session(t, c).CombinedOutput("id -un")
		me, _ := os.LookupEnv("USER")
		if err != nil || strings.TrimSpace(string(out)) == "whoever" || (me != "" && strings.TrimSpace(string(out)) != me) {
			t.Fatalf("id -un: %q, %v: want the serving process's user (%q), never the client's name", out, err, me)
		}
	})
	t.Run("not named, no key", func(t *testing.T) {
		t.Parallel()
		r := newRules(false)
		if c, err := dialOrg(t, orgServer(t, r, pub+"\n"), laptopHandoff()); err == nil {
			_ = c.Close()
			t.Fatal("a caller no rule names logged in with no key")
		}
		if len(r.checks()) == 0 {
			t.Fatal("the rules were not asked")
		}
	})
	t.Run("not named, a key", func(t *testing.T) {
		t.Parallel()
		c, err := dialOrg(t, orgServer(t, newRules(false), pub+"\n"), laptopHandoff(), ssh.PublicKeys(signer))
		if err != nil {
			t.Fatalf("a key of authorized_keys, no rule: %v", err)
		}
		defer c.Close() //nolint:errcheck
		if out, err := session(t, c).CombinedOutput("echo by-key"); err != nil || strings.TrimSpace(string(out)) != "by-key" {
			t.Fatalf("the key's session: %q, %v", out, err)
		}
	})
	t.Run("named and a key", func(t *testing.T) {
		t.Parallel()
		c, err := dialOrg(t, orgServer(t, newRules(true), pub+"\n"), laptopHandoff(), ssh.PublicKeys(signer))
		if err != nil {
			t.Fatalf("a rule and a key: %v", err)
		}
		_ = c.Close()
	})
	t.Run("no authorized_keys file, a key", func(t *testing.T) {
		t.Parallel()
		if c, err := dialOrg(t, orgServer(t, newRules(false), ""), laptopHandoff(), ssh.PublicKeys(signer)); err == nil {
			_ = c.Close()
			t.Fatal("a key logged in with no authorized_keys file")
		}
	})
}

// TestOrgLoginNeedsTheAgentsHandoff: the caller comes from the hand-off
// the connection starts with and from nothing else. Without one, or with
// one the server cannot read, the connection is closed before SSH and the
// rules are never asked, though they would admit and the client holds a
// key of authorized_keys (GroupMirror.tla ShellExplicit; mutant
// shell-absent-identity).
func TestOrgLoginNeedsTheAgentsHandoff(t *testing.T) {
	t.Parallel()
	signer, pub := clientKey(t)
	v1 := []byte("PROXY TCP4 192.0.2.1 192.0.2.2 1000 22\r\n")
	proxied := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x21, 0x11, 0, 12, 192, 0, 2, 1, 192, 0, 2, 2, 3, 232, 0, 22)
	whole := laptopHandoff()
	for name, first := range map[string][]byte{
		"none: the client's SSH banner first":   nil,
		"a PROXY v1 line":                       v1,
		"a PROXY command with addresses":        proxied,
		"cut short":                             whole[:len(whole)-3],
		"no machine":                            handoff(tlvGroups, "all", tlvService, "ssh"),
		"an empty machine":                      handoff(tlvMachine, "", tlvService, "ssh"),
		"the machine twice":                     handoff(tlvMachine, "laptop", tlvMachine, "root", tlvService, "ssh"),
		"no service":                            handoff(tlvMachine, "laptop"),
		"another service":                       handoff(tlvMachine, "laptop", tlvService, "pg"),
		"an unknown field":                      handoff(tlvMachine, "laptop", tlvService, "ssh", 0xE5, "x"),
		"a foreign mark that is not 1":          handoff(tlvMachine, "laptop", tlvService, "ssh", tlvForeign, "0"),
		"a machine name with a line break":      handoff(tlvMachine, "laptop\nroot", tlvService, "ssh"),
		"a machine name that is not UTF-8":      handoff(tlvMachine, "lap\xfftop", tlvService, "ssh"),
		"a length past the header's own length": append(append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x20, 0x00, 0, 5), 0xE0, 0, 9, 'l', 'a'),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRules(true)
			c, err := dialOrg(t, orgServer(t, r, pub+"\n"), first, ssh.PublicKeys(signer))
			if err == nil {
				_ = c.Close()
				t.Fatal("logged in without the agent's hand-off")
			}
			if got := r.checks(); len(got) != 0 {
				t.Fatalf("the rules were asked of %+v: a caller from no hand-off", got)
			}
		})
	}
	// What the client sends after the agent's hand-off is SSH's to read: a
	// second header naming another machine names nobody.
	t.Run("a second hand-off, the client's", func(t *testing.T) {
		t.Parallel()
		r := newRules(false)
		first := append(laptopHandoff(), handoff(tlvMachine, "root-laptop", tlvService, "ssh")...)
		if c, err := dialOrg(t, orgServer(t, r, ""), first); err == nil {
			_ = c.Close()
			t.Fatal("logged in after a second hand-off")
		}
		for _, c := range r.checks() {
			if c.Machine != "laptop" {
				t.Fatalf("the rules were asked of %q: the client's own header named the caller", c.Machine)
			}
		}
	})
}

// TestOrgLoginEndsALiveShellWhenItsRuleGoes: a change after which the
// rules no longer name the caller ends its shell: the connection is closed
// and its command killed. A change that still names it ends nothing, and a
// session a key logged in is not the rules' to end (GroupMirror.tla
// ShellAdmits: a state that refuses a login ends a live shell; witness
// W_ShellRuleRemoved).
func TestOrgLoginEndsALiveShellWhenItsRuleGoes(t *testing.T) {
	t.Parallel()
	signer, pub := clientKey(t)
	// held starts command once it has said it runs, and returns the wait
	// for its end.
	held := func(t *testing.T, c *ssh.Client, command string) (wait func() error) {
		t.Helper()
		s := session(t, c)
		out, err := s.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Start("echo up; exec " + command); err != nil {
			t.Fatal(err)
		}
		if b := make([]byte, 3); func() bool { _, err := out.Read(b); return err != nil || string(b[:2]) != "up" }() {
			t.Fatal("the command did not start")
		}
		return s.Wait
	}
	t.Run("by rule", func(t *testing.T) {
		t.Parallel()
		r := newRules(true)
		c, err := dialOrg(t, orgServer(t, r, ""), laptopHandoff())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()                    //nolint:errcheck
		wait := held(t, c, "sleep 100000") // ends only when killed
		r.change(true)                     // a newer status that still names the caller
		if out, err := session(t, c).CombinedOutput("echo still"); err != nil || strings.TrimSpace(string(out)) != "still" {
			t.Fatalf("after a change that still names the caller: %q, %v", out, err)
		}
		r.change(false) // the rule removed
		if err := wait(); err == nil {
			t.Fatal("the command ended cleanly: want its shell cut")
		}
		if err := c.Wait(); err == nil {
			t.Fatal("the connection ended cleanly: want it closed by the server")
		}
		if _, err := c.NewSession(); err == nil {
			t.Fatal("a new session on a login whose rule is gone")
		}
	})
	t.Run("by key", func(t *testing.T) {
		t.Parallel()
		r := newRules(false)
		c, err := dialOrg(t, orgServer(t, r, pub+"\n"), laptopHandoff(), ssh.PublicKeys(signer))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()   //nolint:errcheck
		held(t, c, "cat") // ends with its input: this server leaves a command running when a client goes away
		r.change(false)
		if out, err := session(t, c).CombinedOutput("echo still"); err != nil || strings.TrimSpace(string(out)) != "still" {
			t.Fatalf("a key's session after a change of the rules: %q, %v", out, err)
		}
	})
}

// TestOrgLoginEndsWithItsRules: a login by rule ends when its rules do (a
// status grown stale: no change arrives), not before, and goes on past the
// first end when a check then still admits it.
func TestOrgLoginEndsWithItsRules(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newRules(true)
		start := time.Now()
		r.until = start.Add(time.Hour)
		c, err := dialOrg(t, orgServer(t, r, ""), laptopHandoff())
		if err != nil {
			t.Fatal(err)
		}
		ended := make(chan time.Time, 1)
		go func() { _ = c.Wait(); ended <- time.Now() }()
		// At the first end the rules still admit, for another hour.
		ctx, cancel := context.WithTimeout(t.Context(), 59*time.Minute)
		<-ctx.Done()
		cancel()
		r.mu.Lock()
		r.until = start.Add(2 * time.Hour)
		r.mu.Unlock()
		ctx, cancel = context.WithTimeout(t.Context(), time.Hour+30*time.Second)
		<-ctx.Done() // 1h59m30s: between two of the login's looks at its rules, one a minute
		cancel()
		select {
		case at := <-ended:
			t.Fatalf("the login ended after %s: its rules admit until 2h", at.Sub(start))
		default:
		}
		// At the second the rules are stale: no change, the timer alone.
		r.mu.Lock()
		r.admit = false
		r.mu.Unlock()
		if at := <-ended; at.Sub(start) != 2*time.Hour {
			t.Fatalf("the login ended after %s, want at its rules' end, 2h", at.Sub(start))
		}
	})
}

// TestOrgLoginConfig: OrgLogin serves with no authorized_keys file or key
// (the rule alone logs in), still refuses a key line it does not honour,
// and is refused half configured or beside NoAuth.
func TestOrgLoginConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	login := newRules(true).login()
	if _, err := New(Config{AuthorizedKeysFile: filepath.Join(dir, "missing"), OrgLogin: login, HostSigner: testSigner(t)}); err != nil {
		t.Errorf("no authorized_keys file: %v, want it served by rule", err)
	}
	if _, err := New(Config{AuthorizedKeysFile: filepath.Join(dir, "missing"), HostSigner: testSigner(t)}); err == nil {
		t.Error("no authorized_keys file and no OrgLogin: want refused, nobody could log in")
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("# no key yet\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{AuthorizedKeysFile: empty, OrgLogin: login, HostSigner: testSigner(t)}); err != nil {
		t.Errorf("an authorized_keys file with no key: %v, want it served by rule", err)
	}
	_, pub := clientKey(t)
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte(`from="10.0.0.1" `+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{AuthorizedKeysFile: bad, OrgLogin: login, HostSigner: testSigner(t)}); err == nil {
		t.Error("a key line with from=: want refused with OrgLogin too")
	}
	if _, err := New(Config{OrgLogin: &OrgLogin{Service: "ssh"}, HostSigner: testSigner(t)}); err == nil {
		t.Error("OrgLogin with no Check: want refused")
	}
	if _, err := New(Config{NoAuth: true, OrgLogin: login, HostSigner: testSigner(t)}); err == nil {
		t.Error("OrgLogin beside NoAuth: want refused")
	}
}

// A caller of another organisation, let in to the service by a grant, may
// carry the very name a rule gives the shell to: its own organisation
// chose it. The rule never logs it in, and is not even asked; a key of
// authorized_keys still does.
func TestOrgLoginNeverByAnotherOrganisationsName(t *testing.T) {
	t.Parallel()
	foreign := handoff(tlvMachine, "laptop", tlvPerson, "ann@example.com", tlvGroups, "all,ops", tlvService, "ssh", tlvForeign, "1")
	signer, pub := clientKey(t)
	r := newRules(true) // the rules name laptop
	srv := orgServer(t, r, pub)
	if c, err := dialOrg(t, srv, foreign); err == nil {
		_ = c.Close()
		t.Error("another organisation's laptop got a shell by this organisation's rule for laptop")
	}
	if asked := r.checks(); len(asked) != 0 {
		t.Errorf("the rules were asked of another organisation's names: %+v", asked)
	}
	c, err := dialOrg(t, srv, foreign, ssh.PublicKeys(signer))
	if err != nil {
		t.Fatalf("its key in authorized_keys: %v, want logged in", err)
	}
	_ = c.Close()
}

// TestDeniedCallerIsToldTheNextStep: a caller no rule names is told
// Denied's words once, after every key it has was refused, or at once when
// it has none; one a key logs in is told nothing, and the method that
// tells it admits nobody.
func TestDeniedCallerIsToldTheNextStep(t *testing.T) {
	t.Parallel()
	good, pub := clientKey(t)
	bad, _ := clientKey(t)
	for name, c := range map[string]struct {
		keys []ssh.Signer
		in   bool
	}{
		"no key":                  {},
		"a refused key":           {keys: []ssh.Signer{bad}},
		"a refused key, then one": {keys: []ssh.Signer{bad, good}, in: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := newRules(false).login()
			o.Denied = func(c Caller) string { return "run this for " + c.Machine }
			path := filepath.Join(t.TempDir(), "authorized_keys")
			if err := os.WriteFile(path, []byte(pub+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			srv, err := New(Config{AuthorizedKeysFile: path, OrgLogin: o, Shell: "/bin/sh", HostSigner: testSigner(t)})
			if err != nil {
				t.Fatal(err)
			}
			conn, s := bufferedPipe()
			served := make(chan struct{})
			go func() { defer close(served); srv.ServeConn(s) }()
			defer func() { _ = conn.Close(); <-served }()
			if _, err := conn.Write(laptopHandoff()); err != nil {
				t.Fatal(err)
			}
			var said []string
			answer := func(string, string, []string, []bool) ([]string, error) { return []string{"let me in"}, nil }
			cc, _, _, err := ssh.NewClientConn(conn, "build-box", &ssh.ClientConfig{User: "u",
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(c.keys...), ssh.KeyboardInteractive(answer)}, // OpenSSH's order
				BannerCallback:  func(m string) error { said = append(said, m); return nil },
				HostKeyCallback: ssh.InsecureIgnoreHostKey()}) //nolint:gosec // test only
			if err == nil {
				_ = cc.Close()
			}
			if (err == nil) != c.in {
				t.Fatalf("logged in: %v, want %v (%v)", err == nil, c.in, err)
			}
			if got := strings.Join(said, "|"); c.in && got != "" || !c.in && got != "run this for laptop\n" {
				t.Errorf("told %q", got)
			}
		})
	}
}
