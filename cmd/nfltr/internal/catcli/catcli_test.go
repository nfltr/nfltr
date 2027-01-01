// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// machines holds the directories of inboxMachine: the process's one machine
// (transportcli.OrgMachine) watches its directory and writes into it until the
// process ends, so no test's end may remove it.
var machines string

func TestMain(m *testing.M) {
	var err error
	if machines, err = os.MkdirTemp("", "catcli"); err != nil {
		panic(err)
	}
	code := agentcliguard.Run(m)
	if os.RemoveAll(machines) != nil { // the watcher wrote meanwhile; without its files it writes no more
		_ = os.RemoveAll(machines)
	}
	os.Exit(code)
}

const testOrgID = "o-abcdefghijklmnopqrstuvwxyz"

// ssh on an enrolled machine checks the host certificate of the
// machine the target names, under its organisation name (the agent part),
// with StrictHostKeyChecking yes: a host without the certificate is
// refused, never offered as a first use (mutant org-first-use), and a
// revoked one by the machine's KRL (RevokedHostKeys); the organisation's
// CA is the one nfltr ssh pinned (UserKnownHostsFile, pinOrgCA). The pipe
// is an organisation session (serve --ssh's mode: no --plain) and carries
// the pipe flags.
func TestSSHArgvOrgChecksTheHostCertificate(t *testing.T) {
	argv, err := sshArgv("/usr/bin/nfltr", []string{"--server=relay:443"}, "admin", "web-1/ssh", "web-1", testOrgID, "/home/u/my nfltr/revoked-hosts.krl", "/home/u/my nfltr/ssh_known_hosts", []string{"uptime"})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(argv, "\n")
	for _, want := range []string{
		"ProxyCommand=/usr/bin/nfltr pipe --server=relay:443 web-1/ssh",
		"HostKeyAlias=web-1." + testOrgID + ".internal",
		"StrictHostKeyChecking=yes",
		`RevokedHostKeys="/home/u/my nfltr/revoked-hosts.krl"`,
		`UserKnownHostsFile="/home/u/my nfltr/ssh_known_hosts"`,
		"-l\nadmin",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("argv lacks %q:\n%s", want, got)
		}
	}
	if !slices.Equal(argv[len(argv)-2:], []string{"web-1.ssh", "uptime"}) {
		t.Fatalf("host and command: %q", argv)
	}
	if _, err := sshArgv("nfltr", nil, "", "Web_1/ssh", "Web_1", testOrgID, "k", "h", nil); err == nil {
		t.Error("an organisation name that is not one accepted")
	}
	plain, _ := sshArgv("nfltr", nil, "", "home/ssh", "home", "", "", "", nil)
	if p := strings.Join(plain, " "); strings.Contains(p, "StrictHostKeyChecking") || strings.Contains(p, "RevokedHostKeys") || strings.Contains(p, "UserKnownHostsFile") {
		t.Errorf("not enrolled: %q", plain)
	}
}

// serve --ssh's agent is the machine's organisation name, the principal of
// its host certificate: another explicit --agent is refused (mutant
// org-any-agent-id); none is set to it.
func TestServeSSHAgentIsTheOrganisationName(t *testing.T) {
	//serial: enrols an organisation in the process's nfltr config directory, which the other serve tests read
	now := time.Now()
	o := orgmachinetest.New(t, now)
	o.Enrol(t, orgmachine.Dir(filepath.Dir(cliconfig.ConfigPath())), "web-1", now, "web")
	if _, err := orgName("web-2", true); err == nil {
		t.Fatal("--agent web-2 on machine web-1 accepted")
	}
	name, err := orgName("host-default", false)
	if err != nil || name != "web-1" {
		t.Fatalf("agent %q, %v; want web-1", name, err)
	}
	// The --ssh service hands each session's caller to the SSH server
	// (identity: proxy-v2, in organisation mode): the server serves nothing
	// without it, and it starts with no authorized_keys file (a rule logs
	// in).
	machinetest.EnrolledGuard(t)
	var v serveFlags
	fs := serveFlagSet(&v)
	fs.SetOutput(io.Discard)
	rest, err := cliutil.ParseInterspersed(fs, []string{"ssh", "--ssh", "--authorized-keys", filepath.Join(t.TempDir(), "none")})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f, code := v.load(ctx, func() {}, rest, map[string]bool{})
	if code != -1 || f.Identity == nil || len(f.Identity.Services) != 1 {
		t.Fatalf("serve ssh --ssh with no authorized_keys: exit %d (%s), want it served", code, v.loadErr)
	}
	if svc := f.Identity.Services[0]; svc.Identity != agent.IdentityProxyV2 || svc.Org == nil || svc.Queue == nil {
		t.Fatalf("the ssh service: identity %q, organisation mode %v, queue %v; want the caller handed to the server in this process, in organisation mode", svc.Identity, svc.Org != nil, svc.Queue != nil)
	}
}

func TestServeRefusesBadModes(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{},
		{"Bad_Name"},
		{"db", "--forward", "localhost:1", "--ssh"},
		{"ssh", "--ssh", "--publish", "db"},
		{"db", "extra"},
		{"db", "--direct", "maybe", "--forward", "localhost:1"},
		{"db", "--tls-cert", "c.pem", "--forward", "localhost:1"},
	} {
		var v serveFlags
		fs := serveFlagSet(&v)
		fs.SetOutput(io.Discard)
		rest, err := parse(fs, args)
		if err != nil {
			continue
		}
		if _, code := v.load(context.Background(), func() {}, rest, map[string]bool{}); code != 1 {
			t.Errorf("serve %q: exit %d, want 1", args, code)
		}
	}
}

// The front refuses a session beyond --max-sessions (a reset, as the
// agent's session does: its client reads a failure, never a clean end of
// no bytes, after which nfltr pipe exited 0 with nothing: network-faults
// loss-20pct) and ends the command after the first session with --once.
func TestFrontLimits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ended := make(chan struct{})
		f := &front{once: true, done: func() { close(ended) }, serveConn: func(c net.Conn) { _, _ = io.Copy(c, c) }}
		q := &memQueue{conns: make(chan net.Conn), done: make(chan struct{})}
		defer q.Close() //nolint:errcheck
		f.run("", q)
		c1, _ := q.open()
		go func() { _, _ = c1.Write([]byte("hi")) }()
		buf := make([]byte, 2)
		if _, err := io.ReadFull(c1, buf); err != nil || !bytes.Equal(buf, []byte("hi")) {
			t.Fatalf("echo %q %v", buf, err)
		}
		c2, s2 := q.open()
		synctest.Wait()
		select {
		case <-s2.reset:
		default:
			t.Fatal("the session beyond --once was not reset")
		}
		if n, err := c2.Read(buf); err == nil {
			t.Fatalf("second session served (%d bytes) beyond --once", n)
		}
		_ = c1.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		select {
		case <-ended:
		case <-ctx.Done():
			t.Fatal("--once did not end after the first session")
		}
	})
}

// memQueue is a session queue in memory (the agent's comes only through an
// agent): open hands front a session, refused by its Reset.
type memQueue struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (q *memQueue) Accept() (net.Conn, error) {
	select {
	case c := <-q.conns:
		return c, nil
	case <-q.done:
		return nil, net.ErrClosed
	}
}

func (q *memQueue) Close() error   { q.once.Do(func() { close(q.done) }); return nil }
func (q *memQueue) Addr() net.Addr { return &net.UnixAddr{Name: "queue", Net: "mem"} }

// open queues a session: the client's end, and front's.
func (q *memQueue) open() (net.Conn, *queuedConn) {
	a, b := net.Pipe()
	s := &queuedConn{Conn: b, reset: make(chan struct{})}
	q.conns <- s
	return a, s
}

// queuedConn is a queued session whose Reset is seen (closes reset).
type queuedConn struct {
	net.Conn
	reset chan struct{}
}

func (c *queuedConn) Reset() error { close(c.reset); return c.Conn.Close() }

func parse(fs interface {
	Parse([]string) error
	Args() []string
}, args []string) ([]string, error) {
	err := fs.Parse(args)
	return fs.Args(), err
}
