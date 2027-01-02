// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestServeSSHOrgMode: nfltr serve --ssh on a machine of an organisation,
// against a relay whose policy makes tcp services end to end encrypted
// (the public relay's), serves in organisation mode (v2.1.101 exited
// "not in organisation mode"). cli (group db, which the rules allow) opens
// the session the way nfltr ssh's ProxyCommand does (nfltr pipe, no
// --plain) and runs a command with a key in authorized_keys; eve (group
// ci, no rule) is refused before SSH (exit 10); a key not in
// authorized_keys is refused by SSH.
func TestServeSSHOrgMode(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t, "TCP_E2EE_POLICY=require")
	web, cli, eve := r.as(t, "web", "web"), r.as(t, "cli", "db"), r.as(t, "eve", "ci")
	signer := func() ssh.Signer {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	member, stranger := signer(), signer()
	keys := writeFile(t, t.TempDir(), "authorized_keys", string(ssh.MarshalAuthorizedKey(member.PublicKey())))

	cmd := web.nfltr("serve", "ssh", "--ssh", "--authorized-keys", keys, "--server", "127.0.0.1:"+strconv.Itoa(r.port))
	cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), "NFLTR_SHELL=/bin/sh")
	startProc(t, "serve ssh", cmd).waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "web/ssh") })

	// sshOver runs SSH over nfltr pipe web/ssh from machine m with key k.
	sshOver := func(m *relay, k ssh.Signer) (string, *proc, error) {
		local, remote := net.Pipe()
		pipe := m.dial("web/ssh")
		pipe.Stdin, pipe.Stdout = remote, remote
		p := startProc(t, "pipe", pipe)
		defer func() { _ = local.Close(); _ = remote.Close() }()
		_ = local.SetDeadline(time.Now().Add(30 * time.Second))
		c, chans, reqs, err := ssh.NewClientConn(local, "web.ssh", &ssh.ClientConfig{User: "t",
			Auth: []ssh.AuthMethod{ssh.PublicKeys(k)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()}) // #nosec G106 -- the host certificate check is sshpin_test's
		if err != nil {
			return "", p, err
		}
		client := ssh.NewClient(c, chans, reqs)
		defer func() { _ = client.Close() }()
		s, err := client.NewSession()
		if err != nil {
			return "", p, err
		}
		var out bytes.Buffer
		s.Stdout = &out
		err = s.Run("echo hello from web")
		return out.String(), p, err
	}

	if out, p, err := sshOver(cli, member); err != nil || out != "hello from web\n" {
		t.Fatalf("member with a rule and an authorized key: %q, %v\n%s", out, err, p.output())
	}
	if _, p, err := sshOver(eve, member); err == nil || p.exitCode(t, 30*time.Second) != 10 {
		t.Fatalf("member without a rule: want refused before SSH (exit 10), got %v\n%s", err, p.output())
	}
	if _, _, err := sshOver(cli, stranger); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Fatalf("key not in authorized_keys: want SSH to refuse it, got %v", err)
	}
}

// TestSSHOrgWithoutAGrantIsRefusedAsPipe: nfltr ssh --org to a machine of
// another organisation, from a machine that holds no grant of it, says and
// exits as nfltr pipe --org does (it panicked), names the request that
// asks for the access, and never starts ssh.
func TestSSHOrgWithoutAGrantIsRefusedAsPipe(t *testing.T) {
	t.Parallel() // its own relay
	const org = "o-aaaaaaaaaaaaaaaaaaaaaaaaaa"
	eng := startRelay(t).as(t, "eng-1", "db")
	_, pipe := eng.dialRun(t, "", 3, "not_found", "--org", org, "db-1/ssh")
	ssh := startProc(t, "ssh", eng.nfltr("ssh", "--server", eng.httpAddr(), "--org", org, "admin@db-1/ssh"))
	if got := ssh.exitCode(t, 30*time.Second); got != 3 {
		t.Fatalf("nfltr ssh --org with no grant: exit %d, want pipe's 3\n%s", got, ssh.output())
	}
	want, got := pipe.events("error"), ssh.events("error")
	if len(got) != 1 || got[0].Code != want[0].Code || got[0].Message != want[0].Message {
		t.Fatalf("nfltr ssh --org with no grant says %+v, want pipe's line %+v\n%s", got, want, ssh.output())
	}
	if ask := "nfltr access request db-1/ssh --org " + org + " --reason WHY"; strings.Count(got[0].Message, ask) != 1 {
		t.Errorf("the refusal %q does not name %q once", got[0].Message, ask)
	}
}
