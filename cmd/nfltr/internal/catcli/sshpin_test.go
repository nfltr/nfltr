// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nfltr/nfltr/internal/adapters/inbound/sshd"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// orgShell is an organisation with machine web-1 serving nfltr serve --ssh's
// SSH (its host certificate, no client auth) and the directory laptop
// enrolled as machine laptop, whose nfltr ssh pinned the organisation's
// CA in kh.
type orgShell struct {
	orgID, kh, krl, laptop string
	port                   int
	org                    *orgmachinetest.Org
	now                    time.Time
}

func newOrgShell(t *testing.T) orgShell {
	t.Helper()
	now, tmp := time.Now(), t.TempDir()
	o := orgmachinetest.New(t, now)
	laptop := filepath.Join(tmp, "laptop")
	o.Enrol(t, laptop, "laptop", now, "ci")
	srvDir := filepath.Join(tmp, "web-1")
	o.Enrol(t, srvDir, "web-1", now, "web")
	m, err := orgmachine.Open(srvDir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := sshd.New(sshd.Config{NoAuth: true, Shell: "/bin/sh", HostSigner: m.HostSigner})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.ServeConn(c)
		}
	}()
	lm, err := orgmachine.Open(laptop)
	if err != nil {
		t.Fatal(err)
	}
	kh, err := pinOrgCA(lm, now)
	if err != nil {
		t.Fatal(err)
	}
	krl, err := lm.KRL()
	if err != nil {
		t.Fatal(err)
	}
	return orgShell{orgID: o.Issuer.OrgID(), kh: kh, krl: krl, laptop: laptop, port: ln.Addr().(*net.TCPAddr).Port, org: o, now: now}
}

// nfltr ssh pins the organisation's CA in a known_hosts file of its own in
// the machine's organisation directory: one @cert-authority line, the
// issuer's key for *.<org>.internal, and the same file again on the next
// run.
func TestPinOrgCAWritesOneCertAuthorityLine(t *testing.T) {
	s := newOrgShell(t)
	data, err := os.ReadFile(s.kh)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(s.kh) != s.laptop || strings.Count(string(data), "\n") != 1 {
		t.Fatalf("%s:\n%s", s.kh, data)
	}
	marker, hosts, _, _, rest, err := ssh.ParseKnownHosts(data)
	if err != nil || marker != "cert-authority" || len(hosts) != 1 || hosts[0] != "*."+orgid.Domain(s.orgID) || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("pin line: marker %q hosts %v rest %q err %v", marker, hosts, rest, err)
	}
	lm, err := orgmachine.Open(s.laptop)
	if err != nil {
		t.Fatal(err)
	}
	again, err := pinOrgCA(lm, s.now)
	if err != nil {
		t.Fatal(err)
	}
	if data2, _ := os.ReadFile(again); again != s.kh || !bytes.Equal(data2, data) {
		t.Fatalf("a second pin: %s\n%s", again, data2)
	}
}

// A client that trusts the organisation's CA (the line nfltr ssh pinned,
// as OpenSSH reads it) takes web-1's host certificate for web-1 and
// refuses it for any other name: a certificate for another machine's name
// is not accepted.
func TestTrustedCAChecksTheMachineName(t *testing.T) {
	s := newOrgShell(t)
	data, err := os.ReadFile(s.kh)
	if err != nil {
		t.Fatal(err)
	}
	_, _, ca, _, _, err := ssh.ParseKnownHosts(data)
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{IsHostAuthority: func(k ssh.PublicKey, addr string) bool {
		host, _, _ := net.SplitHostPort(addr)
		return bytes.Equal(k.Marshal(), ca.Marshal()) && strings.HasSuffix(host, "."+orgid.Domain(s.orgID))
	}}
	dial := func(alias string) error {
		c, err := ssh.Dial("tcp", "127.0.0.1:"+strconv.Itoa(s.port), &ssh.ClientConfig{User: "t",
			HostKeyCallback: func(_ string, r net.Addr, k ssh.PublicKey) error { return checker.CheckHostKey(alias+":22", r, k) },
			Timeout:         10 * time.Second})
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	if err := dial(orgid.MachineDNS("web-1", s.orgID)); err != nil {
		t.Fatalf("web-1 as web-1: %v", err)
	}
	if err := dial(orgid.MachineDNS("web-2", s.orgID)); err == nil {
		t.Fatal("web-1's host certificate taken as web-2's")
	}
}

// OpenSSH itself, with the known_hosts nfltr ssh pinned and the other
// options nfltr ssh passes (HostKeyAlias the machine's name,
// StrictHostKeyChecking yes, RevokedHostKeys the KRL it named): web-1 with
// no prompt, web-2's name refused, without the trust line no first use, and
// once web-1 is revoked and the laptop rereads the CRL, web-1 refused.
func TestOpenSSHTrustsOrgHostCert(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("no OpenSSH client on PATH")
	}
	s := newOrgShell(t)
	empty := filepath.Join(t.TempDir(), "known_hosts")
	run := func(alias, kh string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "ssh", "-F", "/dev/null", "-p", strconv.Itoa(s.port), // #nosec G204 -- test-chosen arguments
			"-o", "UserKnownHostsFile="+kh, "-o", "GlobalKnownHostsFile=/dev/null",
			"-o", "HostKeyAlias="+alias, "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
			"-o", `RevokedHostKeys="`+s.krl+`"`,
			"-o", "ConnectTimeout=10", "t@127.0.0.1", "echo", "org5-ok").CombinedOutput()
		return string(out), err
	}
	if out, err := run(orgid.MachineDNS("web-1", s.orgID), s.kh); err != nil || !strings.Contains(out, "org5-ok") {
		t.Fatalf("ssh to web-1: %v\n%s", err, out)
	}
	if out, err := run(orgid.MachineDNS("web-2", s.orgID), s.kh); err == nil || strings.Contains(out, "org5-ok") {
		t.Fatalf("ssh took web-1's certificate as web-2's:\n%s", out)
	} else if !strings.Contains(out, "not a listed principal") {
		t.Fatalf("ssh refused web-2 for another reason than the principal:\n%s", out)
	}
	if out, err := run(orgid.MachineDNS("web-1", s.orgID), empty); err == nil || strings.Contains(out, "org5-ok") {
		t.Fatalf("ssh without the trust line connected:\n%s", out)
	}
	s.org.Revoke(t, "web-1", s.now.Add(2*time.Second))
	laptop, err := orgmachine.Open(s.laptop) // a reread of the CRL, as nfltr ssh's
	if err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.KRL(); err != nil {
		t.Fatal(err)
	}
	if out, err := run(orgid.MachineDNS("web-1", s.orgID), s.kh); err == nil || strings.Contains(out, "org5-ok") {
		t.Fatalf("ssh took revoked web-1's certificate:\n%s", out)
	} else if !strings.Contains(out, "revoked") {
		t.Fatalf("ssh refused revoked web-1 for another reason than the KRL:\n%s", out)
	}
}
