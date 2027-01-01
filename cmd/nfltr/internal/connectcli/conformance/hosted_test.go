// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"golang.org/x/crypto/ssh"
)

// TestHostedMembersReachRootOff (the relay server's
// spec/HostedIssuer; relay orgenrol TestHostedMembersRenewThroughTheRelayIssuerOff
// at nfltr level): the root's machine makes the organisation, delegates
// renewal to the relay's hosted signer and adds two members, then goes
// off. Past their certificates' life the members renew through the relay
// (nfltr serve, nfltr pipe: no user command) and keep reaching each other.
// The root's machine back for a moment revokes one: the hosted signer
// renews it no more, so past its certificate's life the other refuses it.
// Before that the root's machine suspends one and resumes it (nfltr org
// delegate --suspend, --resume): refused while suspended, renewed after. Real nfltr
// processes against a relay serving the hosted signer.
func TestHostedMembersReachRootOff(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	signer := filepath.Join(t.TempDir(), "hosted")
	if err := os.Mkdir(signer, 0o700); err != nil {
		t.Fatal(err)
	}
	j := journeyOn(t, startRelay(t, "ORG_HOSTED_SIGNER_DIR="+signer))
	laptop, web, db := j.machine("laptop", "admin"), j.machine("web", "admin"), j.machine("db", "admin")
	j.login(laptop, true)
	issuerDir := filepath.Join(filepath.Dir(laptop.config), "org")
	delegate := func(why string) {
		t.Helper()
		if out, err := j.cmd(laptop, passphrases(1), true, "org", "delegate").CombinedOutput(); err != nil || !strings.Contains(string(out), "delegated: version") {
			t.Fatalf("nfltr org delegate (%s): %v\n%s", why, err, out)
		}
	}
	delegate("the organisation hosted: its leaves carry their entry salt from here")
	j.addMachine(laptop, web)
	j.addMachine(laptop, db)
	delegate("the version lists web and db")
	for _, m := range []*journeyMachine{web, db} {
		if c := orgCert(t, orgmachine.Dir(filepath.Dir(m.config))); orghosted.URIValue(c, orghosted.SaltURIPath) == "" {
			t.Fatalf("%s joined the hosted organisation and holds no entry salt: %v", m.name, c.URIs)
		}
	}
	for _, svc := range []string{"web/svc", "web/ssh"} {
		if out, err := j.cmd(laptop, passphrases(1), true, "access", "allow", "all", svc).CombinedOutput(); err != nil {
			t.Fatalf("nfltr access allow all %s: %v\n%s", svc, err, out)
		}
	}
	hostCA := orgHostCA(t, orgmachine.Dir(filepath.Dir(web.config))) // the organisation's SSH host CA, as nfltr org trust pins it

	// The root's machine off: its daemon (the issuer) stopped, for good.
	j.stopDaemon(laptop)
	// Each member's certificate re-signed by the issuer to an earlier life
	// (the issuer has no clock setting): db's ended an hour ago; web's is
	// past half its life, due (renewed through the relay
	// while the SSH host certificate the issuer gave it still lives).
	expire := func(m *journeyMachine, from, to time.Duration) []byte {
		t.Helper()
		return expireOrgCert(t, issuerDir, orgmachine.Dir(filepath.Dir(m.config)), time.Now().Add(from), time.Now().Add(to))
	}
	j.stopDaemon(web)
	j.stopDaemon(db)
	webExpired, dbExpired := expire(web, -15*time.Hour, 9*time.Hour), expire(db, -25*time.Hour, -time.Hour)
	dbPEM := filepath.Join(orgmachine.Dir(filepath.Dir(db.config)), orgmachine.CertFile)
	dbEnded, err := os.ReadFile(dbPEM) // #nosec G304 -- the test's own file
	if err != nil {
		t.Fatal(err)
	}
	// Each member's service (the job nfltr daemon install runs: nfltr up
	// with nothing published, as TestCertsSeamlessService's) renews with no
	// user command.
	services := map[*journeyMachine]*proc{}
	startService := func(m *journeyMachine) {
		t.Helper()
		cfg := filepath.Join(filepath.Dir(m.config), "daemon.yaml")
		if err := os.WriteFile(cfg, []byte("# nfltr daemon: nothing published\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		up := j.cmd(m, "", false, "up", "-c", cfg)
		up.Stdin = nil
		// The issuer is off for good: each renewal would wait its whole
		// two minutes for it before it asks the hosted signer.
		up.Env = append(up.Env, teststep.AnswerWaitEnv+"=10s")
		services[m] = startProc(t, "service "+m.name, up)
	}
	startService(web)
	startService(db)
	for m, old := range map[*journeyMachine][]byte{web: webExpired, db: dbExpired} { // each service's renewal: the issuer does not answer, the hosted signer does
		for deadline := time.Now().Add(4 * time.Minute); ; time.Sleep(2 * time.Second) {
			cur := orgCert(t, orgmachine.Dir(filepath.Dir(m.config)))
			if orgid.Hosted(cur) && !bytes.Equal(cur.Raw, old) && time.Now().Before(cur.NotAfter) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s holds %s's certificate to %s after 4m, want the hosted signer's renewal", m.name, cur.Issuer.CommonName, cur.NotAfter)
			}
		}
	}
	webSvc := j.serve(web, "svc", journeyGoal, "")
	if why := j.pipeFor(db, "web/svc", 4*time.Minute); why != "" {
		t.Fatalf("db cannot reach web/svc with the root's machine off past the certificates' life: %s", why)
	}

	// A restart: web's and db's processes stopped and
	// started again, the root's machine still off, come back fully with
	// no user command: db reaches web/svc (web admits it as the serving
	// machine, db dials as the client, each by the grant it held) and
	// web/ssh, web presenting an SSH host certificate the organisation's
	// host CA signed for it.
	services[web].kill()
	webSvc.kill()
	services[db].kill()
	startService(web)
	startService(db)
	webSvc = j.serve(web, "svc", journeyGoal, "")
	if why := j.pipeFor(db, "web/svc", 4*time.Minute); why != "" {
		t.Fatalf("after a restart with the root's machine off, db cannot reach web/svc: %s", why)
	}
	webSvc.kill() // one serve process per agent: web's SSH next
	keys := writeFile(t, filepath.Dir(web.config), "authorized_keys", string(ssh.MarshalAuthorizedKey(sshUser.PublicKey())))
	sshd := j.cmd(web, "", false, "serve", "ssh", "--ssh", "--authorized-keys", keys)
	sshd.Env, sshd.Stdin = append(sshd.Env, "NFLTR_SHELL=/bin/sh"), nil
	sshdProc := startProc(t, "serve web/ssh", sshd)
	if out, err := j.sshTo(db, "web/ssh", orgCert(t, orgmachine.Dir(filepath.Dir(web.config))).DNSNames[0], hostCA, 2*time.Minute); err != nil || out != "hello from web\n" {
		t.Fatalf("after a restart with the root's machine off, db cannot reach web by SSH with web's host certificate checked: %q, %v\n%s", out, err, tail(sshdProc.output(), 20))
	}
	sshdProc.kill()
	j.serve(web, "svc", journeyGoal, "") // web/svc again, for what follows

	// The suspend (spec/HostedIssuer Suspend,
	// Resume): from the root's machine, with no root signature, the hosted
	// signer renews db no more, so past its certificate's life web refuses
	// it; only the root's resume (a version listing db's entry) lets it
	// renew again, with no command on db.
	if out, err := j.cmd(laptop, "", true, "org", "delegate", "--suspend", "db").CombinedOutput(); err != nil || !strings.Contains(string(out), "nfltr org delegate --resume db") {
		t.Fatalf("nfltr org delegate --suspend db: %v\n%s", err, out)
	}
	if err := os.WriteFile(dbPEM, dbEnded, 0o600); err != nil { // db's issuer certificate, ended, back in place
		t.Fatal(err)
	}
	if why := j.refusedWithin(db, "web/svc", 4*time.Minute); why != "" {
		t.Fatalf("db still reaches web/svc past its certificate's life after the suspend: %s", why)
	}
	services[db].waitFor(t, 4*time.Minute, func(out string) bool { return strings.Contains(out, "nfltr org delegate --resume db") })
	if cur := orgCert(t, orgmachine.Dir(filepath.Dir(db.config))); !bytes.Equal(cur.Raw, dbExpired) {
		t.Fatalf("db's certificate was renewed (by %s, to %s) while suspended", cur.Issuer.CommonName, cur.NotAfter)
	}
	if out, err := j.cmd(laptop, passphrases(1), true, "org", "delegate", "--resume", "db").CombinedOutput(); err != nil || !strings.Contains(string(out), "resumed: db") {
		t.Fatalf("nfltr org delegate --resume db: %v\n%s", err, out)
	}
	dbDir := orgmachine.Dir(filepath.Dir(db.config))
	for deadline := time.Now().Add(4 * time.Minute); ; time.Sleep(2 * time.Second) { // db's service renews it at its next try
		if cur := orgCert(t, dbDir); orgid.Hosted(cur) && time.Now().Before(cur.NotAfter) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the hosted signer did not renew db within 4m after the root resumed it")
		}
	}
	if why := j.pipeFor(db, "web/svc", 4*time.Minute); why != "" {
		t.Fatalf("db cannot reach web/svc after the root resumed it: %s", why)
	}

	// The root's machine back for a moment: it revokes db, which gives
	// the relay the version that lists the revoke (no nfltr org delegate).
	if out, err := j.cmd(laptop, passphrases(1), true, "machines", "revoke", "db").CombinedOutput(); err != nil || !strings.Contains(string(out), "delegated: version") {
		t.Fatalf("nfltr machines revoke db gave the relay no version: %v\n%s", err, out)
	}
	// Past db's certificate's life the hosted signer renews it no more, so
	// web refuses it. (Before that, web refuses it once it takes the new
	// version: its follow, every 10 minutes; a stamp would make it sooner.)
	if err := os.WriteFile(dbPEM, dbEnded, 0o600); err != nil { // db's issuer certificate, ended, back in place
		t.Fatal(err)
	}
	if why := j.refusedWithin(db, "web/svc", 4*time.Minute); why != "" {
		t.Fatalf("db still reaches web/svc past its certificate's life after the root revoked it: %s", why)
	}
	// db's next renewal is refused: by the hosted signer, or (nfltr
	// machines revoke revokes the relay enrolment too: the released relay
	// v2.1.112) by the relay before it, for the revoked machine certificate.
	refused := func(out string) int {
		return strings.Count(out, "hosted delegation refused") + strings.Count(out, "the relay's hosted signer: HTTP 401: unknown machine certificate")
	}
	refusals := refused(services[db].output())
	services[db].waitFor(t, 4*time.Minute, func(out string) bool { return refused(out) > refusals })
	if cur := orgCert(t, orgmachine.Dir(filepath.Dir(db.config))); !bytes.Equal(cur.Raw, dbExpired) {
		t.Fatalf("db's certificate was renewed (by %s, to %s) after the root revoked it", cur.Issuer.CommonName, cur.NotAfter)
	}
	// Revoked, restarted: db stays refused.
	services[db].kill()
	startService(db)
	if why := j.refusedWithin(db, "web/svc", time.Minute); why != "" {
		t.Fatalf("db reaches web/svc after the root revoked it and db restarted: %s", why)
	}
}

// sshUser is the key the hosted acceptance's SSH client logs in with.
var sshUser = func() ssh.Signer {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		panic(err)
	}
	return s
}()

// orgHostCA is the SSH host CA of the issuer certificate in machine
// directory dir's chain (what nfltr org trust pins).
func orgHostCA(t *testing.T, dir string) ssh.PublicKey {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, orgmachine.CertFile)) // #nosec G304 -- the test's own file
	if err != nil {
		t.Fatal(err)
	}
	for i, rest := 0, b; ; i++ {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			t.Fatalf("%s: no issuer certificate", dir)
		}
		if i == 1 && blk.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			ca, err := ssh.NewPublicKey(c.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			return ca
		}
	}
}

// sshTo runs "echo hello from web" by SSH over nfltr pipe target from m,
// as sshUser, checking the server's host certificate: signed by ca for
// principal host, live now. It retries for up to d (a service just
// published).
func (j *journey) sshTo(m *journeyMachine, target, host string, ca ssh.PublicKey, d time.Duration) (string, error) {
	j.t.Helper()
	checker := &ssh.CertChecker{IsHostAuthority: func(k ssh.PublicKey, _ string) bool { return bytes.Equal(k.Marshal(), ca.Marshal()) }}
	try := func() (string, error) {
		local, remote := net.Pipe()
		defer func() { _ = local.Close(); _ = remote.Close() }()
		pipe := j.cmd(m, "", false, "pipe", target)
		pipe.Stdin, pipe.Stdout = remote, remote
		p := startProc(j.t, "ssh pipe", pipe)
		defer p.kill()
		_ = local.SetDeadline(time.Now().Add(30 * time.Second))
		c, chans, reqs, err := ssh.NewClientConn(local, host+":22", &ssh.ClientConfig{User: "t",
			Auth: []ssh.AuthMethod{ssh.PublicKeys(sshUser)}, HostKeyCallback: checker.CheckHostKey})
		if err != nil {
			return "", fmt.Errorf("%w (pipe: %s)", err, tail(p.output(), 5))
		}
		client := ssh.NewClient(c, chans, reqs)
		defer func() { _ = client.Close() }()
		s, err := client.NewSession()
		if err != nil {
			return "", err
		}
		var out bytes.Buffer
		s.Stdout = &out
		err = s.Run("echo hello from web")
		return out.String(), err
	}
	var out string
	var err error
	for deadline := stalltest.NewDeadline(d); !deadline.Passed(); time.Sleep(2 * time.Second) {
		if out, err = try(); err == nil {
			return out, nil
		}
	}
	return out, err
}

// stopDaemon stops m's service (the fake service manager's nfltr up).
func (j *journey) stopDaemon(m *journeyMachine) {
	j.t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(m.config), "fake-daemon.pid")) // #nosec G304 -- the test's own file
	if err != nil {
		return // none runs
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	}
}

// refusedWithin is "" once a pipe from m to target is refused within d,
// else the last answer.
func (j *journey) refusedWithin(m *journeyMachine, target string, d time.Duration) string {
	j.t.Helper()
	for deadline := stalltest.NewDeadline(d); !deadline.Passed(); time.Sleep(2 * time.Second) {
		c := j.cmd(m, "hello journey", false, "pipe", target, "--open-timeout", "5s")
		out, err := c.Output()
		if err != nil && string(out) != "hello journey" {
			return ""
		}
	}
	return "still admitted after " + d.String()
}

// pipeFor is pipe for up to d: "" when the echo came back, else why not.
// A first dial past the certificate's life waits for the issuer's answer
// (orgenrol.AnswerWait) before the hosted signer's.
func (j *journey) pipeFor(m *journeyMachine, target string, d time.Duration) string {
	j.t.Helper()
	var why string
	for deadline := stalltest.NewDeadline(d); !deadline.Passed(); {
		if why = j.pipe(m, target, false); why == "" {
			return ""
		}
		if strings.Contains(why, "exit status 10") { // refused by the rules, final
			return why
		}
	}
	return why
}

// orgCert is the organisation certificate in machine directory dir.
func orgCert(t *testing.T, dir string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, orgmachine.CertFile)) // #nosec G304 -- the test's own file
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatalf("%s: no certificate", dir)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// expireOrgCert rewrites machine directory dir's certificate as its
// issuer would have signed it for from to to: its key,
// names, groups and entry salt kept, its SSH host certificate within that life, signed by the issuer key in
// issuerDir. It returns the new certificate (DER).
func expireOrgCert(t *testing.T, issuerDir, dir string, from, to time.Time) []byte {
	t.Helper()
	kb, err := os.ReadFile(filepath.Join(issuerDir, orgissuer.IssuerKeyFile)) // #nosec G304 -- the test's own file
	if err != nil {
		t.Fatal(err)
	}
	key, err := orgissuer.ReadKey(kb, orgissuer.PEMIssuer)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, orgmachine.CertFile)
	b, err := os.ReadFile(path) // #nosec G304 -- the test's own file
	if err != nil {
		t.Fatal(err)
	}
	cur := orgCert(t, dir)
	var issuer *x509.Certificate
	var host []byte
	rest := b
	var tail []byte
	for i := 0; ; i++ {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if i == 1 {
			if issuer, err = x509.ParseCertificate(blk.Bytes); err != nil {
				t.Fatal(err)
			}
		}
		if i >= 1 && blk.Type == "CERTIFICATE" {
			tail = append(tail, pem.EncodeToMemory(blk)...)
		}
		if blk.Type == orgmachine.HostCertBlock {
			host = blk.Bytes
		}
	}
	if issuer == nil || orgid.Hosted(cur) {
		issuer = &x509.Certificate{Subject: cur.Issuer, SubjectKeyId: cur.AuthorityKeyId}
	}
	tmpl := *cur
	tmpl.NotBefore, tmpl.NotAfter = from, to
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, issuer, cur.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if host != nil { // the SSH host certificate within the new life, as the issuer signs it
		k, err := ssh.ParsePublicKey(host)
		if err != nil {
			t.Fatal(err)
		}
		hc := k.(*ssh.Certificate)
		hc.ValidAfter, hc.ValidBefore = uint64(tmpl.NotBefore.Unix()), uint64(tmpl.NotAfter.Unix()) // #nosec G115 -- certificate times
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := hc.SignCert(rand.Reader, signer); err != nil {
			t.Fatal(err)
		}
		tail = append(tail, pem.EncodeToMemory(&pem.Block{Type: orgmachine.HostCertBlock, Bytes: hc.Marshal()})...)
	}
	if err := os.WriteFile(path, append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), tail...), 0o600); err != nil {
		t.Fatal(err)
	}
	return der
}
