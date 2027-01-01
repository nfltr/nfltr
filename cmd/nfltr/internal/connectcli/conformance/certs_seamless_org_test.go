// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// orgRig is a released nfltr-relay (startRelay) for the organisation
// machines of TestCertsSeamlessOrg and TestCertsSeamlessService: each
// machine an nfltr config of its own, enrolled with a code from the relay's
// data dir in the rig's admin account (relay.enrol), its organisation files
// beside it.
type orgRig struct {
	t *testing.T
	r *relay
}

// cmd is argv (argv[0] a path; "nfltr": this tree's) on machine config.
func (o orgRig) cmd(config, stdin string, argv ...string) *exec.Cmd {
	if argv[0] == "nfltr" {
		argv[0] = o.r.bin
	}
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- the test's own binary and arguments
	cmd.Env = o.r.env("NFLTR_CONFIG="+config, "HOME="+filepath.Dir(config), "NFLTR_PROXY_URL=https://"+o.r.httpAddr())
	cmd.Stdin = strings.NewReader(stdin)
	return cmd
}

// background runs argv on config with its output in a log file; stop ends it.
func (o orgRig) background(name, config string, argv ...string) (log string, stop func()) {
	o.t.Helper()
	c := o.cmd(config, "", argv...)
	c.Stdin = nil
	log = filepath.Join(o.t.TempDir(), name+".log")
	f, err := os.Create(log) // #nosec G304 -- the test's own temp dir
	if err != nil {
		o.t.Fatal(err)
	}
	c.Stdout, c.Stderr = f, f
	if err := c.Start(); err != nil {
		o.t.Fatal(err)
	}
	stop = func() { _ = c.Process.Kill(); _ = c.Wait(); _ = f.Close() }
	o.t.Cleanup(stop)
	return log, stop
}

// login enrols config as relay machine name (nfltr-relay machines code,
// then nfltr login --relay --code-file -: the released relay's way, where
// the hosted relay's is a dashboard code and nfltr config login) and
// returns its relay machine id.
func (o orgRig) login(config, name string) string {
	o.t.Helper()
	o.r.enrol(o.t, config, name, "admin")
	saved, err := machinecert.Load(filepath.Dir(config))
	if err != nil {
		o.t.Fatal(err)
	}
	return saved.MachineID
}

// revoke revokes relay machine id with the relay's own CLI (nfltr-relay
// machines revoke, where the hosted relay had a dashboard revoke) and waits
// until the running relay has reloaded its key file: the name is free then.
func (o orgRig) revoke(id string) {
	o.t.Helper()
	reloaded := func() int { return strings.Count(o.r.proc.output(), "reloaded the key file") }
	before := reloaded()
	out, err := exec.Command(nfltrtestbin.Relay(o.t), "machines", "revoke", "--data-dir", filepath.Join(o.r.dir, "relay"), id).CombinedOutput()
	if err != nil {
		o.t.Fatalf("nfltr-relay machines revoke %s: %v\n%s", id, err, out)
	}
	o.r.proc.waitFor(o.t, 30*time.Second, func(string) bool { return reloaded() > before })
}

// daemon runs the command nfltr daemon install's job runs on machine config
// (its ProgramArguments, read from agentsvc.Plan; the service manager
// played by the test): nfltr up with nothing published, which on the
// issuer's machine serves the issuer.
func (o orgRig) daemon(name, config string) (log string, stop func()) {
	o.t.Helper()
	up := filepath.Join(filepath.Dir(config), "daemon.yaml")
	if err := os.WriteFile(up, []byte("# nfltr daemon: nothing published\n"), 0o600); err != nil {
		o.t.Fatal(err)
	}
	j, err := agentsvc.Plan(agentsvc.Spec{GOOS: "darwin", Exe: o.r.bin, Config: config, UpFile: up, Home: filepath.Dir(config), UID: os.Getuid()})
	if err != nil {
		o.t.Fatal(err)
	}
	_, args, _ := strings.Cut(string(j.Body), "<key>ProgramArguments</key>")
	args, _, _ = strings.Cut(args, "</array>")
	var argv []string
	for l := range strings.SplitSeq(args, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "<string>"); ok {
			argv = append(argv, strings.TrimSuffix(v, "</string>"))
		}
	}
	return o.background(name, config, argv...)
}

func readFile(path string) string {
	b, _ := os.ReadFile(path) // #nosec G304 -- the test's own log
	return string(b)
}

// TestCertsSeamlessOrg (make smoke-test-certs-seamless):
// an organisation machine off past its organisation certificate's life
// serves again, and after enrolling with the relay again (a new relay
// machine id, the same name and account) keeps its name, with no user
// command (no nfltr org token --rebind). Real nfltr processes against the
// released nfltr-relay (scripts/relay-release.pin): laptop serves the
// issuer (its daemon's nfltr up) and dials; box joined the organisation 24.5 h
// ago (its directory written by the issuer at that time, in process: the
// issuer has no clock setting), so its certificate expired 30 minutes ago.
// It ran against the hosted relay (dashboard codes and revoke) until it
// moved back here from where that relay is built.
func TestCertsSeamlessOrg(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	o := orgRig{t: t, r: startRelay(t)}
	laptop := filepath.Join(t.TempDir(), "nfltr.json")
	dial := func(target string) string {
		var line string
		for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline) && line != "ping\n"; time.Sleep(time.Second) {
			p := o.cmd(laptop, "ping\n", "nfltr", "pipe", "--server", o.r.httpAddr(), "--open-timeout", "3s", target)
			stdout, _ := p.StdoutPipe()
			if err := p.Start(); err != nil {
				t.Fatal(err)
			}
			line, _ = bufio.NewReader(stdout).ReadString('\n')
			_ = p.Process.Kill()
			_ = p.Wait()
		}
		return line
	}
	o.login(laptop, "laptop")
	box := filepath.Join(t.TempDir(), "nfltr.json")
	boxID := o.login(box, "box")
	joinedAt := time.Now().Add(-24*time.Hour - 30*time.Minute)
	rootFP, recFP, laptopCode := pastOrg(t, filepath.Join(filepath.Dir(laptop), "org"), orgmachine.Dir(filepath.Dir(box)), "box", boxID, joinedAt, "ops")
	boxPEM := filepath.Join(orgmachine.Dir(filepath.Dir(box)), orgmachine.CertFile)
	expired, _ := os.ReadFile(boxPEM)         // #nosec G304 -- the test's own file
	serveLog, _ := o.daemon("issuer", laptop) // the issuer-only nfltr up serves the issuer
	// the root's code, once the issuer has published the root to the relay
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(500 * time.Millisecond) {
		out, err := o.cmd(laptop, laptopCode, "nfltr", "org", "join", "--root", rootFP, "--recovery", recFP, "--token-file", "-").CombinedOutput()
		if err == nil {
			break
		}
		if !strings.Contains(string(out), "the relay holds none yet") || time.Now().After(deadline) {
			t.Fatalf("nfltr org join: %v\n%s\nissuer: %s", err, out, readFile(serveLog))
		}
	}
	echoAddr := "127.0.0.1:" + strconv.Itoa(serve(t, echo).port())
	served, stopServe := o.background("serve-echo", box, "nfltr", "serve", "echo", "--forward", echoAddr, "--agent", "web", "--e2ee")
	if got := dial("box/echo"); got != "ping\n" {
		t.Fatalf("box/echo after box was off past its organisation certificate's life: %q\nserve: %s\nissuer: %s", got, readFile(served), readFile(serveLog))
	}
	if now, _ := os.ReadFile(boxPEM); bytes.Equal(now, expired) { // #nosec G304 -- the test's own file
		t.Fatalf("box's organisation certificate was not renewed\nserve: %s", readFile(served))
	}
	// box enrols with the relay again (its relay files wiped): the old
	// machine revoked, then one sign-in: a new relay machine id, its name
	// and account kept; its organisation name follows with no rebind.
	stopServe()
	beforeMove, _ := os.ReadFile(boxPEM) // #nosec G304 -- the test's own file
	o.revoke(boxID)
	for _, f := range []string{machinecert.CertFile, machinecert.KeyFile} {
		if err := os.Remove(filepath.Join(filepath.Dir(box), f)); err != nil {
			t.Fatal(err)
		}
	}
	if newID := o.login(box, "box"); newID == boxID {
		t.Fatalf("the re-enrolment kept relay machine id %s", newID)
	}
	served, _ = o.background("serve-echo-again", box, "nfltr", "serve", "echo", "--forward", echoAddr, "--agent", "web", "--e2ee")
	if got := dial("box/echo"); got != "ping\n" {
		t.Fatalf("box/echo after box enrolled with the relay again: %q\nserve: %s\nissuer: %s", got, readFile(served), readFile(serveLog))
	}
	if now, _ := os.ReadFile(boxPEM); bytes.Equal(now, beforeMove) { // #nosec G304 -- the test's own file
		t.Fatalf("box's organisation certificate did not move to its new relay machine id\nserve: %s\nissuer: %s", readFile(served), readFile(serveLog))
	}
}

// TestCertsSeamlessService (make smoke-test-certs-seamless, its rows
// 1, 2 and 4): the command nfltr daemon install's job runs (its
// ProgramArguments, read from agentsvc.Plan, the service manager played by
// this test) keeps a client-only organisation machine with no other
// command, and serves the issuer on the issuer's machine. box joined the
// organisation 3 days ago and has used it only as a client since: its
// organisation certificate expired. Its service starts while nothing serves
// the issuer, then the issuer's machine's service starts: box renews with
// no command. The issuer's service is killed and started again (a reboot):
// it serves again. Row 3 (a 10 h clock jump) is relay machinecert
// TestRenewalLoopRenewsOnTimeAfterTheHostSlept and orgenrol
// TestKeeperRenewsOnTimeAfterTheHostSlept; row 5 (update --apply restarts
// the job) is updatecli TestUpdateRestartsTheService and agentsvc
// TestRestartRestartsAnInstalledService. Against the released nfltr-relay.
func TestCertsSeamlessService(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	o := orgRig{t: t, r: startRelay(t)}
	orgStatus := func(config string) string {
		out, _ := o.cmd(config, "", "nfltr", "org", "status").CombinedOutput()
		return string(out)
	}

	laptop := filepath.Join(t.TempDir(), "nfltr.json")
	o.login(laptop, "laptop")
	box := filepath.Join(t.TempDir(), "nfltr.json")
	boxID := o.login(box, "box")
	pastOrg(t, filepath.Join(filepath.Dir(laptop), "org"), orgmachine.Dir(filepath.Dir(box)), "box", boxID, time.Now().Add(-72*time.Hour), "ops")
	boxPEM := filepath.Join(orgmachine.Dir(filepath.Dir(box)), orgmachine.CertFile)
	expired, _ := os.ReadFile(boxPEM) // #nosec G304 -- the test's own file

	boxLog, _ := o.daemon("box", box) // the issuer absent: nothing to renew from yet
	if !strings.Contains(orgStatus(laptop), "served: no (nfltr is not installed as a service on this machine: nfltr daemon install)") {
		t.Fatalf("org status with nothing serving:\n%s", orgStatus(laptop))
	}
	issuerLog, stopIssuer := o.daemon("issuer", laptop)
	renewed := func(since []byte) bool {
		for deadline := time.Now().Add(3 * time.Minute); time.Now().Before(deadline); time.Sleep(time.Second) {
			if now, _ := os.ReadFile(boxPEM); !bytes.Equal(now, since) { // #nosec G304 -- the test's own file
				return true
			}
		}
		return false
	}
	if !renewed(expired) {
		t.Fatalf("box's organisation certificate was not renewed by its service\nbox: %s\nissuer: %s", readFile(boxLog), readFile(issuerLog))
	}
	served := func() bool {
		for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); time.Sleep(time.Second) {
			if strings.Contains(orgStatus(laptop), "served: yes") {
				return true
			}
		}
		return false
	}
	if !served() {
		t.Fatalf("the issuer's service does not serve it:\n%s\nissuer: %s", orgStatus(laptop), readFile(issuerLog))
	}
	stopIssuer() // a reboot: the service manager starts the job again
	issuerLog, _ = o.daemon("issuer-again", laptop)
	if !served() {
		t.Fatalf("the issuer's service does not serve it after a restart:\n%s\nissuer: %s", orgStatus(laptop), readFile(issuerLog))
	}
}

// pastOrg writes issuerDir as nfltr org init would have at at (groups) and
// machineDir as nfltr org join would have for name (relay machine id
// machineID) at at: the issuer's log records the enrolment, so its serve
// renews that certificate.
func pastOrg(t *testing.T, issuerDir, machineDir, name, machineID string, at time.Time, groups ...string) (rootFP, recoveryFP, laptopCode string) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	rk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	id, err := orgpki.OrgID(rk.Public())
	check(err)
	root, err := orgpki.NewRoot(rk, id, at)
	check(err)
	_, recKey, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	rec, err := orgpki.NewRecovery(recKey, id, at)
	check(err)
	ipub, ikey, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	ic, err := orgpki.CertifyIssuer(root, rk, ipub, groups, at)
	check(err)
	lines, err := orgpki.Genesis(root, rec, "test", orgpki.RootFile, ic, at)
	check(err)
	check(os.MkdirAll(issuerDir, 0o700)) // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
	check(orgissuer.WriteKey(filepath.Join(issuerDir, orgissuer.IssuerKeyFile), orgissuer.PEMIssuer, ikey, true))
	logPath := filepath.Join(issuerDir, orgissuer.LogFile)
	check(os.WriteFile(logPath, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600))
	iss, err := orgpki.Open(lines, ikey, func(line []byte) error {
		f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- the test's own file
		if err != nil {
			return err
		}
		_, err = f.Write(append(slices.Clone(line), '\n'))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	})
	check(err)
	// The root's rules: each of groups may use every service of name and
	// of laptop (TestForwardKeepsItsOrgCertificate: box dials laptop).
	var rules []orgid.Rule
	for _, g := range groups {
		for _, m := range []string{name, "laptop"} {
			rules = append(rules, orgid.Rule{Who: "group:" + g, Where: "machine:" + m, Service: orgid.AnyService})
		}
	}
	sp, err := orgpki.SignPolicy(rk, orgid.Policy{OrgID: id, Number: 1, Rules: rules})
	check(err)
	_, err = iss.TakePolicy(sp, at)
	check(err)
	// The member log the issuer sequences , as nfltr org init's
	// root signs it: the owner, a code for name (redeemed below by its
	// redeem entry), and laptop's code, returned.
	members, code := orgclitest.FirstMember(t, rk, id, recKey, groups, at)
	memberPath := filepath.Join(issuerDir, orgissuer.MemberLogFile)
	check(os.WriteFile(memberPath, append(bytes.Join(members, []byte("\n")), '\n'), 0o600))
	check(iss.TakeMemberLog(members, func(line []byte) error {
		f, err := os.OpenFile(memberPath, os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- the test's own file
		if err != nil {
			return err
		}
		_, err = f.Write(append(slices.Clone(line), '\n'))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	}))
	logged := func(s crypto.Signer, op string, body any) {
		ch := iss.MemberLog()
		first, _ := orglog.Parse(ch[0])
		last, _ := orglog.Parse(ch[len(ch)-1])
		line, err := orgpki.SignLogEntry(s, first.ID(), last.ID(), last.N, op, body, at)
		check(err)
		_, err = iss.AppendLog(line, at)
		check(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	check(err)
	mk, err := orglog.EncodeKey(key.Public())
	check(err)
	ch := iss.MemberLog()
	first, _ := orglog.Parse(ch[0])
	last, _ := orglog.Parse(ch[len(ch)-1])
	entry, err := orgpki.SignLogEntry(code, first.ID(), last.ID(), last.N, orglog.OpRedeem, orglog.Redeem{Key: mk, Machine: name}, at)
	check(err)
	iss.SetMovePolicy(func(string, string) error { return nil }) // the issuer's account holds the stated id
	der, _, err := iss.EnrolByLog(orgpki.EnrolRequest{CSR: csr, Entry: entry, MachineID: machineID}, at)
	check(err)
	lpub, lcode, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	lk, err := orglog.EncodeKey(lpub)
	check(err)
	logged(rk, orglog.OpCode, orglog.Code{Key: lk, Person: orgpki.OwnerPerson(id), Names: []string{"*"}, May: orglog.Powers(), Groups: groups, Expires: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	host, err := iss.HostCert(der, at)
	check(err)
	crl, err := iss.CRL(time.Now())
	check(err)
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	check(err)
	cert := func(c []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c}) }
	check(os.MkdirAll(machineDir, 0o700)) // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
	for file, data := range map[string][]byte{
		orgmachine.RootFile:     cert(root.Raw),
		orgmachine.RecoveryFile: cert(rec.Raw),
		orgmachine.CertFile:     slices.Concat(cert(der), cert(ic.Raw), pem.EncodeToMemory(&pem.Block{Type: orgmachine.HostCertBlock, Bytes: host})),
		orgmachine.KeyFile:      pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}),
		orgmachine.CRLFile:      crl,
		orgmachine.LogFile:      append(bytes.Join(iss.MemberLog(), []byte("\n")), '\n'),
	} {
		check(os.WriteFile(filepath.Join(machineDir, file), data, 0o600))
	}
	// the root's checkpoint of the log, as nfltr org init signs it (a
	// machine with none admits no one); the issuer carries it
	ml, err := orgpki.PinMemberLog(rk.Public(), iss.MemberLog())
	check(err)
	cp, err := orglog.SignCheckpoint(rk, orglog.NewCheckpoint(ml, nil, orglog.Numbers{}, at))
	check(err)
	check(os.WriteFile(filepath.Join(issuerDir, orgissuer.CheckpointFile), cp, 0o600))
	check(os.WriteFile(filepath.Join(machineDir, orgid.CheckpointFile), cp, 0o600))
	return orgid.Fingerprint(root), orgid.Fingerprint(rec), orgcli.FormatCode(id, lcode, "laptop")
}
