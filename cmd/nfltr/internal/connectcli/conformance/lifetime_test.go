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
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// lapseIn: a row's credentials lapse this long after its organisation is
// made, and its first session must be up by then (1 to 2 s on an idle
// machine). A row that a loaded machine makes miss the first starts over
// with the next, so its load never decides a row, and only such a row
// waits long: every row waits out its lapse on the real clock.
var lapseIn = []time.Duration{4 * time.Second, 16 * time.Second, 90 * time.Second}

// lapsedFor: the session after the lapse opens this long after it (a
// certificate's end is a whole second, never later than the lapse).
const lapsedFor = time.Second

// lifetimeJumps are the clock jumps of TestLifetimeMatrix, each as the
// organisation a machine wakes to after it (issued that long ago, so its
// credentials lapse lapseIn into the run, with the real relay and the
// real clock: relay/org's orgmachine reads time.Now itself, so a skewed
// clock in only nfltr's processes would not be one world):
//   - +25h: the machine and SSH host certificates (24 h) and the CRL (24 h)
//     lapse; renewals keep the next session admitted.
//   - +8d: the member log's checkpoint (7 d) lapses too, and the machine
//     certificates have been expired for days (renewed in RenewGrace);
//     the admin machine (laptop, the issuer's, as nfltr org init makes it)
//     renews the checkpoint, and every machine takes it.
//   - admin-off-7d: the machine certificates are a day old, the checkpoint
//     7 d: laptop is back, and renews it, only after box's last session
//     before the lapse, so no session brought box the renewed one.
//   - +31d: the issuer certificate (30 d) lapses: only nfltr org issuer
//     renew, with the root, renews it, so the next session is refused and
//     the command says to run it.
//
// The rule status (60 min) is re-signed by the running issuer at each
// copy round; its lapse is orgcli's and upcli's tests.
var lifetimeJumps = []lifetimeJump{
	{"+25h", 25 * time.Hour, orgpki.MachineLife, orgpki.MachineLife, true, false},
	{"+8d", 8 * 24 * time.Hour, orglog.MaxCheckpointLife, orglog.MaxCheckpointLife, true, false},
	{"admin-off-7d", 8 * 24 * time.Hour, orgpki.MachineLife, orglog.MaxCheckpointLife, true, true},
	{"+31d", orgpki.IssuerLife, orgpki.MachineLife, orgpki.MachineLife, false, false},
}

type lifetimeJump struct {
	name                        string
	issuer, machine, checkpoint time.Duration // their age at the lapse
	admitted                    bool          // the next session after the lapse
	issuerLater                 bool          // laptop's daemon (the issuer) starts after box's first session
}

// lifetimeCmd is a command of the matrix as box, serving organisation
// sessions or opening them.
type lifetimeCmd struct {
	cmd    string
	serves bool
}

func lifetimeCmds() (cmds []lifetimeCmd) {
	for _, name := range slices.Sorted(maps.Keys(nfltrtestbin.Lifetime)) {
		c := nfltrtestbin.Lifetime[name]
		if c&nfltrtestbin.OrgServer != 0 {
			cmds = append(cmds, lifetimeCmd{name, true})
		}
		if c&nfltrtestbin.OrgClient != 0 {
			cmds = append(cmds, lifetimeCmd{name, false})
		}
	}
	return cmds
}

// TestLifetimeMatrixFitsTheTimeout: the matrix's rows wait on the real
// clock, GOMAXPROCS at once, and go test ends a package at 10 minutes: on
// two CPUs their waits alone stay under two (at 95 s a row they took 9.5,
// and the build of nfltr or a busy machine made it a timeout).
func TestLifetimeMatrixFitsTheTimeout(t *testing.T) {
	t.Parallel()
	rows := len(lifetimeCmds()) * len(lifetimeJumps)
	if rows == 0 {
		t.Fatal("no rows")
	}
	if waits := time.Duration((rows+1)/2) * (lapseIn[0] + lapsedFor); waits > 2*time.Minute {
		t.Fatalf("%d rows wait %s on two CPUs, want at most 2m", rows, waits)
	}
}

// TestLifetimeMatrix: every long-running command that holds organisation
// credentials (nfltrtestbin.Lifetime: OrgServer and OrgClient, from the
// CLI registry), as box, across each of lifetimeJumps, with the real
// binaries and a local relay: once its credentials lapsed, the next
// session through it is admitted, or (the issuer, which no process
// renews) refused while the command says what to renew. laptop is the
// issuer's machine (its daemon: nfltr up serving the issuer) and the
// member log's admin, and box's peer.
// Mutant (not in make ci: the binary is built by nfltrtestbin, outside
// scripts/orgpki-mutants.sh's overlay): forward.go's KeepOrgMachine
// removed, planted with GOFLAGS=-overlay=..., fails forward-connects/+25h
// (the next session is reset once box's certificate lapsed).
func TestLifetimeMatrix(t *testing.T) {
	t.Parallel()
	for _, c := range lifetimeCmds() {
		mode := "connects"
		if c.serves {
			mode = "serves"
		}
		for _, j := range lifetimeJumps {
			t.Run(c.cmd+"-"+mode+"/"+j.name, func(t *testing.T) {
				t.Parallel() // its own relay, machines and ports
				for i, lapse := range lapseIn {
					late := false
					t.Run("lapse="+lapse.String(), func(t *testing.T) { // its processes end with it
						late = lifetimeRow(t, c, j, lapse, i == len(lapseIn)-1)
					})
					if !late {
						return
					}
				}
			})
		}
	}
}

// lifetimeRow runs one row whose credentials lapse in lapse. late: they
// lapsed before its first session was up, so it checked nothing (never
// when last: that fails).
func lifetimeRow(t *testing.T, c lifetimeCmd, j lifetimeJump, lapse time.Duration, last bool) (late bool) {
	//realclock: real-socket smoke, the lapse of real certificates in real processes
	cmd, serves := c.cmd, c.serves
	o := orgRig{t: t, r: startRelay(t)}
	laptop := filepath.Join(t.TempDir(), "nfltr.json")
	laptopID := o.login(laptop, "laptop")
	box := filepath.Join(t.TempDir(), "nfltr.json")
	boxID := o.login(box, "box")
	now := time.Now()
	when := pastTimes{issuer: now.Add(lapse - j.issuer), machine: now.Add(lapse - j.machine), checkpoint: now.Add(lapse - j.checkpoint)}
	if j.issuerLater {
		when.status = now // no issuer runs to sign the rules box's first session needs
	}
	pastOrgAt(t, filepath.Join(filepath.Dir(laptop), "org"), when,
		[]pastMachine{{"box", boxID, orgmachine.Dir(filepath.Dir(box)), false}, {"laptop", laptopID, orgmachine.Dir(filepath.Dir(laptop)), true}}, "ops")
	lapses := now.Add(lapse)
	lapsed := func() bool { return time.Now().After(lapses) }
	boxPEM := filepath.Join(orgmachine.Dir(filepath.Dir(box)), orgmachine.CertFile)
	first, _ := os.ReadFile(boxPEM) // #nosec G304 -- the test's own file
	var issuerLog string
	if !j.issuerLater {
		issuerLog, _ = o.daemon("issuer", laptop)
	}
	echoAddr := "127.0.0.1:" + strconv.Itoa(serve(t, echo).port())

	// box runs cmd; ping opens one new organisation session through it.
	var p *proc
	var ping func() error
	var peerLog string
	switch {
	case serves:
		if cmd == "up" {
			cfg := writeFile(t, t.TempDir(), "box.yaml", "agent: web\nservices:\n  echo: { tcp: "+strings.TrimPrefix(echoAddr, "127.0.0.1:")+", e2ee: true }\n")
			p = startProc(t, cmd, o.cmd(box, "", "nfltr", "up", "-c", cfg, "--http-addr", "https://"+o.r.httpAddr(), "--log-format", "json"))
		} else {
			p = startProc(t, cmd, o.cmd(box, "", "nfltr", "serve", "echo", "--forward", echoAddr, "--agent", "web", "--e2ee"))
		}
		ping = func() error {
			c := o.cmd(laptop, "ping\n", "nfltr", "pipe", "--server", o.r.httpAddr(), "--open-timeout", "5s", "box/echo")
			stdout, _ := c.StdoutPipe()
			var stderr bytes.Buffer
			c.Stderr = &stderr
			if err := c.Start(); err != nil {
				return err
			}
			defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
			line, _ := bufio.NewReader(stdout).ReadString('\n')
			if line != "ping\n" {
				_ = c.Process.Kill()
				_ = c.Wait()
				return &pingError{line, stderr.String()} // stderr read once pipe exited
			}
			return nil
		}
	default:
		peerLog, _ = o.background("serve-echo", laptop, "nfltr", "serve", "echo", "--forward", echoAddr, "--agent", "web", "--e2ee")
		if cmd == "up" {
			cfg := writeFile(t, t.TempDir(), "box.yaml", "connect:\n  forward: { target: laptop/echo, listen: \"127.0.0.1:0\" }\n")
			p = startProc(t, cmd, o.cmd(box, "", "nfltr", "up", "-c", cfg, "--http-addr", "https://"+o.r.httpAddr(), "--log-format", "json"))
		} else {
			p = startProc(t, cmd, o.cmd(box, "", "nfltr", "forward", "--server", o.r.httpAddr(), "--log-format", "json", "--listen", "127.0.0.1:0", "laptop/echo"))
		}
		p.waitFor(t, 30*time.Second, func(string) bool { return len(p.events("listening")) > 0 || !last && lapsed() })
		if !last && lapsed() {
			t.Logf("the credentials lapsed after %s, before box's %s listened: again with longer", lapse, cmd)
			return true
		}
		port := p.boundPort(t, "forward")
		ping = func() error {
			c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
			if err != nil {
				return err
			}
			defer c.Close() //nolint:errcheck
			_ = stalltest.SetDeadline(c, 15*time.Second)
			if _, err := c.Write([]byte("ping\n")); err != nil {
				return err
			}
			got := make([]byte, 5)
			_, err = io.ReadFull(c, got)
			return err
		}
	}
	logs := func() string {
		return "\nbox's " + cmd + ":\n" + p.output() + "\npeer: " + readFile(peerLog) + "\nissuer: " + readFile(issuerLog)
	}
	// Before the lapse: admitted (the rig works).
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		err := ping()
		if !last && lapsed() {
			t.Logf("the credentials lapsed after %s, before a session through box's %s: again with longer (%v)", lapse, cmd, err)
			return true
		}
		if err == nil {
			break
		}
		if time.Now().After(deadline) || lapsed() {
			t.Fatalf("no session through box's %s before its credentials lapsed: %v%s", cmd, err, logs())
		}
	}
	if j.issuerLater {
		issuerLog, _ = o.daemon("issuer", laptop)
	}
	t.Logf("the first session was up %s into the %s before the lapse", time.Since(now).Round(time.Millisecond), lapse)
	time.Sleep(time.Until(lapses.Add(lapsedFor)))
	if j.admitted {
		// the renewals have had their time: the next session is admitted
		var err error
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
			if err = ping(); err == nil || time.Now().After(deadline) {
				break
			}
		}
		if err != nil {
			t.Fatalf("no session through box's %s once its credentials lapsed: %v%s", cmd, err, logs())
		}
		if now, _ := os.ReadFile(boxPEM); bytes.Equal(now, first) { // #nosec G304 -- the test's own file
			t.Fatalf("box's %s did not renew its organisation certificate%s", cmd, logs())
		}
		return false
	}
	if err := ping(); err == nil {
		t.Fatalf("a session through box's %s past the issuer certificate's life%s", cmd, logs())
	}
	const renew = "nfltr org issuer renew"
	says := func() bool {
		return strings.Contains(p.output(), "the issuer certificate has expired") && strings.Contains(p.output(), renew)
	}
	for deadline := time.Now().Add(30 * time.Second); !says() && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
	}
	if !says() {
		t.Errorf("box's %s does not say the issuer certificate expired, and to run %s:%s", cmd, renew, logs())
	}
	if out, err := o.cmd(laptop, "", "nfltr", "org", "status").CombinedOutput(); err == nil || !strings.Contains(string(out), renew) {
		t.Errorf("nfltr org status on the issuer's machine: %v\n%s", err, out)
	}
	return false
}

type pingError struct{ line, stderr string }

func (e *pingError) Error() string { return "read " + strconv.Quote(e.line) + ": " + e.stderr }

// pastTimes are when pastOrgAt's organisation issued each credential.
type pastTimes struct {
	issuer     time.Time // the root, the issuer certificate and the log's first entries
	machine    time.Time // the machines' enrolments, certificates and the CRL
	checkpoint time.Time // the member log's checkpoint
	status     time.Time // the access rules' status in every machine's directory (zero: none, the running issuer's)
}

// pastMachine is a machine pastOrgAt enrols: its name, relay machine id,
// organisation directory, and whether it is an admin of the member log
// (renews its checkpoint).
type pastMachine struct {
	name, id, dir string
	admin         bool
}

// pastOrgAt is pastOrg with each credential issued at its own time (when)
// and every machine of machines enrolled (none left to join): issuerDir
// as nfltr org init would have written it, each machine's directory as
// nfltr org join would have.
func pastOrgAt(t *testing.T, issuerDir string, when pastTimes, machines []pastMachine, groups ...string) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	at := when.issuer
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
	appendTo := func(path string) func([]byte) error {
		return func(line []byte) error {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- the test's own file
			if err != nil {
				return err
			}
			_, err = f.Write(append(slices.Clone(line), '\n'))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			return err
		}
	}
	logPath := filepath.Join(issuerDir, orgissuer.LogFile)
	check(os.WriteFile(logPath, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600))
	iss, err := orgpki.Open(lines, ikey, appendTo(logPath))
	check(err)
	var rules []orgid.Rule
	for _, g := range groups {
		for _, m := range machines {
			rules = append(rules, orgid.Rule{Who: "group:" + g, Where: "machine:" + m.name, Service: orgid.AnyService})
		}
	}
	sp, err := orgpki.SignPolicy(rk, orgid.Policy{OrgID: id, Number: 1, Rules: rules})
	check(err)
	_, err = iss.TakePolicy(sp, at)
	check(err)
	members, _ := orgclitest.FirstMember(t, rk, id, recKey, groups, at)
	memberPath := filepath.Join(issuerDir, orgissuer.MemberLogFile)
	check(os.WriteFile(memberPath, append(bytes.Join(members, []byte("\n")), '\n'), 0o600))
	check(iss.TakeMemberLog(members, appendTo(memberPath)))
	logged := func(s crypto.Signer, op string, body any, at time.Time) {
		ch := iss.MemberLog()
		first, _ := orglog.Parse(ch[0])
		last, _ := orglog.Parse(ch[len(ch)-1])
		line, err := orgpki.SignLogEntry(s, first.ID(), last.ID(), last.N, op, body, at)
		check(err)
		_, err = iss.AppendLog(line, at)
		check(err)
	}
	iss.SetMovePolicy(func(string, string) error { return nil }) // the issuer's account holds the stated ids
	type enrolled struct {
		m         pastMachine
		der, host []byte
		key       ed25519.PrivateKey
	}
	var all []enrolled
	for _, m := range machines {
		// a code for m at its enrolment (FirstMember's expires an hour
		// after the issuer's time)
		cpub, code, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		ck, err := orglog.EncodeKey(cpub)
		check(err)
		logged(rk, orglog.OpCode, orglog.Code{Key: ck, Person: orgpki.OwnerPerson(id), Names: []string{"*"}, May: orglog.Powers(), Groups: groups, Expires: when.machine.Add(time.Hour).UTC().Format(time.RFC3339)}, when.machine)
		_, key, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: m.name}}, key)
		check(err)
		mk, err := orglog.EncodeKey(key.Public())
		check(err)
		ch := iss.MemberLog()
		first, _ := orglog.Parse(ch[0])
		last, _ := orglog.Parse(ch[len(ch)-1])
		entry, err := orgpki.SignLogEntry(code, first.ID(), last.ID(), last.N, orglog.OpRedeem, orglog.Redeem{Key: mk, Machine: m.name}, when.machine)
		check(err)
		der, _, err := iss.EnrolByLog(orgpki.EnrolRequest{CSR: csr, Entry: entry, MachineID: m.id}, when.machine)
		check(err)
		if m.admin { // as nfltr org init's adminSelf: the root delegates the machine's key
			logged(rk, orglog.OpDelegate, orglog.Delegate{Key: mk, Person: orgpki.OwnerPerson(id), Machine: m.name}, when.machine)
		}
		host, err := iss.HostCert(der, when.machine)
		check(err)
		all = append(all, enrolled{m, der, host, key})
	}
	crl, err := iss.CRL(when.machine)
	check(err)
	var status []byte
	if !when.status.IsZero() {
		st, err := iss.SignedStatus(when.status)
		check(err)
		status, err = json.Marshal(st)
		check(err)
	}
	ml, err := orgpki.PinMemberLog(rk.Public(), iss.MemberLog())
	check(err)
	cp, err := orglog.SignCheckpoint(rk, orglog.NewCheckpoint(ml, nil, orglog.Numbers{}, when.checkpoint))
	check(err)
	check(os.WriteFile(filepath.Join(issuerDir, orgissuer.CheckpointFile), cp, 0o600))
	cert := func(c []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c}) }
	for _, e := range all {
		pk, err := x509.MarshalPKCS8PrivateKey(e.key)
		check(err)
		check(os.MkdirAll(e.m.dir, 0o700)) // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		for file, data := range map[string][]byte{
			orgmachine.RootFile:     cert(root.Raw),
			orgmachine.RecoveryFile: cert(rec.Raw),
			orgmachine.CertFile:     slices.Concat(cert(e.der), cert(ic.Raw), pem.EncodeToMemory(&pem.Block{Type: orgmachine.HostCertBlock, Bytes: e.host})),
			orgmachine.KeyFile:      pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}),
			orgmachine.CRLFile:      crl,
			orgmachine.LogFile:      append(bytes.Join(iss.MemberLog(), []byte("\n")), '\n'),
			orgid.CheckpointFile:    cp,
		} {
			check(os.WriteFile(filepath.Join(e.m.dir, file), data, 0o600))
		}
		if status != nil {
			check(os.WriteFile(filepath.Join(e.m.dir, orgmachine.StatusFile), status, 0o600))
		}
	}
}
