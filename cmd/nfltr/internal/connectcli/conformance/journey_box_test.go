// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// boxes are a journey's machines as containers: each a fresh one with a
// user, a trust store and the nfltr binary as it is released (no test
// tags, static), and nothing of nfltr's or the test's beside it. They, the
// relay and the identity provider are on a network with no way out. What
// is the reader's own (the service, the browser) runs beside a machine, in
// a container that shares its network only.
type boxes struct {
	dir   string // nfltr, nfltr-relay and stand, built for the containers
	id    string // the prefix of this run's container names
	trust string // the machines' system trust store: the identity provider's certificate
}

const (
	boxImage = "debian:13-slim"
	boxHome  = "/home/me"
	boxIdP   = "idp.example"
)

// docker runs docker args; it must work.
func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput() // #nosec G204 -- the test's own arguments
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// newBoxes starts the network, the identity provider that signs in email,
// and a relay that names it.
func newBoxes(t *testing.T, email string) *boxes {
	t.Helper()
	dir := t.TempDir()
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	// The stand, what the reader has beside a machine, is not in the public
	// tree; the test that calls this skips there.
	for bin, pkg := range map[string]string{"nfltr": "./cmd/nfltr", "stand": "./tests/" + "demo/stand"} {
		c := exec.Command("go", "build", "-mod", "vendor", "-trimpath", "-o", filepath.Join(dir, bin), pkg) // #nosec G204 -- fixed arguments
		c.Dir, c.Env = root, append(os.Environ(), "CGO_ENABLED=0")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("go build %s: %v\n%s", pkg, err, out)
		}
	}
	rb, err := os.ReadFile(nfltrtestbin.Relay(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nfltr-relay"), rb, 0o755); err != nil { // #nosec G306 -- a program, run by a container
		t.Fatal(err)
	}
	b := &boxes{dir: dir, id: fmt.Sprintf("nfltr-join-guide-%d-%d", os.Getpid(), time.Now().UnixNano()), trust: filepath.Join(t.TempDir(), "ca.pem")}
	docker(t, "network", "create", "--internal", b.id)
	t.Cleanup(func() { docker(t, "network", "rm", b.id) })
	b.run(t, "idp", []string{"--network", b.id, "--network-alias", boxIdP}, "stand", "idp", email, boxIdP, "/ca.pem")
	b.run(t, "relay", []string{"--network", b.id, "--network-alias", "relay", "-e", "SECURITY_SIGN_IN_ISSUER=https://" + boxIdP, "-e", "SECURITY_SIGN_IN_CLIENT_ID=nfltr"},
		"nfltr-relay", "serve", "--data-dir", "/data", "--tls-self-signed", "--tls-name", "relay")
	b.wait(t, "relay", "test", "-s", "/data/admin-enrol-code")
	b.wait(t, "idp", "test", "-s", "/ca.pem")
	writeFile(t, filepath.Dir(b.trust), filepath.Base(b.trust), docker(t, "exec", b.id+"-idp", "cat", "/ca.pem"))
	if err := os.Chmod(b.trust, 0o644); err != nil { // #nosec G302 -- a public certificate, read by the machines' user
		t.Fatal(err)
	}
	return b
}

// run starts container name, with the one binary bin and args as its
// command; the test's end removes it.
func (b *boxes) run(t *testing.T, name string, flags []string, bin string, args ...string) {
	t.Helper()
	argv := append([]string{"run", "-d", "--rm", "--init", "--name", b.id + "-" + name, "-v", filepath.Join(b.dir, bin) + ":/usr/local/bin/" + bin + ":ro"}, flags...)
	argv = append(argv, boxImage, "timeout", "1200") // a killed test's containers end by themselves
	if bin != "nfltr" {
		argv = append(argv, bin)
	}
	docker(t, append(argv, args...)...)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "40", b.id+"-"+name).CombinedOutput() // #nosec G204 -- the test's own container
			t.Logf("container %s:\n%s", name, out)
		}
		docker(t, "rm", "-f", b.id+"-"+name)
	})
}

// wait waits until argv works in container name.
func (b *boxes) wait(t *testing.T, name string, argv ...string) {
	t.Helper()
	var out []byte
	var err error
	for deadline := stalltest.NewDeadline(30 * time.Second); !deadline.Passed(); time.Sleep(100 * time.Millisecond) { //realclock: real containers
		if out, err = exec.Command("docker", append([]string{"exec", b.id + "-" + name}, argv...)...).CombinedOutput(); err == nil { // #nosec G204 -- the test's own container
			return
		}
	}
	t.Fatalf("container %s: %q: %v\n%s", name, argv, err, out)
}

// machine starts a clean machine and checks that it is one.
func (b *boxes) machine(t *testing.T, name string) *journeyMachine {
	t.Helper()
	b.run(t, name, []string{"--network", b.id, "--hostname", name, "-v", b.trust + ":/etc/ssl/certs/ca-certificates.crt:ro"}, "nfltr",
		"sh", "-c", "useradd -m me && touch /ready && exec sleep infinity")
	b.wait(t, name, "test", "-e", "/ready")
	m := &journeyMachine{name: name, home: boxHome, config: boxHome + "/.config/nfltr/nfltr.json"}
	out, err := b.cmd(m, "sh", "-c", `command -v nfltr; command -v go; test ! -e ~/.config || echo "a config"; env | grep NFLTR_; true`).CombinedOutput()
	if err != nil || string(out) != "/usr/local/bin/nfltr\n" {
		t.Fatalf("%s is not a machine with nfltr and nothing else of it: %v\n%s", name, err, out)
	}
	return m
}

// cmd is argv typed by m's user in their home.
func (b *boxes) cmd(m *journeyMachine, argv ...string) *exec.Cmd {
	return exec.Command("docker", append([]string{"exec", "-i", "-u", "me", "-w", boxHome, "-e", "HOME=" + boxHome, "-e", "TERM=dumb", b.id + "-" + m.name}, argv...)...) // #nosec G204 -- the test's own container
}

// firstCode is the relay's code for its first machine, which its operator
// hands over.
func (b *boxes) firstCode(t *testing.T) string {
	t.Helper()
	code := regexp.MustCompile(`(?m)^nfltr-join-v1\.\S+$`).FindString(docker(t, "exec", b.id+"-relay", "nfltr-relay", "machines", "code", "--data-dir", "/data", "--code-file", "/data/admin-enrol-code"))
	if code == "" {
		t.Fatal("the relay gave no first code")
	}
	return code
}

// serves runs the reader's own services on m's loopback addresses.
func (b *boxes) serves(t *testing.T, m *journeyMachine, addrs ...string) {
	t.Helper()
	b.run(t, m.name+"-services", []string{"--network", "container:" + b.id + "-" + m.name}, "stand", append([]string{"echo"}, addrs...)...)
}

// browser is w, and the person's browser on m: it opens the sign-in page
// that a command's output names, once; closed waits for it.
func (b *boxes) browser(t *testing.T, m *journeyMachine, w io.Writer) *boxBrowser {
	return &boxBrowser{w: w, open: func(u string) {
		out, err := exec.Command("docker", "run", "--rm", "--network", "container:"+b.id+"-"+m.name, "-v", b.trust+":/etc/ssl/certs/ca-certificates.crt:ro",
			"-v", filepath.Join(b.dir, "stand")+":/stand:ro", boxImage, "/stand", "browse", u).CombinedOutput() // #nosec G204 -- the test's own container
		if err != nil {
			t.Errorf("the browser on %s: %v\n%s", m.name, err, out)
		}
	}}
}

type boxBrowser struct {
	w    io.Writer
	open func(string)
	seen bytes.Buffer
	once sync.Once
	page sync.WaitGroup
}

func (b *boxBrowser) closed() { b.page.Wait() }

var signInPageRe = regexp.MustCompile(`in the browser: (https://\S+)\s`)

func (b *boxBrowser) Write(p []byte) (int, error) {
	b.seen.Write(p)
	if m := signInPageRe.FindSubmatch(b.seen.Bytes()); m != nil {
		b.once.Do(func() { b.page.Go(func() { b.open(string(m[1])) }) })
	}
	return b.w.Write(p)
}

// TestJoinGuideOnCleanMachines types the published guide
// join-an-organisation.md, command by command as TestJourneyGuides does,
// on containers that hold the released nfltr and nothing else: what the
// guide leaves out, the reader does not have either.
func TestJoinGuideOnCleanMachines(t *testing.T) {
	t.Parallel()
	if os.Getenv("NFLTR_JOIN_GUIDE") != "1" || runtime.GOOS != "linux" {
		t.Skip("needs docker on Linux: make test-join-guide (NFLTR_JOIN_GUIDE=1)")
	}
	b := newBoxes(t, "ana@example.com")
	j := &journey{t: t, r: &relay{bin: "nfltr"}, boxes: b}
	t.Cleanup(j.report)
	demoOrganisation(t, j, nil)
}
