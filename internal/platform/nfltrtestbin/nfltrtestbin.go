// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package nfltrtestbin gives tests that run the real binaries as child
// processes (nfltr's --help, `docs generate`, a nfltr-relay) one set of
// them: nfltr and nfltr-relay side by side in one directory, so plugin
// dispatch (`nfltr relay` runs the nfltr-relay beside it) works as
// installed. nfltr is built from this module; nfltr-relay is what
// scripts/fetch-relay.sh gives: built from the tree's closed/ when it has
// it, else the released binary scripts/relay-release.pin pins.
// When NFLTR_TEST_BIN names the nfltr path, every test process of a gate run
// shares the set: the first that needs it builds it there under a lock while
// the others wait, so a gate links nfltr once, beside its other packages'
// tests rather than before them. Otherwise each test binary
// builds its own once.
package nfltrtestbin

import (
	"context"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// Env names the path of the nfltr binary a gate run's tests share; the
// other binaries are beside it.
const Env = "NFLTR_TEST_BIN"

// Path is the nfltr binary, its set built at most once per test binary
// (once per gate run with Env set).
var Path = sync.OnceValues(func() (string, error) {
	bin := os.Getenv(Env)
	if bin == "" {
		dir, err := os.MkdirTemp("", "nfltr-testbin-")
		if err != nil {
			return "", err
		}
		bin = filepath.Join(dir, "nfltr")
		return bin, build(dir)
	}
	unlock, err := filelock.Lock(bin + ".lock")
	if err != nil {
		return "", err
	}
	defer unlock()
	if _, err := os.Stat(filepath.Join(filepath.Dir(bin), "nfltr-relay")); err == nil {
		root, err := moduleRoot()
		if err != nil {
			return "", err
		}
		tags, err := Tags(root)
		if err != nil {
			return "", err
		}
		return bin, checkTags(bin, tags)
	}
	return bin, build(filepath.Dir(bin))
})

// Tags is the build tags of the test nfltr (scripts/nfltr-test-tags in
// module root root; the scripts that build nfltr for tests read it too).
func Tags(root string) (string, error) {
	b, err := os.ReadFile(filepath.Join(root, "scripts", "nfltr-test-tags")) // #nosec G304 -- the module's own file
	return strings.TrimSpace(string(b)), err
}

// checkTags refuses a reused nfltr not built with every tag of tags: on a
// Mac one without nfltr_fakeenclave uses the real Secure Enclave.
func checkTags(bin, tags string) error {
	info, err := buildinfo.ReadFile(bin)
	if err != nil {
		return fmt.Errorf("%s=%s: %w", Env, bin, err)
	}
	have := map[string]bool{}
	for _, s := range info.Settings {
		if s.Key == "-tags" {
			for _, tag := range strings.Split(s.Value, ",") {
				have[tag] = true
			}
		}
	}
	var missing []string
	for _, tag := range strings.Split(tags, ",") {
		if !have[tag] {
			missing = append(missing, tag)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s=%s was built without the test tags %s (nfltr_fakeenclave: on a Mac its organisation roots would be the real Secure Enclave); nothing was run. Rebuild it from the nfltr checkout: go build -mod=vendor -tags \"$(cat scripts/nfltr-test-tags)\" -o %s ./cmd/nfltr", Env, bin, strings.Join(missing, ","), bin)
	}
	return nil
}

// build links nfltr into dir and puts the released nfltr-relay beside it;
// a build killed midway leaves no nfltr-relay there (renamed last, it
// marks a complete set).
func build(dir string) error {
	tmp, err := os.MkdirTemp(dir, ".build-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	root, err := moduleRoot()
	if err != nil {
		return err
	}
	relay, err := ReleasedRelay(root)
	if err != nil {
		return err
	}
	// The test tags (scripts/nfltr-test-tags). nfltr_docsgen: the tests
	// read the command tree with `nfltr docs generate`, which the released
	// nfltr does not have (cmd/nfltr/docs_cmd.go);
	// nfltr_teststep: the points a test interrupts a command at (teststep).
	// nfltr_fakeenclave: on a Mac its organisation roots are never a real
	// Secure Enclave key, whose Touch ID no test can answer
	// (secureenclave_fake.go; NFLTR_TEST_FAKE_ENCLAVE=1 a software one).
	tags, err := Tags(root)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "build", "-mod=vendor", "-tags", tags, "-o", filepath.Join(tmp, "nfltr"), "./cmd/nfltr")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	if err := os.Symlink(relay, filepath.Join(tmp, "nfltr-relay")); err != nil {
		return err
	}
	for _, name := range []string{"nfltr", "nfltr-relay"} {
		if err := os.Rename(filepath.Join(tmp, name), filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

// ReleasedRelay is the path of the nfltr-relay scripts/fetch-relay.sh in
// module root root gives (the tree's own build, else the pinned release).
func ReleasedRelay(root string) (string, error) {
	out, err := exec.Command("sh", filepath.Join(root, "scripts", "fetch-relay.sh")).Output() // #nosec G204 -- the module's own script
	if err != nil {
		var stderr []byte
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = ee.Stderr
		}
		return "", fmt.Errorf("fetch the released nfltr-relay: %w\n%s", err, stderr)
	}
	return strings.TrimSpace(string(out)), nil
}

// moduleRoot is nfltr's module directory.
func moduleRoot() (string, error) {
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		return "", fmt.Errorf("go env GOMOD: %w", err)
	}
	return filepath.Dir(strings.TrimSpace(string(out))), nil
}

// Build returns Path or fails the test.
func Build(t testing.TB) string {
	t.Helper()
	bin, err := Path()
	if err != nil {
		t.Fatalf("build nfltr: %v", err)
	}
	return bin
}

// Relay returns the nfltr-relay of the set or fails the test.
func Relay(t testing.TB) string {
	t.Helper()
	return filepath.Join(filepath.Dir(Build(t)), "nfltr-relay")
}

// RelayPort waits for the one port a relay serving dataDir
// (`nfltr-relay serve --data-dir dataDir --http-port 0`) bound and wrote
// to its ports.json, then until the relay serves it. A relay started on
// port 0 binds a kernel-chosen port no other process can take first; a
// port probed free and handed to it can be taken before it binds
// ("address already in use" under load).
func RelayPort(t testing.TB, dataDir string) int {
	t.Helper()
	var port int
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var ports map[string]string
		b, err := os.ReadFile(filepath.Join(dataDir, "ports.json")) // #nosec G304 -- the data dir of a relay the test started
		if err == nil && json.Unmarshal(b, &ports) == nil {
			if port, _ = strconv.Atoi(ports["proxy-port"]); port > 0 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no bound port in %s/ports.json: %s %v", dataDir, b, err)
		}
	}
	waitServing(t, dataDir, port)
	return port
}

// waitServing waits until the relay of dataDir answers /healthz on its
// HTTPS port, pinned to the data dir's certificate. The relay writes
// ports.json once it binds, and opens its stores (the share store's
// migrations: 15 s on a starved machine) before it serves: the kernel
// completes a connection to the bound port meanwhile, so a TCP connect
// says nothing, and a client's 10 s TLS handshake bound ran out before
// the relay served. The request has no bound but the
// deadline, which is only against a hang.
func waitServing(t testing.TB, dataDir string, httpPort int) {
	t.Helper()
	tr := &http.Transport{TLSClientConfig: relaytrust.WithPin(nil, CertPin(t, dataDir)), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	url := "https://127.0.0.1:" + strconv.Itoa(httpPort) + "/healthz"
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := tr.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			err = fmt.Errorf("status %d", resp.StatusCode)
		}
		if ctx.Err() != nil {
			t.Fatalf("relay of %s not serving %s: %v", dataDir, url, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// RefusedPort is a loopback TCP port that refuses connections for the
// test's life: the local port of a connection the test holds open. No one
// listens there, and the kernel gives a port in use to no Listen(":0"), so
// a dial to it is refused for certain, unlike a probed free port that the
// next Listen(":0") anywhere on the machine can take (seen in TestDial/exit_4_target_refused).
func RefusedPort(t testing.TB) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		_ = c.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return c.LocalAddr().(*net.TCPAddr).Port
}

// standalone builds nfltr-send and nfltr-pipe from the modules go.mod pins
// (its tool lines, vendored) once per test binary: the standalone tools
// cp and pipe are measured against.
var standalone = sync.OnceValues(func() (string, error) {
	dir, err := os.MkdirTemp("", "nfltr-standalone-")
	if err != nil {
		return "", err
	}
	root, err := moduleRoot()
	if err != nil {
		return "", err
	}
	// -tags nfltr_teststep: a test's nfltr-send and nfltr-pipe never default to the production relay.
	cmd := exec.Command("go", "build", "-mod=vendor", "-tags", "nfltr_teststep", "-o", dir+string(filepath.Separator), // #nosec G204 -- go build of two fixed pinned packages into a temp dir this test made
		"github.com/nfltr/nfltr/send/cmd/nfltr-send", "github.com/nfltr/nfltr/pipe/cmd/nfltr-pipe")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("%w\n%s", err, out)
	}
	return dir, nil
})

// Standalone returns nfltr-send and nfltr-pipe built from the pinned
// modules, or fails the test.
func Standalone(t testing.TB) (send, pipe string) {
	t.Helper()
	dir, err := standalone()
	if err != nil {
		t.Fatalf("build nfltr-send, nfltr-pipe: %v", err)
	}
	return filepath.Join(dir, "nfltr-send"), filepath.Join(dir, "nfltr-pipe")
}
