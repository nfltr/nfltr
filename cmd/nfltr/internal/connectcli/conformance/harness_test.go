// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/subprocreap"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/ppidwatch"
	"github.com/nfltr/nfltr/internal/platform/sockdir"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/machinecert/machinecerttest"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/presenceclient"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
	"golang.org/x/sys/unix"
)

// relay is a private nfltr-relay with TLS on loopback.
type relay struct {
	bin, dir  string
	port      int // the relay's one port: gRPC, the agent link and HTTPS
	pin       string
	rig       []string // the env naming the rig's enrolled machine (relay.enrol)
	firstFree bool     // leave the first start's admin-enrol-code to a story (no rig machine)
	proc      *proc
	relayEnv  []string // the relay's own settings (TCP_E2EE_POLICY=...)
	org       *rigOrg  // the rig's organisation (organisation mode)
	extra     []string // the env of the machine a copy runs on (as)
	front     *front   // the held port (hold), or none
}

// rigOrg is a rig's organisation: an agent named n runs on machine n
// (group web) when it serves an e2ee tcp service, which allows group db;
// cli (db) is the enrolled client, eve (ci) one the services refuse. A
// process not on one of them is a machine that is not enrolled (plain).
// Each machine is a relay machine of its own (a certificate, enrolled by
// code), named as the machine (an organisation machine's name is its
// account machine's name). Any other agent named n runs on a relay
// machine n of its own (named; no organisation), so every agent's
// services are n/<service> (the agent forms are gone).
type rigOrg struct {
	mu    sync.Mutex
	o     *orgmachinetest.Org
	base  string
	envs  map[string][]string // machine name -> the env of a process on it
	owned map[string]string   // config -> its env (own)
	plain map[string][]string // machine name -> the env of a process on it (named)
}

// machine enrols machine name (groups) once, a relay machine of its own
// in the admin's account; it returns the env of a process on it.
func (r *relay) machine(t *testing.T, name string, groups ...string) []string {
	t.Helper()
	r.org.mu.Lock()
	defer r.org.mu.Unlock()
	if r.org.envs[name] == nil {
		dir := filepath.Join(r.org.base, name)
		r.org.o.Enrol(t, orgmachine.Dir(dir), name, time.Now(), groups...)
		r.org.envs[name] = r.enrol(t, filepath.Join(dir, "config.yaml"), name, "admin")
	}
	return r.org.envs[name]
}

// enrol makes config the nfltr config of relay machine name in account ("":
// an account of its own): a single-use code from the relay's data dir
// (nfltr-relay machines code) redeemed by nfltr login --relay
// --code-file - (scripts/lib/enrol.sh's way): a key made beside it and a certificate
// from the relay's machine CA, no API key. It returns the env naming it.
func (r *relay) enrol(t *testing.T, config, name, account string) []string {
	t.Helper()
	args := []string{"machines", "code", "--data-dir", filepath.Join(r.dir, "relay"), "--name", name}
	if account != "" {
		args = append(args, "--account", account)
	}
	env := []string{"NFLTR_CONFIG=" + config}
	if err := stalltest.Try(t, func() error { // a code is redeemed once, and the relay has 10 s to answer
		code, err := exec.Command(nfltrtestbin.Relay(t), args...).Output()
		// A bare code, or a relay code once the relay knows its address
		// (selfhost.RelayCodePrefix): set-relay --code-file takes both.
		if err != nil || !bytes.HasPrefix(code, []byte("enr_")) && !bytes.HasPrefix(code, []byte("nfltr-join-v1.")) {
			return fmt.Errorf("no enrolment code: %v", err)
		}
		return r.redeem(env, code)
	}); err != nil {
		t.Fatalf("machine %s did not enrol: %v", name, err)
	}
	return env
}

// redeem enrols the config env names with the single-use code.
func (r *relay) redeem(env []string, code []byte) error {
	cmd := exec.Command(r.bin, "login", "--relay", "127.0.0.1:"+strconv.Itoa(r.port),
		"--proxy-url", "https://"+r.httpAddr(), "--cert-sha256", r.pin, "--code-file", "-")
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = bytes.NewReader(code)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	return nil
}

// own is the env of a process with an nfltr config of its own (config):
// a relay machine of its own in the admin's account (enrol), for an agent
// whose files (its nf1 address key) live beside its config.
// The same config is the same machine (an agent restarted on it).
func (r *relay) own(t *testing.T, config string) string {
	t.Helper()
	r.org.mu.Lock()
	defer r.org.mu.Unlock()
	if r.org.owned[config] == "" {
		r.org.owned[config] = r.enrol(t, config, "own-"+strconv.Itoa(len(r.org.owned)+1), "admin")[0]
	}
	return r.org.owned[config]
}

// named is r for the processes of relay machine name: an organisation
// machine of that name when the suite enrolled one (machine), else a relay
// machine of its own in the admin's account, outside the organisation.
func (r *relay) named(t *testing.T, name string) *relay {
	t.Helper()
	r.org.mu.Lock()
	env := r.org.envs[name]
	if env == nil {
		if env = r.org.plain[name]; env == nil {
			env = r.enrol(t, filepath.Join(r.org.base, "plain", name, "config.yaml"), name, "admin")
			r.org.plain[name] = env
		}
	}
	r.org.mu.Unlock()
	c := *r
	c.extra = append(slices.Clone(r.extra), env...)
	return &c
}

// noCert is the env of a process that holds no certificate: an nfltr
// config of its own, empty.
func noCert(t *testing.T) string { return "NFLTR_CONFIG=" + filepath.Join(t.TempDir(), "config.yaml") }

// foreignCert is the env of a process holding a machine certificate for
// 127.0.0.1 of a CA no relay of the suite trusts.
func foreignCert(t *testing.T) string {
	dir := t.TempDir()
	machinecerttest.Save(t, dir, "127.0.0.1")
	return "NFLTR_CONFIG=" + filepath.Join(dir, "config.yaml")
}

// as is r for the processes of machine name (groups) of the organisation.
func (r *relay) as(t *testing.T, name string, groups ...string) *relay {
	c := *r // the rig's settings; org is shared by pointer
	c.extra = append(slices.Clone(r.extra), r.machine(t, name, groups...)...)
	return &c
}

// enrolled is r for the organisation's client machine cli (group db).
// allow:wrapper
func (r *relay) enrolled(t *testing.T) *relay { return r.as(t, "cli", "db") }

// parallelUnlessMeasured runs a cost test beside the others, except when
// its numbers are recorded (CONNECT_CONFORMANCE_OUT): then alone, as the
// suite's other tests run in parallel (each has its own relay, agents and
// ports) and would load the machine it measures.
func parallelUnlessMeasured(t *testing.T) {
	if os.Getenv("CONNECT_CONFORMANCE_OUT") == "" {
		t.Parallel()
	}
}

// boundPort is the port p's mapping (forward: forward's) listens on,
// as its listening event names it: a listen port 0 is the kernel's pick,
// which no other process can take first, unlike a probed free port.
func (p *proc) boundPort(t *testing.T, mapping string) int {
	t.Helper()
	for _, e := range p.events("listening") {
		if e.Mapping != mapping {
			continue
		}
		_, port, _ := net.SplitHostPort(strings.TrimPrefix(e.Listen, "udp:"))
		if n, _ := strconv.Atoi(port); n > 0 {
			return n
		}
		t.Fatalf("%s: mapping %s listens on %q, want a bound port", p.name, mapping, e.Listen)
	}
	t.Fatalf("%s: no listening event of mapping %s:\n%s", p.name, mapping, p.output())
	return 0
}

// statusSocks maps a statusSock URL's host to its socket.
var (
	statusSocks sync.Map
	statusN     atomic.Int64
)

// statusSock is a status endpoint on a unix socket in a directory the test
// owns, so no other process can take it: spec for a status: key or
// --status, base the URL statusClient (getText) reaches it at.
func statusSock(t *testing.T) (spec, base string) {
	t.Helper()
	path := filepath.Join(sockdir.Make(t), "status.sock")
	host := "status" + strconv.FormatInt(statusN.Add(1), 10) + ".sock"
	statusSocks.Store(host, path)
	return "unix:" + path, "http://" + host
}

// statusClient is http.DefaultClient that dials a statusSock's host on its
// socket.
var statusClient = &http.Client{Transport: &http.Transport{
	DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		if host, _, _ := net.SplitHostPort(addr); host != "" {
			if path, ok := statusSocks.Load(host); ok {
				return d.DialContext(ctx, "unix", path.(string))
			}
		}
		return d.DialContext(ctx, network, addr)
	},
}}

var fingerprintRe = regexp.MustCompile(`TLS certificate SHA-256: ([0-9a-fA-F:]+)`)

func startRelay(t *testing.T, env ...string) *relay {
	t.Helper()
	r := newRelay(t, env)
	r.start(t)
	return r
}

func newRelay(t *testing.T, env []string) *relay {
	t.Helper()
	return newRelayOf(t, env, orgmachinetest.New(t, time.Now()))
}

// newRelayOf is newRelay whose machines are o's.
func newRelayOf(t *testing.T, env []string, o *orgmachinetest.Org) *relay {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the conformance suite runs the relay and agents as Unix processes; Windows is covered by the localendpoint and connectcli unit tests")
	}
	// Ports 0: the relay binds kernel-chosen ports (start reads them back),
	// which no other process can take first.
	// The organisation's access rules: group db (cli) may use every
	// service of the machines of every group (what allow_group db said
	// on each service before). Each enrolment publishes them.
	var rules []orgid.Rule
	for _, g := range orgmachinetest.Groups {
		rules = append(rules, orgid.Rule{Who: "group:db", Where: "group:" + g, Service: orgid.AnyService})
	}
	o.Allow(t, time.Now(), rules...)
	return &relay{bin: nfltrtestbin.Build(t), dir: sockdir.Make(t), relayEnv: env,
		org: &rigOrg{o: o, base: t.TempDir(), envs: map[string][]string{}, owned: map[string]string{}, plain: map[string][]string{}}}
}

// startHeldRelay is startRelay for a test that restarts the relay (r.start
// again): its clients keep the address of the test's own listeners (held),
// so no other process can take a port while the relay is down.
func startHeldRelay(t *testing.T, env ...string) *relay {
	t.Helper()
	r := newRelay(t, env)
	r.hold(t)
	r.start(t)
	return r
}

// startNF1Relay is startRelay serving capability addresses: nf1.hosts is
// its own HTTPS address, the held one, known before the relay starts.
func startNF1Relay(t *testing.T, env ...string) *relay {
	t.Helper()
	r := newRelay(t, env)
	r.hold(t)
	r.relayEnv = append(r.relayEnv, "NF1_ENABLED=true", "NF1_HOSTS="+r.httpAddr())
	r.start(t)
	return r
}

// hold puts the test's own listener on r's port, each connection
// forwarded to the port the relay listens on now. A restart on
// the relay's kernel-chosen ports lost one to another process now and then
// (runner 6f57c3909: bind: address already in use; the kernel hands a
// closed listener's port out again); a held port is never closed while the
// test runs.
func (r *relay) hold(t *testing.T) {
	t.Helper()
	r.front = newFront(t)
	r.port = r.front.port()
}

// start starts the relay and waits for it to listen: on its kernel-chosen
// port behind r's held one, else on r's (0 the first time: read back).
func (r *relay) start(t *testing.T) {
	t.Helper()
	held := r.front != nil
	port := r.port
	if held {
		port = 0
		_ = os.Remove(filepath.Join(r.dir, "relay", "ports.json")) // the last run's
	}
	cmd := exec.Command(nfltrtestbin.Relay(t), "serve", "--data-dir", filepath.Join(r.dir, "relay"),
		"--tls-self-signed", "--tls-name", "127.0.0.1", "--listen", "127.0.0.1",
		"--http-port", strconv.Itoa(port), "--agent-rate-limit", "0")
	cmd.Env = append(os.Environ(), "TCP_ENABLED=true", "RATELIMIT_ENABLED=false",
		"HTTP_SERVER_READ_HEADER_TIMEOUT=1m", // its 10 s for a TLS handshake pass on a machine that stalls
		ppidwatch.OwnerPidEnv+"="+strconv.Itoa(os.Getpid()))
	cmd.Env = append(cmd.Env, r.relayEnv...)
	r.proc = startProc(t, "relay", cmd)
	r.proc.waitFor(t, 30*time.Second, func(out string) bool { return fingerprintRe.MatchString(out) })
	r.pin = fingerprintRe.FindStringSubmatch(r.proc.output())[1]
	if port == 0 {
		port = nfltrtestbin.RelayPort(t, filepath.Join(r.dir, "relay"))
	}
	waitListen(t, r.proc, port)
	nfltrtestbin.RequireLoopbackListeners(t, r.proc.cmd.Process.Pid)
	if held {
		r.front.follow(r.proc, port)
	} else {
		r.port = port
	}
	if r.rig == nil && !r.firstFree { // the rig's own machine, once: a restart keeps the data dir's CA and lines
		// Machine admin first, from the first start's code (the account
		// the suite's machines join).
		code, err := os.ReadFile(filepath.Join(r.dir, "relay", "admin-enrol-code"))
		if err != nil {
			t.Fatalf("no admin enrolment code: %v\n%s", err, r.proc.output())
		}
		start, config := stalltest.Start(t), filepath.Join(r.dir, "admin", "config.yaml")
		if err := r.redeem([]string{"NFLTR_CONFIG=" + config}, bytes.TrimSpace(code)); err != nil {
			if start.Stalled() == 0 {
				t.Fatalf("machine admin did not enrol: %v", err)
			}
			r.enrol(t, config, "admin-again", "admin") // the code may be spent, its answer late
		}
		r.rig = r.enrol(t, filepath.Join(r.dir, "rig", "config.yaml"), "rig", "admin")
	}
}

// waitListen waits for p to listen on port.
func waitListen(t *testing.T, p *proc, port int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
		if err == nil {
			_ = c.Close()
			return
		}
		select {
		case <-p.done:
			t.Fatalf("%s exited (%v) before it listened on %d\n%s", p.name, p.err, port, tail(p.output(), 40))
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("port %d never listened: %v", port, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// front is a held port (relay.hold): the test's listener, each connection
// piped to 127.0.0.1:to. With no listener there, the connection is reset,
// as the refused connect it stands for; an end or a reset of either side
// is passed to the other.
type front struct {
	ln net.Listener
	to atomic.Int64
}

func newFront(t *testing.T) *front {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &front{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.pipe(c.(*net.TCPConn))
		}
	}()
	return f
}

func (f *front) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

// follow pipes f to the relay p's port until p exits; then f resets every
// connection (to 0) until the next start. Piped on to the old port, an
// agent's reconnects (one a second) reached whatever listener of another
// test the kernel gave that port next: TestGRPC's mapping counted 14 new
// connections (runs 1e14d1d1a683, 3768deeaec02), TestConnectMappings'
// flood 133 MB (a41cc116eb03).
func (f *front) follow(p *proc, port int) {
	f.to.Store(int64(port))
	go func() {
		<-p.done
		f.to.CompareAndSwap(int64(port), 0)
	}()
}

func (f *front) pipe(c *net.TCPConn) {
	to := f.to.Load()
	var u net.Conn
	err := errors.New("the relay is down")
	if to != 0 {
		u, err = net.Dial("tcp", "127.0.0.1:"+strconv.FormatInt(to, 10))
	}
	if err != nil {
		_ = c.SetLinger(0)
		_ = c.Close()
		return
	}
	up := u.(*net.TCPConn)
	half := func(dst, src *net.TCPConn) {
		if _, err := io.Copy(dst, src); err != nil {
			_ = dst.SetLinger(0) // src was reset (or dst is gone): reset dst
			_ = dst.Close()
			_ = src.Close()
			return
		}
		_ = dst.CloseWrite()
	}
	done := make(chan struct{})
	go func() { half(up, c); close(done) }()
	half(c, up)
	<-done
	_ = c.Close()
	_ = up.Close()
}

// env is the environment of an nfltr client or agent of r: the rig's
// machine certificate (one machine, admin's account), the relay's pin and
// TLS. allow:wrapper
func (r *relay) env(extra ...string) []string {
	return append(append(append(os.Environ(), r.rig...),
		relaytrust.PinEnv+"="+r.pin, "RPC_TLS=true",
		"NFLTR_SERVER=127.0.0.1:"+strconv.Itoa(r.port),
	), append(slices.Clone(r.extra), extra...)...)
}

// httpAddr is the relay's HTTPS address (sessions).
func (r *relay) httpAddr() string { return "127.0.0.1:" + strconv.Itoa(r.port) }

// patient is args with an open timeout of 30 s, unless they set one: a
// machine that stalls for 10 s within a dial uses the default, 10 s, up. For
// a test that names none it is a bound against a hang, but a dial of an
// offline agent waits all of it. An nf1 address has 60 s.
func patient(args []string) []string {
	if len(args) == 0 || !slices.Contains([]string{"pipe", "cp", "ssh", "up", "perf"}, args[0]) ||
		args[0] == "ssh" && len(args) > 1 && args[1] == "add" ||
		slices.ContainsFunc(args, func(a string) bool {
			return strings.HasPrefix(a, "--open-timeout") || strings.HasPrefix(a, "--address-file") || strings.HasPrefix(a, "nf1") || a == "--help"
		}) {
		return args
	}
	return slices.Insert(slices.Clone(args), 1, "--open-timeout=30s")
}

// nfltr is an nfltr command against r.
func (r *relay) nfltr(args ...string) *exec.Cmd {
	cmd := exec.Command(r.bin, patient(args)...)
	cmd.Env = r.env()
	return cmd
}

// dial is `nfltr pipe` against r. allow:wrapper
func (r *relay) dial(args ...string) *exec.Cmd {
	return r.nfltr(append([]string{"pipe", "--server", r.httpAddr()}, args...)...)
}

// writeFile writes a 0600 file in dir.
func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// startAgent runs `nfltr up` with agent: name serving services (service
// name -> local port) and waits until it is connected.
func (r *relay) startAgent(t *testing.T, name string, services map[string]int) *proc {
	t.Helper()
	specs := map[string]string{}
	for svc, port := range services {
		specs[svc] = fmt.Sprintf("{ tcp: %d }", port)
	}
	p := r.runAgent(t, name, specs, "")
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, name+"/") })
	return p
}

// runAgent starts `nfltr up` with agent: name serving specs (service name
// -> its flow mapping, e.g. "{ tcp: 5432, e2ee: true }") and the file's
// extra top-level lines, on machine name (named; as: the machine r is
// for), so its services are name/<service>.
func (r *relay) runAgent(t *testing.T, name string, specs map[string]string, extra string) *proc {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "agent: %s\nservices:\n", name)
	on := r
	for svc, spec := range specs {
		// An e2ee tcp service is in organisation mode: the agent runs on
		// machine name (group web), the rules admit group db (cli).
		if strings.Contains(spec, "e2ee: true") && on == r {
			on = r.as(t, name, "web")
		}
		fmt.Fprintf(&b, "  %s: %s\n", svc, spec)
	}
	if on == r && len(r.extra) == 0 {
		on = r.named(t, name)
	}
	b.WriteString(extra)
	cfg := writeFile(t, t.TempDir(), "agent.yaml", b.String())
	return startProc(t, "agent "+name, on.nfltr("up", "-c", cfg, "--server", "127.0.0.1:"+strconv.Itoa(r.port), "--http-addr", "https://"+r.httpAddr()))
}

// standInNames answers a stand-in relay's name lookups as nfltr-relay
// does (transportcli.Names): every <where> is machine m-<where>, and the
// listing is agents (a JSON array). It reports whether req was one.
func standInNames(w http.ResponseWriter, req *http.Request, agents string) bool {
	switch req.URL.Path {
	case "/api/v1/machines/resolve":
		_, _ = fmt.Fprintf(w, `{"id":"m-%s"}`, req.URL.Query().Get("name"))
	case presenceclient.AgentsPath:
		_, _ = fmt.Fprintf(w, `{"agents":%s}`, agents)
	default:
		return false
	}
	return true
}

// startE2EEAgent is runAgent waiting until it is connected.
func (r *relay) startE2EEAgent(t *testing.T, name string, specs map[string]string, extra string) *proc {
	t.Helper()
	p := r.runAgent(t, name, specs, extra)
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, name+"/") })
	return p
}

// startClient runs `nfltr up` with the given connect: mappings (and status
// endpoint) and waits until every mapping listens.
func (r *relay) startClient(t *testing.T, body string, extraArgs ...string) *proc {
	t.Helper()
	cfg := writeFile(t, t.TempDir(), "client.yaml", body)
	args := append([]string{"up", "-c", cfg, "--http-addr", "https://" + r.httpAddr(), "--log-format", "json"}, extraArgs...)
	p := startProc(t, "client", r.nfltr(args...))
	want := strings.Count(body, "target:")
	p.waitFor(t, 30*time.Second, func(string) bool { return len(p.events("listening")) >= want })
	return p
}

// finished is a client that start starts, and its exit status within d. It is
// started again as long as it ends unreachable or reset while the machine
// stalled: its own bounds on a dial, an open or a handshake pass in a stall.
func finished(t *testing.T, d time.Duration, start func() *proc) (p *proc, code int) {
	t.Helper()
	_ = stalltest.Try(t, func() error {
		p = start()
		if code = p.exitCode(t, d); code == connectcli.ExitCodes["unreachable"] || code == connectcli.ExitCodes["reset"] {
			return fmt.Errorf("%s: exit %d", p.name, code)
		}
		return nil
	})
	return p, code
}

// dialRun runs dial with stdin in and wants exit status exit (the error
// event's code when not 0); it returns stdout and the process.
func (r *relay) dialRun(t *testing.T, in string, exit int, code string, args ...string) (string, *proc) {
	t.Helper()
	var stdout bytes.Buffer
	var p *proc
	if err := stalltest.Try(t, func() error { // a stall uses up a dial's --open-timeout
		cmd := r.dial(args...)
		cmd.Stdin = strings.NewReader(in)
		stdout.Reset()
		cmd.Stdout = &stdout
		p = startProc(t, "dial", cmd)
		if got := p.exitCode(t, 30*time.Second); got != exit {
			return fmt.Errorf("dial %v: exit %d, want %d\n%s", args, got, exit, p.output())
		}
		if exit != 0 {
			if errs := p.events("error"); len(errs) != 1 || errs[0].Code != code || errs[0].Message == "" {
				return fmt.Errorf("dial %v: error events %+v, want one with code %s", args, errs, code)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return stdout.String(), p
}

// proc is a started process whose stdout and stderr are kept.
type proc struct {
	name string
	cmd  *exec.Cmd
	mu   sync.Mutex
	out  bytes.Buffer
	done chan struct{}
	err  error
}

type lockedWriter struct{ p *proc }

func (w lockedWriter) Write(b []byte) (int, error) {
	w.p.mu.Lock()
	defer w.p.mu.Unlock()
	return w.p.out.Write(b)
}

func startProc(t *testing.T, name string, cmd *exec.Cmd) *proc {
	t.Helper()
	p := &proc{name: name, cmd: cmd, done: make(chan struct{})}
	if cmd.Stdout == nil {
		cmd.Stdout = lockedWriter{p}
	}
	if cmd.Stderr == nil {
		cmd.Stderr = lockedWriter{p}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Wait closes a cmd.StdoutPipe() reader once the process exits, maybe
	// before the test read the last bytes: a test reading until dial exits
	// sets cmd.Stdout to a writer instead (TestE2EETCPAgent).
	go func() { p.err = cmd.Wait(); close(p.done) }()
	t.Cleanup(func() {
		p.kill()
		if t.Failed() {
			t.Logf("%s output:\n%s", name, tail(p.output(), 60))
		}
	})
	return p
}

func tail(s string, n int) string {
	lines := strings.Split(s, "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

func (p *proc) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.String()
}

func (p *proc) kill() {
	_ = p.cmd.Process.Kill()
	<-p.done
	subprocreap.Reap(p.cmd.Process.Pid)
}

// exitCode waits up to d for the process to exit.
func (p *proc) exitCode(t *testing.T, d time.Duration) int {
	t.Helper()
	select {
	case <-p.done:
	case <-stalltest.After(d):
		t.Fatalf("%s did not exit within %s\n%s", p.name, d, p.stuckEvidence())
	}
	return p.cmd.ProcessState.ExitCode()
}

// stuckEvidence says why a process has not been seen to exit: its
// goroutine dump (SIGABRT: the relay's signal context catches SIGQUIT), or,
// when it has exited, that a process it left running still holds its
// stdout or stderr (Wait waits for their EOF). On Linux it adds its
// threads' states first: a thread in a disk wait (D) takes no signal, so
// no dump comes until that wait ends.
func (p *proc) stuckEvidence() string {
	threads := threadStates(p.cmd.Process.Pid)
	if err := p.cmd.Process.Signal(syscall.SIGABRT); errors.Is(err, os.ErrProcessDone) {
		return "it exited, but a process it started still holds its stdout/stderr open\n" + tail(p.output(), 30)
	}
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
	}
	out := p.output()
	if i := strings.Index(out, "SIGABRT: abort"); i >= 0 {
		return threads + tail(out[:i], 30) + "\n" + out[i:]
	}
	return threads + "no goroutine dump within 5s of SIGABRT\n" + tail(out, 30)
}

// threadStates is "threads: <state>:<count> ..., <tid> <state> <wchan>" for
// the threads not sleeping interruptibly (S), from /proc; "" elsewhere.
func threadStates(pid int) string {
	stats, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/stat", pid))
	if len(stats) == 0 {
		return ""
	}
	counts := map[string]int{}
	var odd []string
	for _, f := range stats {
		b, err := os.ReadFile(f)
		i := bytes.LastIndexByte(b, ')')
		if err != nil || i < 0 || i+3 > len(b) {
			continue
		}
		state := string(b[i+2])
		counts[state]++
		if state != "S" {
			dir := filepath.Dir(f)
			wchan, _ := os.ReadFile(filepath.Join(dir, "wchan"))
			odd = append(odd, fmt.Sprintf("%s %s %s", filepath.Base(dir), state, wchan))
		}
	}
	return fmt.Sprintf("threads: %v %s\n", counts, strings.Join(odd, ", "))
}

func (p *proc) waitFor(t *testing.T, d time.Duration, ok func(string) bool) {
	t.Helper()
	deadline := stalltest.NewDeadline(d)
	for !ok(p.output()) {
		select {
		case <-p.done:
			t.Fatalf("%s exited (%v) while waited for\n%s", p.name, p.err, tail(p.output(), 40))
		default:
		}
		if deadline.Passed() {
			t.Fatalf("%s: condition not met within %s\n%s", p.name, d, tail(p.output(), 40))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// event is a JSON-line event of dial or a connect: mapping.
type event struct {
	Event    string `json:"event"`
	Mapping  string `json:"mapping"`
	Target   string `json:"target"`
	Listen   string `json:"listen"`
	Session  string `json:"session"`
	E2EE     *bool  `json:"e2ee"`
	Code     string `json:"code"`
	Reason   string `json:"reason"`
	Path     string `json:"path"`
	Message  string `json:"message"`
	BytesIn  *int64 `json:"bytes_in"`
	BytesOut *int64 `json:"bytes_out"`
	Time     string `json:"time"`
	// ExitStatus is a serve --exec command's status (remote_failed).
	ExitStatus *int `json:"exit_status"`
}

// String prints the byte counts and e2ee flag as values, not pointers.
func (e event) String() string {
	v := func(p *int64) string {
		if p == nil {
			return "<nil>"
		}
		return strconv.FormatInt(*p, 10)
	}
	e2ee := "<nil>"
	if e.E2EE != nil {
		e2ee = strconv.FormatBool(*e.E2EE)
	}
	return fmt.Sprintf("{%s mapping=%q target=%q session=%q e2ee=%s code=%q reason=%q bytes_in=%s bytes_out=%s}",
		e.Event, e.Mapping, e.Target, e.Session, e2ee, e.Code, e.Reason, v(e.BytesIn), v(e.BytesOut))
}

// events are the process's JSON-line events named name ("" for all).
// allow:wrapper
func (p *proc) events(name string) []event {
	return parseEvents(p.output(), name)
}

func parseEvents(out, name string) []event {
	var evs []event
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var e event
		if json.Unmarshal([]byte(line), &e) == nil && e.Event != "" && (name == "" || e.Event == name) {
			evs = append(evs, e)
		}
	}
	return evs
}

// service is an in-process TCP service on loopback.
type service struct {
	ln   net.Listener
	held []net.Conn // its port while stopped
}

func (s *service) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// reusePort sets SO_REUSEADDR and SO_REUSEPORT on a socket before its bind.
func reusePort(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); serr == nil {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}
	}); err != nil {
		return err
	}
	return serr
}

// stop closes the listener and keeps its port refusing: before the listener
// closes, a connection bound to that port on each loopback holds it, so no
// parallel test's listener takes it (the agent dials localhost, [::1] first;
// a freed port once came back up as a stranger's within a second and
// TestGroupDialHealth read ""). The bind takes SO_REUSEPORT, as the listener
// and every connection it accepted do, so it cannot fail beside them (with
// SO_REUSEADDR alone a connection the listener accepted, a health probe's,
// failed it "address already in use" on Linux). A connected socket, unlike
// one only bound, makes Linux and BSD both refuse a connect at once; a
// listener that accepts and resets would not do: nfltr up's health probe is
// a connect (upcli/health.go) and would read it up.
func (s *service) stop(t *testing.T) {
	t.Helper()
	for _, ip := range []string{"127.0.0.1", "::1"} {
		hold, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if err != nil {
			continue // no such loopback: nothing dials it
		}
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip), Port: s.port()}, Control: reusePort}
		c, err := d.Dial("tcp", hold.Addr().String())
		_ = hold.Close()
		if err != nil {
			t.Fatalf("hold port %d on %s: %v", s.port(), ip, err)
		}
		s.held = append(s.held, c)
		t.Cleanup(func() { _ = c.Close() })
	}
	_ = s.ln.Close()
}

// restart serves handle again on the stopped service's port.
func (s *service) restart(t *testing.T, handle func(net.Conn)) *service {
	t.Helper()
	r := serveAt(t, s.ln.Addr().String(), handle)
	for _, c := range s.held {
		_ = c.Close()
	}
	return r
}

// serve runs handle for every connection to a new loopback listener;
// stop closes it.
func serve(t *testing.T, handle func(net.Conn)) *service {
	t.Helper()
	return serveAt(t, "127.0.0.1:0", handle)
}

// serveAt is serve on addr.
func serveAt(t *testing.T, addr string, handle func(net.Conn)) *service {
	t.Helper()
	ln, err := (&net.ListenConfig{Control: reusePort}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &service{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }() //nolint:errcheck
		}
	}()
	return s
}

// echo copies its input back and passes the half close on.
func echo(c net.Conn) {
	_, _ = io.Copy(c, c)
	_ = c.(*net.TCPConn).CloseWrite()
	_, _ = io.Copy(io.Discard, c)
}

// TestStoppedServiceHoldsItsPort: a stopped service's port refuses
// connects and is held on either loopback until restart (on Linux a bind
// without SO_REUSEPORT is refused; a port-0 pick, which every test's listener
// makes, skips a held port), also when the service still had a connection
// open (a health probe's: TestGroupDialHealth's "hold port: bind: address
// already in use" with the earlier SO_REUSEADDR hold).
func TestStoppedServiceHoldsItsPort(t *testing.T) {
	for _, open := range []bool{false, true} {
		t.Run(fmt.Sprintf("open=%v", open), func(t *testing.T) {
			s := serve(t, echo)
			if open {
				c, err := net.Dial("tcp", s.ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close() //nolint:errcheck
				if _, err := c.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(c, make([]byte, 1)); err != nil { // accepted and served
					t.Fatal(err)
				}
			}
			s.stop(t)
			for _, ip := range []string{"127.0.0.1", "::1"} {
				a := net.JoinHostPort(ip, strconv.Itoa(s.port()))
				if c, err := net.Dial("tcp", a); err == nil {
					_ = c.Close()
					t.Errorf("the stopped service's port %s accepted a connect", a)
				}
				if runtime.GOOS != "linux" {
					continue // BSD admits a bind beside SO_REUSEADDR
				}
				to, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
				if err != nil {
					continue // no such loopback
				}
				d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip), Port: s.port()}}
				c, err := d.Dial("tcp", to.Addr().String())
				_ = to.Close()
				if err == nil {
					_ = c.Close()
					t.Errorf("a socket bound the stopped service's port %s: nothing holds it", a)
				}
			}
			s.restart(t, echo)
			c, err := net.Dial("tcp", s.ln.Addr().String())
			if err != nil {
				t.Fatalf("after restart: %v", err)
			}
			_ = c.Close()
		})
	}
}
