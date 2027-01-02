// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/sockdir"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// Many clients of one nf1 address (smokes, run by make
// smoke-test-nf1-load (NF1TEST_OUT), not make ci.

// nf1Load is a relay serving addresses with caps lifted far above the
// loads below (every client here is 127.0.0.1, one source), or with caps
// (nil: the relay's defaults).
func nf1Load(t *testing.T, caps ...string) *relay {
	t.Helper()
	if os.Getenv("NF1TEST_OUT") == "" {
		t.Skip("a smoke (hundreds of sessions): make smoke-test-nf1-load (sets NF1TEST_OUT)")
	}
	if caps != nil {
		return startNF1Relay(t, caps...)
	}
	return startNF1Relay(t, "NF1_ADDRESS_MAX=1000", "NF1_ADDRESS_BURST=1000", "NF1_ADDRESS_RATE=1000",
		"NF1_SOURCE_MAX=1000", "NF1_SOURCE_BURST=1000", "NF1_SOURCE_RATE=1000", "NF1_OPEN_BURST=1000", "NF1_OPEN_RATE=1000")
}

// nf1Serve runs nfltr serve <svc> --address --forward target (extra
// flags after) as agent name on a machine of its own; it returns the
// process and a 0600 file holding the address.
func nf1Serve(t *testing.T, r *relay, name, target string, extra ...string) (*proc, string) {
	t.Helper()
	cmd := r.nfltr(append([]string{"serve", "svc", "--agent", name, "--address", "--forward", target,
		"--server", "127.0.0.1:" + strconv.Itoa(r.port)}, extra...)...)
	cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), "GOTRACEBACK=all", r.own(t, filepath.Join(t.TempDir(), "nfltr.json")))
	p := startProc(t, "serve "+name, cmd)
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, name+"/svc") && strings.Contains(out, "SERVICE") })
	addr := printedAddress(p.output())
	if addr == "" {
		t.Fatalf("%s printed no address\n%s", name, p.output())
	}
	return p, writeFile(t, t.TempDir(), "addr", addr+"\n")
}

// anonCmd is an nfltr command of a client with no account.
func anonCmd(t *testing.T, r *relay, args ...string) *exec.Cmd {
	cmd := exec.Command(r.bin, args...)
	for _, kv := range r.env("NFLTR_CONFIG=" + filepath.Join(t.TempDir(), "none.json")) {
		if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	return cmd
}

// heldPipe is a pipe of addrFile whose stdin the test writes; its
// stdout (the service's bytes) is kept apart from its events.
type heldPipe struct {
	p   *proc
	in  *os.File
	out *syncBuf
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func startHeldPipe(t *testing.T, r *relay, addrFile, name string, args ...string) heldPipe {
	t.Helper()
	return holdCmd(t, name, anonCmd(t, r, append([]string{"pipe", "--server", r.httpAddr(), "--address-file", addrFile, "--open-timeout", "20s"}, args...)...))
}

// holdCmd starts cmd with an OS pipe as its stdin (an io.Pipe would keep
// exec's copy, and so Wait, blocked after the process exits).
func holdCmd(t *testing.T, name string, cmd *exec.Cmd) heldPipe {
	t.Helper()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pw.Close() })
	out := &syncBuf{}
	cmd.Stdin, cmd.Stdout = pr, out
	p := startProc(t, name, cmd)
	_ = pr.Close()
	return heldPipe{p: p, in: pw, out: out}
}

// opened waits until h opened (true) or exited (false, also after 30 s:
// an error).
func (h heldPipe) opened(t *testing.T) bool {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if len(h.p.events("open")) > 0 {
			return true
		}
		select {
		case <-h.p.done:
			return false
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Errorf("%s neither opened nor exited within 30 s\n%s", h.p.name, h.p.output()) // Errorf: called from goroutines too
	return false
}

// procStats is what a process holds: open file descriptors (-1: not
// readable, a non-dumpable process's on Linux), OS threads, resident
// memory (KiB).
type procStats struct{ fds, threads, rssKiB int }

func statsOf(t *testing.T, pid int) procStats {
	t.Helper()
	s := procStats{fds: -1}
	if ents, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/fd"); err == nil {
		s.fds = len(ents)
	} else if _, err := os.Stat("/proc"); err != nil {
		out, _ := exec.Command("lsof", "-n", "-P", "-p", strconv.Itoa(pid)).Output()
		s.fds = bytes.Count(out, []byte("\n")) - 1
	}
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status"); err == nil {
		for l := range strings.SplitSeq(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) >= 2 && f[0] == "Threads:" {
				s.threads, _ = strconv.Atoi(f[1])
			}
			if len(f) >= 2 && f[0] == "VmRSS:" {
				s.rssKiB, _ = strconv.Atoi(f[1])
			}
		}
	} else if out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output(); err == nil {
		s.rssKiB, _ = strconv.Atoi(strings.TrimSpace(string(out)))
	}
	return s
}

var goroutineHeader = regexp.MustCompile(`(?m)^goroutine \d+ [^\n]*\[`)

// goroutines ends p with SIGABRT (GOTRACEBACK=all: the Go runtime's
// dump of every goroutine; nfltr handles SIGQUIT) and counts them.
func goroutines(t *testing.T, p *proc) int {
	t.Helper()
	_ = p.cmd.Process.Signal(syscall.SIGABRT)
	select {
	case <-p.done:
	case <-stalltest.After(10 * time.Second):
		t.Fatalf("%s did not dump within 10 s of SIGABRT", p.name)
	}
	return len(goroutineHeader.FindAllString(p.output(), -1))
}

// nfltrXYZCaps are nfltr.xyz's nf1 caps.
var nfltrXYZCaps = []string{"NF1_SOURCE_MAX=64", "NF1_SOURCE_RATE=10", "NF1_SOURCE_BURST=64", "NF1_OPEN_RATE=10", "NF1_OPEN_BURST=64",
	"NF1_ADDRESS_MAX=128", "NF1_ADDRESS_RATE=20", "NF1_ADDRESS_BURST=128"}

// TestNF1SourceLimit records the caps one client source meets: a
// friend's machine opening 30 sessions of an address at once gets at most
// nf1.source_burst new ones at once and nf1.source_max open (the relay's
// defaults 10 and 16: every session beyond is refused, exit 4 (refused),
// never hung or half open, and a client succeeds once the others close);
// at nfltr.xyz's (64 and 64, nf1.address_max 128) all 30 open.
func TestNF1SourceLimit(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		caps     []string
		min, max int
	}{
		{"defaults", []string{}, 10, 16},
		{"nfltr.xyz", nfltrXYZCaps, 30, 30},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			sourceLimit(t, nf1Load(t, c.caps...), c.min, c.max)
		})
	}
}

func sourceLimit(t *testing.T, r *relay, lo, hi int) {
	_, addr := nf1Serve(t, r, "lim", "127.0.0.1:"+strconv.Itoa(serve(t, echo).port()))
	const n = 30
	held := make([]heldPipe, n)
	var wg sync.WaitGroup
	for i := range held {
		held[i] = startHeldPipe(t, r, addr, "pipe "+strconv.Itoa(i))
	}
	opened := make([]bool, n)
	for i := range held {
		wg.Go(func() { opened[i] = held[i].opened(t) })
	}
	wg.Wait()
	ok := 0
	for i, h := range held {
		if opened[i] {
			ok++
			continue
		}
		if code := h.p.exitCode(t, 10*time.Second); code != 4 {
			t.Fatalf("%s: exit %d, want 4 (refused) beyond the source's caps\n%s", h.p.name, code, h.p.output())
		}
		if errs := h.p.events("error"); len(errs) != 1 || errs[0].Code != "refused" {
			t.Fatalf("%s: error events %+v, want one refused", h.p.name, errs)
		}
	}
	t.Logf("NF1TEST limit (%s): %d of %d sessions opened at once from one source; the rest exit 4 refused", t.Name(), ok, n)
	if ok < lo || ok > hi {
		t.Fatalf("%d sessions opened at once from one source, want nf1.source_burst (%d) to nf1.source_max (%d)", ok, lo, hi)
	}
	for i, h := range held {
		if opened[i] {
			_ = h.in.Close()
			if code := h.p.exitCode(t, 30*time.Second); code != 0 {
				t.Fatalf("%s: exit %d after its close\n%s", h.p.name, code, h.p.output())
			}
		}
	}
	time.Sleep(time.Second) // nf1.source_rate (2 or 10 a second) refills
	if got, code := runPipe(t, r, addr, "after"); code != 0 || got != "after" {
		t.Fatalf("a session after the others closed: %q exit %d", got, code)
	}
}

// TestNF1BrowserConnections: at nfltr.xyz's caps, a browser-like client
// behind one forward loads a page 5 times back to back, 6 connections
// at once each time (a browser's per-host limit): every request answered,
// none refused (at lower caps one of 6 was).
func TestNF1BrowserConnections(t *testing.T) {
	t.Parallel()
	r := nf1Load(t, nfltrXYZCaps...)
	api := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		time.Sleep(100 * time.Millisecond)
		_, _ = io.WriteString(w, "ok "+req.URL.Query().Get("n"))
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = api.Serve(ln) }()
	t.Cleanup(func() { _ = api.Close() })
	_, addr := nf1Serve(t, r, "page", ln.Addr().String())
	fwd := startProc(t, "forward", anonCmd(t, r, "forward", "--server", r.httpAddr(), "--address-file", addr,
		"--log-format", "json", "--listen", "127.0.0.1:0"))
	fwd.waitFor(t, 30*time.Second, func(string) bool { return len(fwd.events("listening")) == 1 })
	fport := fwd.boundPort(t, "forward")
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	const loads, conns = 5, 6
	for l := range loads {
		errs := make(chan error, conns)
		var wg sync.WaitGroup
		for i := range conns {
			n := strconv.Itoa(l*conns + i)
			wg.Go(func() {
				resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/?n=%s", fport, n))
				if err != nil {
					errs <- err
					return
				}
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK || string(b) != "ok "+n {
					errs <- fmt.Errorf("request %s: HTTP %d %q", n, resp.StatusCode, b)
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("page load %d: %v\n%s", l, err, fwd.output())
		}
	}
	t.Logf("NF1TEST browser (%s): %d page loads x %d connections at once, all answered", t.Name(), loads, conns)
}

// runPipe is one pipe of addrFile: its stdout and exit code.
func runPipe(t *testing.T, r *relay, addrFile, in string) (string, int) {
	t.Helper()
	cmd := anonCmd(t, r, "pipe", "--server", r.httpAddr(), "--address-file", addrFile, "--open-timeout", "20s")
	cmd.Stdin = strings.NewReader(in)
	out, err := cmd.Output()
	return string(out), exitCode(err)
}

// TestNF1ManyClients: one address, caps lifted: 100 concurrent HTTP
// clients (a connection each) through one forward to a small API;
// 10 echo sessions held at once, one client killed (SIGKILL) mid-session,
// the other 9 get every byte back; afterwards the serving process holds
// no more descriptors than before the load and as many goroutines as a
// twin that served one session as long as the held ones: a session opens its
// direct path's link beside it, which a shorter one can end without.
func TestNF1ManyClients(t *testing.T) {
	t.Parallel()
	r := nf1Load(t)
	var mu sync.Mutex
	cur, top := 0, 0
	api := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		cur++
		top = max(top, cur)
		mu.Unlock()
		time.Sleep(200 * time.Millisecond)
		mu.Lock()
		cur--
		mu.Unlock()
		_, _ = io.WriteString(w, "ok "+req.URL.Query().Get("n"))
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = api.Serve(ln) }()
	t.Cleanup(func() { _ = api.Close() })
	echoTarget := "127.0.0.1:" + strconv.Itoa(serve(t, echo).port())
	srv, addr := nf1Serve(t, r, "api", ln.Addr().String())
	esrv, eaddr := nf1Serve(t, r, "echo", echoTarget)
	twin, twinAddr := nf1Serve(t, r, "twin", echoTarget)
	for _, a := range []string{twinAddr, addr, eaddr} { // warm: an agent's first session sets up what every session shares
		if _, code := runPipe(t, r, a, "GET / HTTP/1.0\r\n\r\n"); code != 0 {
			t.Fatalf("a first session: exit %d", code)
		}
	}
	time.Sleep(time.Second)
	before, ebefore := statsOf(t, srv.cmd.Process.Pid), statsOf(t, esrv.cmd.Process.Pid)

	// 100 concurrent HTTP clients through one forward.
	fwd := startProc(t, "forward", anonCmd(t, r, "forward", "--server", r.httpAddr(), "--address-file", addr,
		"--log-format", "json", "--listen", "127.0.0.1:0"))
	fwd.waitFor(t, 30*time.Second, func(string) bool { return len(fwd.events("listening")) == 1 })
	fport := fwd.boundPort(t, "forward")
	client := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	const nHTTP = 100
	errs := make(chan error, nHTTP)
	start := make(chan struct{})
	var wg sync.WaitGroup
	t0 := time.Now()
	for i := range nHTTP {
		wg.Go(func() {
			<-start
			resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/?n=%d", fport, i))
			if err != nil {
				errs <- err
				return
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || string(b) != "ok "+strconv.Itoa(i) {
				errs <- fmt.Errorf("request %d: HTTP %d %q", i, resp.StatusCode, b)
			}
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("HTTP client: %v", err)
	}
	t.Logf("NF1TEST http: %d concurrent clients through one forward in %v, at most %d at the API at once, %d sessions opened", nHTTP, time.Since(t0).Round(time.Millisecond), top, len(fwd.events("open")))
	fwd.kill()

	// 10 held echo sessions; one killed mid-session. The last is the twin's.
	const nHeld = 11
	held := make([]heldPipe, nHeld)
	sent := make([]bytes.Buffer, nHeld)
	for i := range held {
		a := eaddr
		if i == nHeld-1 {
			a = twinAddr
		}
		held[i] = startHeldPipe(t, r, a, "held "+strconv.Itoa(i))
	}
	for _, h := range held {
		if !h.opened(t) {
			t.Fatalf("%s did not open\n%s", h.p.name, h.p.output())
		}
	}
	for round := range 40 {
		if round == 10 {
			held[0].p.kill()
		}
		for i := 1; i < nHeld; i++ {
			line := fmt.Sprintf("%d:%d %s\n", i, round, strings.Repeat("x", 1000))
			sent[i].WriteString(line)
			if _, err := io.WriteString(held[i].in, line); err != nil {
				t.Fatalf("%s: write: %v", held[i].p.name, err)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	for i := 1; i < nHeld; i++ {
		_ = held[i].in.Close()
		if code := held[i].p.exitCode(t, 30*time.Second); code != 0 {
			t.Fatalf("%s: exit %d after one other client was killed\n%s", held[i].p.name, code, held[i].p.output())
		}
		if got := held[i].out.String(); got != sent[i].String() {
			t.Fatalf("%s: %d bytes back of %d sent, want them all, in order", held[i].p.name, len(got), sent[i].Len())
		}
	}

	// Back to baseline: descriptors within 30 s, then goroutines.
	gTwin := goroutines(t, twin)
	for _, c := range []struct {
		name   string
		p      *proc
		before procStats
	}{{"api (100 HTTP clients)", srv, before}, {"echo (10 held, one killed)", esrv, ebefore}} {
		var after procStats
		deadline := time.Now().Add(30 * time.Second)
		for {
			after = statsOf(t, c.p.cmd.Process.Pid)
			if after.fds <= c.before.fds || time.Now().After(deadline) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		g := goroutines(t, c.p)
		t.Logf("NF1TEST baseline %s: serving process fds %d -> %d, threads %d -> %d, RSS %d -> %d KiB; goroutines %d, a twin after one session %d (%s)",
			c.name, c.before.fds, after.fds, c.before.threads, after.threads, c.before.rssKiB, after.rssKiB, g, gTwin, runtime.GOOS)
		if after.fds > c.before.fds {
			t.Errorf("%s: the serving process holds %d descriptors after the load, %d before", c.name, after.fds, c.before.fds)
		}
		if g == 0 || g > gTwin+2 {
			t.Errorf("%s: the serving process has %d goroutines after the load, its twin %d", c.name, g, gTwin)
		}
	}
}

// TestNF1ManyUDPClients: 10 forward --udp clients of one udp address
// at once, each 100 request-answer datagrams (a 1 s wait, 3 tries each):
// every one answered with its own bytes.
func TestNF1ManyUDPClients(t *testing.T) {
	t.Parallel()
	r := nf1Load(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	_, addr := nf1Serve(t, r, "dns", pc.LocalAddr().String(), "--udp")
	const nClients, nDatagrams = 10, 100
	var wg sync.WaitGroup
	tries := make([]int, nClients)
	for c := range nClients {
		fwd := startProc(t, "forward udp "+strconv.Itoa(c), anonCmd(t, r, "forward", "--udp", "--server", r.httpAddr(), "--address-file", addr,
			"--log-format", "json", "--listen", "udp:127.0.0.1:0"))
		fwd.waitFor(t, 30*time.Second, func(string) bool { return len(fwd.events("listening")) == 1 })
		listen := strings.TrimPrefix(fwd.events("listening")[0].Listen, "udp:")
		wg.Go(func() {
			conn, err := net.Dial("udp", listen)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			buf := make([]byte, 2048)
			for i := range nDatagrams {
				msg := fmt.Sprintf("client %d datagram %d", c, i)
				got := ""
				for try := 0; try < 3 && got != msg; try++ {
					tries[c]++
					_, _ = conn.Write([]byte(msg))
					_ = stalltest.SetReadDeadline(conn, time.Second)
					if n, err := conn.Read(buf); err == nil {
						got = string(buf[:n])
					}
				}
				if got != msg {
					t.Errorf("client %d: datagram %d unanswered after 3 tries", c, i)
					return
				}
			}
		})
	}
	wg.Wait()
	total := 0
	for _, n := range tries {
		total += n
	}
	t.Logf("NF1TEST udp: %d clients x %d datagrams answered, %d sends (%d resent)", nClients, nDatagrams, total, total-nClients*nDatagrams)
}

// TestNF1ManyPsql: 20 psql sessions at once through one forward to a
// Postgres served under an address, each a query that holds its session
// for a second; every one answers. Postgres and psql run in a container
// with no network (docker --network none): both reach this process only
// through unix sockets in a directory it shares, so the test runs in any
// network namespace, not only the host's.
func TestNF1ManyPsql(t *testing.T) {
	t.Parallel()
	r := nf1Load(t)
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("needs docker (make smoke-test-nf1-load): postgres and psql run in a container")
	}
	// Postgres listens on a unix socket in a directory of the test's
	// (Postgres takes no port 0, and a probed free port another process
	// can take first); the address serves a TCP port the test holds,
	// piped to it (pipe). The directory is sockdir.Make's, not
	// t.TempDir(): a socket path holds at most 108 bytes on Linux, and the CI
	// VM's second slot's TMPDIR made t.TempDir()'s 109 (EINVAL: every psql
	// closed after its first 8 bytes).
	sock := sockdir.Make(t)
	if err := os.Chmod(sock, 0o777); err != nil { // postgres runs as its own user
		t.Fatal(err)
	}
	name := "nf1test-pg-" + strconv.Itoa(os.Getpid()) + "-" + filepath.Base(sock)
	run := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--network", "none", "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
		// The image's default socket directory stays too: its entrypoint's init
		// psql dials it whatever PGHOST says, so a socket only in /sock failed init
		// (exit 2, the container gone with --rm). Pinned as the appliance demo's.
		"-v", sock+":/sock", "postgres:17.6-alpine@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94",
		"-c", "listen_addresses=", "-c", "unix_socket_directories=/sock,/var/run/postgresql", "-c", "max_connections=100")
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("docker run postgres: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	// psql dials the forward through /sock/.s.PGSQL.6432, piped to its port.
	psql := func(sql string) (string, error) {
		out, err := exec.Command("docker", "exec", name, "psql", "-h", "/sock", "-p", "6432", "-U", "postgres", "-Atc", sql).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	// Ready is the server the entrypoint execs as PID 1 answering. Its init
	// first runs a temporary server with the same -c flags (on /sock too),
	// then stops it: a probe answered by that one let the 20 sessions meet
	// the gap, every psql closed after its first 8 bytes.
	ready := func() (string, error) {
		out, err := exec.Command("docker", "exec", name, "sh", "-c",
			`[ "$(cat /proc/1/comm)" = postgres ] && psql -h /sock -U postgres -Atc "select 1"`).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		if out, err := ready(); err == nil && out == "1" {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("postgres not ready within 60 s: %v %s", err, out)
		}
		time.Sleep(500 * time.Millisecond)
	}
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pipe(t, front, "unix", filepath.Join(sock, ".s.PGSQL.5432"))
	_, addr := nf1Serve(t, r, "pg", front.Addr().String())
	fwd := startProc(t, "forward", anonCmd(t, r, "forward", "--server", r.httpAddr(), "--address-file", addr,
		"--log-format", "json", "--listen", "127.0.0.1:0"))
	fwd.waitFor(t, 30*time.Second, func(string) bool { return len(fwd.events("listening")) == 1 })
	back, err := net.Listen("unix", filepath.Join(sock, ".s.PGSQL.6432"))
	if err != nil {
		t.Fatal(err)
	}
	pipe(t, back, "tcp", "127.0.0.1:"+strconv.Itoa(fwd.boundPort(t, "forward")))
	const n = 20
	var wg sync.WaitGroup
	t0 := time.Now()
	for i := range n {
		wg.Go(func() {
			want := "session " + strconv.Itoa(i)
			out, err := psql("select pg_sleep(1), 'session " + strconv.Itoa(i) + "'")
			if err != nil || !strings.HasSuffix(out, want) {
				t.Errorf("psql %d through the address: %v %q", i, err, out)
			}
		})
	}
	wg.Wait()
	t.Logf("NF1TEST psql: %d concurrent sessions (pg_sleep(1) each) in %v, %d sessions opened", n, time.Since(t0).Round(time.Millisecond), len(fwd.events("open")))
}

// pipe pipes each connection ln accepts to network addr until the test ends.
func pipe(t *testing.T, ln net.Listener, network, addr string) {
	t.Helper()
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close() //nolint:errcheck
				u, err := net.Dial(network, addr)
				if err != nil {
					t.Errorf("pipe: %v", err) // else psql sees only a closed connection
					return
				}
				defer u.Close() //nolint:errcheck
				go func() { _, _ = io.Copy(u, c); _ = u.(interface{ CloseWrite() error }).CloseWrite() }()
				_, _ = io.Copy(c, u)
			}()
		}
	}()
}

// TestNF1SequentialSessions: at the relay's default caps
// (nf1.source_max 16), one source opens and ends nf1.source_max+1 sessions
// one after another through one forward, on each end path: a normal
// close, the client's reset, the client's half close, a client that sends
// and reads no byte, the service's reset, and a session the agent cannot
// dial (refused after the relay admitted it). The service speaks first,
// as a VNC server does (the examples' remote-desktop). Every session is
// admitted: the relay's per-source count is the sessions open now, never
// the ones that ended.
func TestNF1SequentialSessions(t *testing.T) {
	t.Parallel()
	r := nf1Load(t, []string{}...)
	const banner = "RFB 003.008\n"
	svc := serve(t, func(c net.Conn) {
		if _, err := io.WriteString(c, banner); err != nil {
			return
		}
		b := make([]byte, 1)
		for {
			if _, err := c.Read(b); err != nil {
				_ = c.(*net.TCPConn).CloseWrite()
				return
			}
			if b[0] == 'R' {
				_ = c.(*net.TCPConn).SetLinger(0)
				return
			}
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	})
	_, addr := nf1Serve(t, r, "desk", "127.0.0.1:"+strconv.Itoa(svc.port()))
	gone := serve(t, echo)
	gone.stop(t)
	_, goneAddr := nf1Serve(t, r, "gone", "127.0.0.1:"+strconv.Itoa(gone.port()))
	forward := func(name, addrFile string) int {
		fwd := startProc(t, name, anonCmd(t, r, "forward", "--server", r.httpAddr(), "--address-file", addrFile,
			"--log-format", "json", "--listen", "127.0.0.1:0"))
		fwd.waitFor(t, 30*time.Second, func(string) bool { return len(fwd.events("listening")) == 1 })
		return fwd.boundPort(t, "forward")
	}
	port, gonePort := forward("forward", addr), forward("forward gone", goneAddr)
	dial := func(p int) *net.TCPConn {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(p), 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = stalltest.SetDeadline(c, 20*time.Second)
		return c.(*net.TCPConn)
	}
	// admitted reads the service's banner: the relay admitted the session.
	admitted := func(c *net.TCPConn) error {
		b := make([]byte, len(banner))
		if _, err := io.ReadFull(c, b); err != nil || string(b) != banner {
			return fmt.Errorf("no banner (%q): %v", b, err)
		}
		return nil
	}
	paths := []struct {
		name string
		end  func() error // one session, ended this way
	}{
		{"close", func() error {
			c := dial(port)
			defer c.Close() //nolint:errcheck
			if err := admitted(c); err != nil {
				return err
			}
			b := []byte("x")
			if _, err := c.Write(b); err != nil {
				return err
			}
			_, err := io.ReadFull(c, b)
			return err
		}},
		{"client reset", func() error {
			c := dial(port)
			err := admitted(c)
			_ = c.SetLinger(0)
			_ = c.Close()
			return err
		}},
		{"client half close", func() error {
			c := dial(port)
			defer c.Close() //nolint:errcheck
			if err := admitted(c); err != nil {
				return err
			}
			_ = c.CloseWrite()
			_, err := io.Copy(io.Discard, c)
			return err
		}},
		{"no byte", func() error { return dial(port).Close() }},
		{"service reset", func() error {
			c := dial(port)
			defer c.Close() //nolint:errcheck
			if err := admitted(c); err != nil {
				return err
			}
			_, _ = c.Write([]byte("R"))
			_, _ = io.Copy(io.Discard, c)
			return nil
		}},
		{"agent cannot dial", func() error {
			// The forward resets it at once, on a quick host before connect returns.
			c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(gonePort), 10*time.Second)
			if errors.Is(err, syscall.ECONNRESET) {
				return nil
			}
			if err != nil {
				return err
			}
			defer c.Close() //nolint:errcheck
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			_, _ = io.Copy(io.Discard, c)
			return nil
		}},
	}
	const rounds = 17              // nf1.source_max + 1
	pace := 600 * time.Millisecond // under nf1.source_rate (2 a second)
	for _, p := range paths {
		for i := range rounds {
			time.Sleep(pace)
			if err := p.end(); err != nil {
				t.Fatalf("%s: session %d of %d one after another: %v", p.name, i+1, rounds, err)
			}
		}
		time.Sleep(pace)
		if err := paths[0].end(); err != nil {
			t.Fatalf("after %d sessions ended by %s: a new session: %v", rounds, p.name, err)
		}
	}
	t.Logf("NF1TEST sequential (%s): %d paths x %d sessions one after another at the default caps, all admitted", t.Name(), len(paths), rounds)
}
