// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package orchlocaltest_test

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal"
	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }

// TestRelayRestartWindow (Part A) measures what each user path
// sees while the relay restarts the way a release restarts it (systemctl
// restart: SIGTERM, the drain, exit, start on the same ports and data dir),
// with the drain production runs (NFLTR_AVAIL_DRAIN_S, default 5).
// It logs the table and is a gate: every path but the long pipe works
// again after the new relay is ready, with no user action. It waits for
// that state, not for a fixed time: the relay is the released binary on
// the wall clock, and on a starved machine its drain, its start and each
// probe take seconds longer (a deadline of the drain + 2 s after SIGTERM
// failed there with every path recovering). How soon the agents redial is
// the redial schedule's own tests (relay/client/relayoutage,
// TestRedialWaitEndsWhenTheRelayIsBack). The pipe still ends at the
// restart (exit 6) until the socket handover (nfltr-relay's
// spec/Handover.tla) lands.
func TestRelayRestartWindow(t *testing.T) {
	if testing.Short() {
		t.Skip("a real-binaries relay restart")
	}
	drain := time.Duration(envInt("NFLTR_AVAIL_DRAIN_S", 5)) * time.Second
	t.Setenv("TERMINATION_GRACE_PERIODSECONDS", strconv.Itoa(int(drain/time.Second)+5))
	dir := t.TempDir()
	cfg := orchlocal.Config{DataDir: filepath.Join(dir, "relay")}
	if err := orchlocal.Prepare(cfg); err != nil {
		t.Fatal(err)
	}
	relay, cfg := startRelay(t, cfg, dir, 0)
	// Not "admin": the relay reserves that name for its own first machine.
	admin, err := orchlocal.Enrol(cfg, filepath.Join(dir, "ops"), "ops", "")
	if err != nil {
		t.Fatal(err)
	}
	svcCfg, err := orchlocal.Enrol(cfg, filepath.Join(dir, "svc"), "svc", "ops")
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "avail-ok") }))
	t.Cleanup(web.Close)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()

	bin := nfltrtestbin.Build(t)
	webPort := web.Listener.Addr().(*net.TCPAddr).Port
	serveWeb := runNfltr(t, bin, svcCfg, dir, "serve-web", "serve", "web", "--agent", "svcweb", "--forward", web.Listener.Addr().String())
	serveEcho := runNfltr(t, bin, svcCfg, dir, "serve-echo", "serve", "echo", "--agent", "svcecho", "--forward", echo.Addr().String())
	serveWeb.waitFor(t, "agent link connected")
	serveEcho.waitFor(t, "agent link connected")
	fwd := runNfltr(t, bin, admin, dir, "forward", "forward", "svc/web", "--listen", "127.0.0.1:0")
	fwdAddr := fwd.waitMatch(t, regexp.MustCompile(`listening\S*\s.*?(127\.0\.0\.1:\d+)`))
	upYAML := filepath.Join(dir, "up.yaml")
	if err := os.WriteFile(upYAML, []byte(fmt.Sprintf("services:\n  site: { http: %d, mode: inspectable }\n", webPort)), 0o600); err != nil {
		t.Fatal(err)
	}
	up := runNfltr(t, bin, svcCfg, dir, "up", "up", "-c", upYAML)
	shareURL := up.waitMatch(t, regexp.MustCompile(`(https://[a-z0-9-]+\.localhost:\d+/)`))
	pipe := startPipe(t, bin, admin, dir)

	var shareCodes []string
	var shareMu sync.Mutex
	insecure := &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}} // #nosec G402 -- the test relay's self-signed certificate; a measurement
	probes := map[string]func() bool{
		"relayed TCP (forward)": func() bool { return get(insecure, "http://"+fwdAddr+"/") },
		"HTTP share":            shareProbe(insecure, &shareCodes, &shareMu, &shareURL),
		"relay /ready":          func() bool { return get(insecure, orchlocal.ReadyURL(cfg)) },
		"dashboard (proxy /)": func() bool {
			return status(insecure, orchlocal.ProxyURL(cfg)+"/") > 0 && status(insecure, orchlocal.ProxyURL(cfg)+"/") < 500
		},
		"pipe echo": pipe.roundTrip,
	}
	for name, p := range probes {
		if !waitTrue(p, 30*time.Second) {
			b, _ := os.ReadFile(filepath.Join(dir, "pipe.err")) // #nosec G304 -- the test dir
			t.Fatalf("%s not working before the restart: pipe %s; stderr %s", name, pipe.state(), b)
		}
	}

	rec := newRecorder()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for name, p := range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				case <-time.After(map[bool]time.Duration{true: time.Second, false: 200 * time.Millisecond}[name == "HTTP share"]):
				}
				rec.add(name, p())
			}
		}()
	}
	time.Sleep(2 * time.Second)
	t0 := time.Now()
	rec.mark(t0)
	_ = relay.Process.Signal(syscall.SIGTERM)
	_ = relay.Wait()
	exited := time.Since(t0)
	relay, _ = startRelay(t, cfg, dir, 1)
	ready := time.Since(t0)
	gated := []string{"relay /ready", "dashboard (proxy /)", "relayed TCP (forward)", "HTTP share"}
	waitTrue(func() bool {
		for _, name := range gated {
			if _, ok := rec.firstOKAfter(name, ready); !ok {
				return false
			}
		}
		return true
	}, 30*time.Second)
	close(stop)
	wg.Wait()

	t.Logf("SIGTERM -> exit %.1fs, -> new relay ready %.1fs", exited.Seconds(), ready.Seconds())
	for _, name := range []string{"relay /ready", "dashboard (proxy /)", "relayed TCP (forward)", "HTTP share", "pipe echo"} {
		t.Logf("%-28s %s", name, rec.summary(name))
	}
	if resp, err := insecure.Get(shareURL); err == nil {
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Logf("share %s after: %d %.200s", shareURL, resp.StatusCode, b)
	} else {
		t.Logf("share %s after: %v", shareURL, err)
	}
	shareMu.Lock()
	t.Logf("share statuses (1/s, changes only): %s", strings.Join(shareCodes, " "))
	shareMu.Unlock()
	t.Logf("pipe process: %s", pipe.state())
	for _, p := range []*proc{serveWeb, serveEcho, fwd, up} {
		t.Logf("%s link events: %s", p.name, p.events(t0))
	}
	for _, name := range gated {
		if at, ok := rec.firstOKAfter(name, ready); !ok {
			t.Errorf("%s: not working again within 30s of the new relay being ready (%+.1fs after SIGTERM)", name, ready.Seconds())
		} else {
			t.Logf("%-28s working again %+.1fs after SIGTERM", name, at.Seconds())
		}
	}
	if t.Failed() { // the relay's side of a late path: what the agents' events above cannot show
		b, _ := os.ReadFile(filepath.Join(dir, "relay-1.log")) // #nosec G304 -- the test dir
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		t.Logf("new relay's log (last %d lines):\n%s", min(len(lines), 200), strings.Join(lines[max(0, len(lines)-200):], "\n"))
	}
}

func startRelay(t *testing.T, cfg orchlocal.Config, dir string, n int) (*exec.Cmd, orchlocal.Config) {
	t.Helper()
	ports := filepath.Join(dir, fmt.Sprintf("ports-%d.json", n))
	env := orchlocal.BuildEnv(os.Environ(), cfg)
	for _, kv := range []string{nfltrtestbin.PortsFileEnv + "=" + ports, fmt.Sprintf("NFLTR_RELAY_LOG_PATH=%s/relay-%d.log", dir, n), orchlocal.RelayIdleExitEnv + "=0", "LOGGING_LEVEL=info", "HTTP_SHARE_STORE_FILE=" + filepath.Join(dir, "shares.db")} {
		k, v, _ := strings.Cut(kv, "=")
		env = orchlocal.UpsertEnv(env, k, v)
	}
	cmd := exec.Command(nfltrtestbin.Relay(t), orchlocal.RelayServeArgs...)
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	bound, err := orchlocal.WaitForBoundPorts(ports, cfg, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := orchlocal.WaitForReady(nil, orchlocal.ReadyURL(bound), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	return cmd, bound
}

type proc struct {
	name string
	mu   sync.Mutex
	logs []stamped
}

type stamped struct {
	at   time.Time
	line string
}

func runNfltr(t *testing.T, bin, config, dir, name string, args ...string) *proc {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = clientEnv(config, dir, name)
	p := &proc{name: name}
	r, w := io.Pipe()
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = w.Close() })
	go func() {
		s := bufio.NewScanner(r)
		for s.Scan() {
			p.mu.Lock()
			p.logs = append(p.logs, stamped{time.Now(), s.Text()})
			p.mu.Unlock()
		}
	}()
	return p
}

func clientEnv(config, dir, name string) []string {
	home := filepath.Join(dir, "home-"+name)
	_ = os.MkdirAll(home, 0o700)
	var env []string
	for _, kv := range os.Environ() { // the guard's relay trap: these clients use their saved config
		if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
			env = append(env, kv)
		}
	}
	return append(env, "HOME="+home, "NFLTR_CONFIG="+config, "NFLTR_STATE_DIR="+home, "XDG_STATE_HOME="+home, "XDG_CONFIG_HOME="+home)
}

func (p *proc) waitMatch(t *testing.T, re *regexp.Regexp) string {
	t.Helper()
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		p.mu.Lock()
		for _, l := range p.logs {
			if m := re.FindStringSubmatch(l.line); m != nil {
				p.mu.Unlock()
				return m[1]
			}
		}
		p.mu.Unlock()
	}
	t.Fatalf("%s: no %s in %s", p.name, re, p.events(time.Time{}))
	return ""
}

func (p *proc) waitFor(t *testing.T, s string) {
	t.Helper()
	p.waitMatch(t, regexp.MustCompile("("+regexp.QuoteMeta(s)+")"))
}

func (p *proc) events(t0 time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, l := range p.logs {
		if !t0.IsZero() && l.at.Before(t0) {
			continue
		}
		out = append(out, fmt.Sprintf("[%+.1fs] %s", l.at.Sub(t0).Seconds(), l.line))
	}
	return strings.Join(out, " | ")
}

// pipe is a long `nfltr pipe` session to an echo service: one line out,
// the same line back.
type pipe struct {
	mu   sync.Mutex
	in   io.WriteCloser
	out  *bufio.Reader
	n    int
	done chan error
	err  error
}

func startPipe(t *testing.T, bin, config, dir string) *pipe {
	t.Helper()
	cmd := exec.Command(bin, "pipe", "--plain", "svc/echo")
	cmd.Env = clientEnv(config, dir, "pipe")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	f, _ := os.Create(filepath.Join(dir, "pipe.err")) // #nosec G304 -- the test's dir
	cmd.Stderr = f
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &pipe{in: in, out: bufio.NewReader(out), done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return p
}

func (p *pipe) roundTrip() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return false
	}
	p.n++
	want := strconv.Itoa(p.n)
	got := make(chan string, 1)
	go func() { l, _ := p.out.ReadString('\n'); got <- strings.TrimSpace(l) }()
	if _, err := io.WriteString(p.in, want+"\n"); err != nil {
		p.err = err
		return false
	}
	select {
	case l := <-got:
		if l != want {
			p.err = fmt.Errorf("sent %s, got %q", want, l)
			return false
		}
		return true
	case <-stalltest.After(5 * time.Second):
		p.err = fmt.Errorf("no echo of %s in 5s", want)
		return false
	}
}

func (p *pipe) state() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case err := <-p.done:
		return fmt.Sprintf("exited (%v), session error %v", err, p.err)
	default:
		return fmt.Sprintf("running, session error %v", p.err)
	}
}

type recorder struct {
	mu  sync.Mutex
	t0  time.Time
	obs map[string][]obs
}

type obs struct {
	at time.Time
	ok bool
}

func newRecorder() *recorder { return &recorder{obs: map[string][]obs{}} }
func (r *recorder) mark(t time.Time) {
	r.mu.Lock()
	r.t0 = t
	r.mu.Unlock()
}
func (r *recorder) add(name string, ok bool) {
	r.mu.Lock()
	r.obs[name] = append(r.obs[name], obs{time.Now(), ok})
	r.mu.Unlock()
}

// firstOKAfter: the first working probe at or after d past SIGTERM,
// relative to SIGTERM, and whether there is one.
func (r *recorder) firstOKAfter(name string, d time.Duration) (time.Duration, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range r.obs[name] {
		if at := o.at.Sub(r.t0); o.ok && at >= d {
			return at, true
		}
	}
	return 0, false
}

// summary: the first failure and the first success after the last failure,
// relative to SIGTERM, and whether it ended working.
func (r *recorder) summary(name string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var first, last time.Time
	fails := 0
	for _, o := range r.obs[name] {
		if !o.ok {
			fails++
			if first.IsZero() {
				first = o.at
			}
			last = o.at
		}
	}
	seen := r.obs[name]
	end := len(seen) > 0 && seen[len(seen)-1].ok
	if fails == 0 {
		return fmt.Sprintf("no failed probe (%d probes)", len(seen))
	}
	return fmt.Sprintf("failing from %+.1fs to %+.1fs (%d failed probes), working at the end: %v", first.Sub(r.t0).Seconds(), last.Sub(r.t0).Seconds(), fails, end)
}

func get(c *http.Client, url string) bool {
	resp, err := c.Get(url)
	if err != nil {
		return false
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode == 200 && (strings.Contains(url, "/ready") || strings.Contains(string(b), "avail-ok"))
}

func status(c *http.Client, url string) int {
	resp, err := c.Get(url)
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func waitTrue(f func() bool, d time.Duration) bool {
	for deadline := stalltest.NewDeadline(d); !deadline.Passed(); time.Sleep(200 * time.Millisecond) {
		if f() {
			return true
		}
	}
	return false
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

// shareProbe records each change of the share's answer (status or error).
func shareProbe(c *http.Client, codes *[]string, mu *sync.Mutex, url *string) func() bool {
	t0 := time.Now()
	return func() bool {
		s := "refused"
		ok := false
		if resp, err := c.Get(*url); err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			s = strconv.Itoa(resp.StatusCode)
			ok = resp.StatusCode == 200 && strings.Contains(string(b), "avail-ok")
			if !ok {
				s += ":" + strings.TrimSpace(string(b[:min(len(b), 60)]))
			}
		}
		mu.Lock()
		if n := len(*codes); n == 0 || !strings.HasSuffix((*codes)[n-1], "="+s) {
			*codes = append(*codes, fmt.Sprintf("[%.0fs]=%s", time.Since(t0).Seconds(), s))
		}
		mu.Unlock()
		return ok
	}
}
