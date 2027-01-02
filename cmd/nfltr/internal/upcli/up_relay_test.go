// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal/orchlocaltest"
	"github.com/nfltr/nfltr/internal/platform/leakcheck"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// TestUpThroughLocalRelay runs `nfltr up` services against the embedded
// relay (`nfltr-relay serve --from-env`, the production relay code): two http
// services from one config in one process (a tcp service is under agent:,
// TestUpAgentThroughLocalRelay). Each http share URL reaches its own
// backend (the protected one only with its credentials), and stopping
// leaves no goroutine behind.
func TestUpThroughLocalRelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the local relay subprocess cleanup needs Unix")
	}
	relay, _ := startTestRelay(t)
	t.Setenv("API_PASS", "pw-"+strconv.Itoa(os.Getpid()))
	common := Common{Server: orchlocal.ServerAddr(relay.Config), HTTPAddr: orchlocal.ProxyURL(relay.Config)}

	backend := func(tag string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, tag+":"+r.URL.Path)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}

	t.Run("serves", func(t *testing.T) {
		svcs := mustLoad(t, common, fmt.Sprintf(`services:
  web: { http: %q, mode: inspectable }
  api: { http: %q, mode: inspectable, share_auth: "alice:${API_PASS}" }
`, backend("A"), backend("B")))
		rows, stop := startUp(t, svcs)

		client := shareClient(relay.ProxyPort)
		if got := get(t, client, rows["web"].Access+"hello", ""); got != "200 A:/hello" {
			t.Errorf("web share: %s", got)
		}
		if got := get(t, client, rows["api"].Access+"x", ""); !strings.HasPrefix(got, "401") {
			t.Errorf("api share without credentials: %s, want 401", got)
		}
		if got := get(t, client, rows["api"].Access+"x", os.Getenv("API_PASS")); got != "200 B:/x" {
			t.Errorf("api share with credentials: %s", got)
		}
		if rows["api"].Note == "" {
			t.Errorf("summary rows: %+v", rows)
		}

		client.CloseIdleConnections()
		stop()
	})

	t.Run("startup is all or nothing", func(t *testing.T) {
		svcs := mustLoad(t, common, fmt.Sprintf(`services:
  web: { http: %q, mode: inspectable }
  bad: { http: %q, mode: inspectable }
`, backend("A"), backend("B")))
		svcs[1].HTTP.TLSCert, svcs[1].HTTP.TLSKey = "/nonexistent/cert.pem", "/nonexistent/key.pem" // a startup failure Load cannot see
		err := runWithin(t, context.Background(), svcs, 30*time.Second)
		if err == nil || !strings.Contains(err.Error(), `service "bad" did not start`) {
			t.Fatalf("got %v, want bad's startup failure", err)
		}
	})

	t.Run("a later failure leaves the others running", func(t *testing.T) {
		svcs := mustLoad(t, common, fmt.Sprintf(`services:
  web:   { http: %q, mode: inspectable }
  brief: { http: %q, mode: inspectable, duration: 1 }
`, backend("A"), backend("B")))
		rows, stop := startUp(t, svcs)
		time.Sleep(1500 * time.Millisecond) // brief's duration has passed
		client := shareClient(relay.ProxyPort)
		if got := get(t, client, rows["web"].Access+"still", ""); got != "200 A:/still" {
			t.Errorf("web after brief ended: %s", got)
		}
		client.CloseIdleConnections()
		stop()
	})
	leakcheck.Check(t)
}

func mustLoad(t *testing.T, common Common, body string) []Service {
	t.Helper()
	f, err := Load(writeConfig(t, 0o600, body), common)
	if err != nil {
		t.Fatal(err)
	}
	return f.Services
}

// startUp runs svcs and returns the summary rows by service, and a stop
// that cancels them and requires Run to return nil promptly.
func startUp(t *testing.T, svcs []Service) (map[string]Status, func()) {
	t.Helper()
	return startRun(t, len(svcs), func(ctx context.Context, out io.Writer) error {
		return Run(ctx, &File{Services: svcs}, out, RunOptions{})
	})
}

// startRun is startUp for any runner whose summary has rows rows.
func startRun(t *testing.T, rows int, run func(context.Context, io.Writer) error) (map[string]Status, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	out := &lockedBuffer{}
	runErr := make(chan error, 1)
	go func() { runErr <- run(ctx, out) }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-runErr:
			if err != nil {
				t.Errorf("Run after cancel: %v", err)
			}
		case <-stalltest.After(15 * time.Second):
			t.Fatal("services did not stop within 15s")
		}
	}
	t.Cleanup(stop)
	deadline := time.Now().Add(45 * time.Second)
	for {
		if got := parseSummary(out.String()); len(got) == rows {
			return got, stop
		}
		select {
		case err := <-runErr:
			t.Fatalf("Run ended before the summary: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("no summary within 45s; got %q", out.String())
		}
	}
}

func runWithin(t *testing.T, ctx context.Context, svcs []Service, d time.Duration) error {
	t.Helper()
	runErr := make(chan error, 1)
	go func() { runErr <- Run(ctx, &File{Services: svcs}, io.Discard, RunOptions{}) }()
	select {
	case err := <-runErr:
		return err
	case <-stalltest.After(d):
		t.Fatalf("Run did not return within %s", d)
		return nil
	}
}

// parseSummary reads the summary table: SERVICE TYPE AGENT ACCESS NOTE.
func parseSummary(s string) map[string]Status {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "SERVICE") {
		return nil
	}
	rows := map[string]Status{}
	for _, l := range lines[1:] {
		if l == "" {
			break // the table ends; the "From another computer" lines follow (reach.go)
		}
		f := strings.Fields(l)
		if len(f) < 4 {
			return nil
		}
		rows[f[0]] = Status{Service: f[0], Type: f[1], AgentID: f[2], Access: strings.Join(f[3:len(f)-countNote(f)], " "), Note: strings.Join(f[len(f)-countNote(f):], " ")}
	}
	return rows
}

// countNote: the tcp access is a command of several words; a note starts
// after the access. Access never holds these words, notes start with one
// (cliutil.E2EEStatus, "protected:", "no share URL").
func countNote(f []string) int {
	for i := 3; i < len(f); i++ {
		if f[i] == "protected:" || f[i] == "no" || f[i] == "the" || f[i] == "end" {
			return len(f) - i
		}
	}
	return 0
}

func shareClient(proxyPort int) *http.Client {
	proxyAddr := "127.0.0.1:" + strconv.Itoa(proxyPort)
	return &http.Client{Timeout: 4 * time.Minute, Transport: &http.Transport{
		TLSClientConfig: relaytrust.WithPin(nil, os.Getenv(relaytrust.PinEnv)),
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, proxyAddr)
		},
	}}
}

func get(t *testing.T, client *http.Client, url, password string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if password != "" {
		req.SetBasicAuth("alice", password)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close() //nolint:errcheck
	body, _ := io.ReadAll(resp.Body)
	return fmt.Sprintf("%d %s", resp.StatusCode, body)
}

func echoServer(t *testing.T) int {
	t.Helper()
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
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }() //nolint:errcheck
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// echoThrough dials the tcp-connect listener (retrying while it starts) and
// returns the echo of msg.
func echoThrough(port int, msg string) (string, error) {
	deadline := time.Now().Add(30 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
		if err != nil {
			lastErr = err
			time.Sleep(100 * time.Millisecond)
			continue
		}
		_ = stalltest.SetDeadline(c, 10*time.Second)
		_, _ = io.WriteString(c, msg+"\n")
		line, err := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if err == nil {
			return strings.TrimSuffix(line, "\n"), nil
		}
		lastErr = err
		time.Sleep(200 * time.Millisecond)
	}
	return "", lastErr
}

// boundPort is the port of the listening event a process writes to out
// (--log-format json, a listen port 0: the kernel's pick, which no other
// process can take first, unlike a probed free port).
func boundPort(t *testing.T, out *lockedBuffer) int {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		for line := range strings.Lines(out.String()) {
			var ev connectcli.Event
			if json.Unmarshal([]byte(line), &ev) != nil || ev.Event != "listening" {
				continue
			}
			_, port, _ := net.SplitHostPort(ev.Listen)
			if n, _ := strconv.Atoi(port); n > 0 {
				return n
			}
			t.Fatalf("listening on %q, want a bound port", ev.Listen)
		}
	}
	t.Fatalf("no listening event within 30 s:\n%s", out.String())
	return 0
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// startTestRelay runs the local relay on kernel-chosen loopback ports and
// makes its machine "up" this test's (NFLTR_CONFIG, the relay pin, also for
// the nfltr children it starts); it returns the relay and the nfltr binary.
// extra is more of the relay's environment, as KEY=VALUE.
func startTestRelay(t *testing.T, extra ...string) (*orchlocaltest.Relay, string) {
	t.Helper()
	bin := nfltrtestbin.Build(t)
	relay := orchlocaltest.Start(t, orchlocal.Config{}, extra...)
	t.Setenv("NFLTR_CONFIG", relay.Machine(t, "up"))
	t.Setenv(relaytrust.PinEnv, relay.Pin)
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	return relay, bin
}
