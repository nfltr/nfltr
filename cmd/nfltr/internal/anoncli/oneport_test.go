// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// TestOnePortSend: `nfltr send` and `nfltr receive` given only a relay's
// HTTPS host:port move a file through it. The share's agent link (gRPC)
// goes to that same port, so the relay must serve it there next to HTTPS.
func TestOnePortSend(t *testing.T) {
	t.Parallel()
	t.Run("share relay", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		nfltrtestbin.SelfSigned(t, dir)
		machines := filepath.Join(dir, "machines")
		if err := os.WriteFile(machines, nil, 0o600); err != nil { // empty: no machine
			t.Fatal(err)
		}
		port, socket := heldPort(t)
		// The hosted share relay's environment with loopback ports, a
		// local certificate, nf1 hosts as the share's address names the
		// relay (host:port), anonymous nf1 agents on, and TCP sessions
		// (the receiver's nf1 data connection is a /connect upgrade): the
		// agent link rides the HTTPS port, the relay's only one.
		env := []string{
			"ENV=standalone", "MY_POD_NAME=share-relay", "MY_POD_IP=127.0.0.1", "LOGGING_LEVEL=info",
			"PROXY_PORT=" + port, "LISTEN_ADDRESS=127.0.0.1",
			"INTERNAL_ADDRESS=127.0.0.1", "INTERNAL_PORT=0", "METRICS_PORT=0", "CACHE_TYPE=inmemory",
			"SECURITY_SQL_ENABLED=false", "SECURITY_SESSION_ENABLED=false", "SECURITY_GOOGLE_ENABLED=false",
			"SECURITY_MACHINES_FILE=" + machines, "NF1_ENABLED=true", "NF1_HOSTS=127.0.0.1:" + port,
			"ANON_SHARE_ENABLED=true", "NF1_ANON_ENABLED=true", "NF1_WEBSOCKET=true", "TCP_ENABLED=true",
			"TLS_ENABLED=true", "TLS_ACME=false", "TLS_AUTO=false",
			"TLS_CERT_FILE=" + filepath.Join(dir, "tls", "cert.pem"), "TLS_KEY_FILE=" + filepath.Join(dir, "tls", "key.pem"),
			nfltrtestbin.PortsFileEnv + "=" + filepath.Join(dir, "ports.json"),
		}
		logs := &procLogs{}
		start(t, logs, "relay", env, socket, nfltrtestbin.Relay(t), "serve", "--from-env")
		pin := nfltrtestbin.CertPin(t, dir)
		waitHTTPS(t, logs, port, pin)
		sendReceive(t, logs, "127.0.0.1:"+port, pin)
	})
	t.Run("self-hosted relay", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "relay")
		logs := &procLogs{}
		env := []string{"ANON_SHARE_ENABLED=true", "NF1_ANON_ENABLED=true", "NF1_WEBSOCKET=true"}
		// A share's nf1 address names the relay as host:port, and the
		// relay serves nf1 hosts (its certificate's names at the HTTPS
		// port) only for a port it knows before it binds: not 0.
		port, socket := heldPort(t)
		start(t, logs, "relay", env, socket, nfltrtestbin.Relay(t), "serve", "--data-dir", dir, "--listen", "127.0.0.1", "--http-port", port)
		httpPort := nfltrtestbin.RelayPort(t, dir)
		sendReceive(t, logs, "127.0.0.1:"+strconv.Itoa(httpPort), nfltrtestbin.CertPin(t, dir))
	})
}

// sendReceive sends a random file, and two whose names a disk may take for
// one, with `nfltr send --relay relay`, receives them with the code it
// printed, and compares the files' SHA-256.
func sendReceive(t *testing.T, logs *procLogs, relay, pin string) {
	t.Helper()
	work := t.TempDir()
	src, dst := filepath.Join(work, "payload.bin"), filepath.Join(work, "out")
	body := make([]byte, 256<<10)
	_, _ = rand.Read(body)
	if err := os.WriteFile(src, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	paths, second := twoOfOneName(t)
	env := func() []string {
		home := t.TempDir()
		return []string{"HOME=" + home, "NFLTR_CONFIG=" + filepath.Join(home, "config"), "NFLTR_TEST_FAKE_ENCLAVE=1", relaytrust.PinEnv + "=" + pin}
	}
	bin := nfltrtestbin.Build(t)
	send := start(t, logs, "send", env(), nil, bin, "send", "--relay", relay, src, paths[0], paths[1])
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	code := ""
	for code == "" {
		select {
		case <-send.done:
			t.Fatalf("nfltr send exited with no code: %v\n%s", send.err, logs)
		default:
		}
		if ctx.Err() != nil {
			t.Fatalf("nfltr send printed no code\n%s", logs)
		}
		if m := regexp.MustCompile(`(?m)^Code: (\d*99-\S+)`).FindStringSubmatch(logs.of("send")); m != nil {
			code = m[1]
		}
		time.Sleep(50 * time.Millisecond) //realclock: real relay and nfltr processes
	}
	recv := start(t, logs, "receive", env(), nil, bin, "receive", "--yes", "--relay", relay, "--to", dst, code)
	recvErr, sendErr := recv.wait(ctx), send.wait(ctx)
	if recvErr != nil || sendErr != nil {
		t.Fatalf("receive: %v; send: %v\n%s", recvErr, sendErr, logs)
	}
	got, err := os.ReadFile(filepath.Join(dst, "payload.bin"))
	if want := sha256.Sum256(body); err != nil || len(got) == 0 || sha256.Sum256(got) != want {
		t.Fatalf("received %d bytes (%v), want SHA-256 %s\n%s", len(got), err, hex.EncodeToString(want[:]), logs)
	}
	for i, n := range []string{"Photo.jpg", second} {
		if b, err := os.ReadFile(filepath.Join(dst, n)); err != nil || string(b) != string(rune('0'+i)) {
			t.Fatalf("%s: %q, %v\n%s", n, b, err, logs)
		}
	}
}

// procLogs holds every process's combined output, printed on failure.
type procLogs struct {
	mu    sync.Mutex
	names []string
	bufs  map[string]*bytes.Buffer
}

type logWriter struct {
	l *procLogs
	b *bytes.Buffer
}

func (w logWriter) Write(p []byte) (int, error) {
	w.l.mu.Lock()
	defer w.l.mu.Unlock()
	return w.b.Write(p)
}

func (l *procLogs) writer(name string) logWriter {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.bufs == nil {
		l.bufs = map[string]*bytes.Buffer{}
	}
	l.names, l.bufs[name] = append(l.names, name), new(bytes.Buffer)
	return logWriter{l, l.bufs[name]}
}

func (l *procLogs) of(name string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bufs[name].String()
}

// String is the last 40 lines of each process's output.
func (l *procLogs) String() string {
	var sb strings.Builder
	for _, n := range l.names {
		lines := strings.Split(strings.TrimRight(l.of(n), "\n"), "\n")
		sb.WriteString("--- " + n + " ---\n" + strings.Join(lines[max(0, len(lines)-40):], "\n") + "\n")
	}
	return sb.String()
}

// start runs bin with args and extra env, logging into logs as name, and
// kills it when the test ends.
func start(t *testing.T, logs *procLogs, name string, env []string, socket *os.File, bin string, args ...string) *proc {
	t.Helper()
	cmd := exec.Command(bin, args...) // #nosec G204 -- nfltrtestbin's binaries and the test's own flags // nosemgrep: dangerous-exec-command -- same reason
	cmd.Env = append(os.Environ(), env...)
	if socket != nil {
		// sd_listen_fds: fd 3, and LISTEN_PID the relay's own pid, which
		// sh's exec keeps.
		cmd = exec.Command("/bin/sh", append([]string{"-c", `LISTEN_PID=$$ exec "$0" "$@"`, bin}, args...)...) // #nosec G204 -- fixed script; bin is nfltrtestbin's
		cmd.Env = append(os.Environ(), append(env, "LISTEN_FDS=1")...)
		cmd.ExtraFiles = []*os.File{socket}
	}
	w := logs.writer(name)
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &proc{done: make(chan struct{})}
	go func() { p.err = cmd.Wait(); close(p.done) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-p.done })
	return p
}

// proc is a started process: done closes when it exits with err.
type proc struct {
	done chan struct{}
	err  error
}

// wait is the process's exit error, or ctx's when ctx ends first.
func (p *proc) wait(ctx context.Context) error {
	select {
	case <-p.done:
		return p.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// waitHTTPS waits until the relay answers any HTTPS request on port: a
// relay accepts TCP connections before it serves.
func waitHTTPS(t *testing.T, logs *procLogs, port, pin string) {
	t.Helper()
	c := &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: relaytrust.WithPin(nil, pin)}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1:"+port+"/healthz", nil)
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			return
		}
		if ctx.Err() != nil {
			t.Fatalf("relay not serving on %s: %v\n%s", port, err, logs)
		}
		time.Sleep(50 * time.Millisecond) //realclock: real relay and nfltr processes
	}
}

// heldPort is a loopback port the test holds listening for the whole
// test, as a socket unit holds a relay's port: the relay takes it by
// sd_listen_fds (start with the file), so no other process can take the
// port between choosing it and the relay binding it, and the relay knows
// its port before it serves (its nf1 hosts name it).
func heldPort(t *testing.T) (string, *os.File) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close(); _ = ln.Close() })
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), f
}
