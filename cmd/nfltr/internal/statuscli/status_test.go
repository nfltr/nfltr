// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package statuscli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/diagnosecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// TestMain installs agentcliguard: no test picks up a real relay or key
// from the environment.
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }

// relay answers / with 200 and counts every other request.
func relay(t *testing.T) (*httptest.Server, *int) {
	other := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			*other++
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, other
}

// TestStatusConnectivityOnly: status reports the relay and its latency,
// points at nfltr services for what is online, and asks the relay for
// nothing else (the agent list moved to nfltr services: a hard cut, its
// --api-key flag is gone).
func TestStatusConnectivityOnly(t *testing.T) {
	srv, other := relay(t)
	var stdout, stderr bytes.Buffer
	if code := statusRunWithClient([]string{"--server", srv.URL, "--tls=false"}, srv.Client(), healthy, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d; stderr=%q", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"Server:  " + srv.URL, "online", "Latency:", "nfltr services"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout %q lacks %q", out, want)
		}
	}
	if strings.Contains(out, "Agents") || *other != 0 {
		t.Errorf("status listed agents (%d other requests): %q", *other, out)
	}
	stderr.Reset()
	if code := statusRunWithClient([]string{"--server", srv.URL, "--api-key", "k"}, srv.Client(), healthy, &stdout, &stderr); code != 1 {
		t.Errorf("--api-key: exit %d, want 1 (no such flag)", code)
	}
}

// TestStatusQuietSuppressesInfoLines: --quiet → only the summary line.
func TestStatusQuietSuppressesInfoLines(t *testing.T) {
	srv, _ := relay(t)
	var stdout, stderr bytes.Buffer
	if code := statusRunWithClient([]string{"--server", srv.URL, "--tls=false", "--quiet"}, srv.Client(), healthy, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d; stderr=%q", code, stderr.String())
	}
	if out := stdout.String(); !strings.HasPrefix(out, "online ") || strings.Count(out, "\n") != 1 {
		t.Errorf("--quiet printed %q, want one line: online <latency>", out)
	}
}

// TestStatusJSON: --json → the relay's health and this machine's identity:
// {"server":{...},"machine":null,"problems":[{problem, fix}]} for a machine
// with no certificate (identity was text only).
func TestStatusJSON(t *testing.T) {
	srv, _ := relay(t)
	var stdout, stderr bytes.Buffer
	if code := statusRunWithClient([]string{"--server", srv.URL, "--tls=false", "--json"}, srv.Client(), healthy, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d; stderr=%q", code, stderr.String())
	}
	var out struct {
		Server   map[string]any      `json:"server"`
		Machine  *map[string]any     `json:"machine"`
		Problems []map[string]string `json:"problems"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("--json output is not valid JSON: %v; got: %q", err, stdout.String())
	}
	if out.Server["healthy"] != true || out.Server["url"] != srv.URL {
		t.Errorf("--json server: %v", out.Server)
	}
	if out.Machine != nil || len(out.Problems) != 1 || !strings.Contains(out.Problems[0]["fix"], "nfltr login") {
		t.Errorf("--json identity: machine %v problems %v, want none and the enrol fix", out.Machine, out.Problems)
	}
}

// TestStatusServerDownExits2: server unreachable → exit 2 with stderr message.
func TestStatusServerDownExits2(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	addr := srv.URL
	srv.Close() // closed: the connection is refused

	var stdout, stderr bytes.Buffer
	code := statusRunWithClient([]string{"--server", addr, "--tls=false"}, &http.Client{}, healthy, &stdout, &stderr)
	if code != 2 || stderr.Len() == 0 {
		t.Fatalf("exit %d, stderr %q: want 2 with a message", code, stderr.String())
	}
	// The machine's state too, which needs no relay (with the
	// relay down status showed connectivity only).
	if out := stdout.String(); !strings.Contains(out, "machine    none") || !strings.Contains(out, "fix ") {
		t.Errorf("relay down: stdout %q lacks this machine's state and its fix", out)
	}
}

// TestStatusHonoursProxyURL: with a non-HTTP --server, status must query
// NFLTR_PROXY_URL rather than derive http://<host>:8080, which once reported
// "online" against an unrelated app on :8080.
func TestStatusHonoursProxyURL(t *testing.T) {
	srv, _ := relay(t)
	t.Setenv("NFLTR_PROXY_URL", srv.URL+"/")
	var stdout, stderr bytes.Buffer
	code := statusRunWithClient([]string{"--server", "127.0.0.1:1", "--tls=false"}, srv.Client(), healthy, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), srv.URL) {
		t.Fatalf("status ignored NFLTR_PROXY_URL: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

// TestStatusWithoutProxyURLUsesTheServerPort: without NFLTR_PROXY_URL the
// HTTP check goes to --server's own port, which serves HTTP and gRPC.
func TestStatusWithoutProxyURLUsesTheServerPort(t *testing.T) {
	//serial: sets NFLTR_PROXY_URL (t.Setenv)
	t.Setenv("NFLTR_PROXY_URL", "")
	var stdout, stderr bytes.Buffer
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("dial %s", r.URL.Host)
	})
	code := statusRunWithClient([]string{"--server", "127.0.0.1:9090", "--tls=false"}, &http.Client{Transport: rt}, healthy, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "http://127.0.0.1:9090/") {
		t.Fatalf("want exit 2 naming http://127.0.0.1:9090/, got code=%d stderr=%q", code, stderr.String())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// healthy is the relay's gRPC health check answering SERVING.
func healthy(string, bool) error { return nil }

// Another HTTPS server given as --server is not online: its HTTP page
// answers, but not the relay's gRPC health check, and status says so in
// one sentence naming the configured relay (it once said online).
func TestStatusTellsTheHTTPSPortFromTheGRPCPort(t *testing.T) {
	srv, _ := relay(t)
	t.Setenv("NFLTR_PROXY_URL", srv.URL)
	t.Setenv("NFLTR_SERVER", "127.0.0.1:7")
	notGRPC := func(string, bool) error { return fmt.Errorf("%w (404)", diagnosecli.ErrNotRelayGRPC) }
	var stdout, stderr bytes.Buffer
	code := statusRunWithClient([]string{"--server", "127.0.0.1:9", "--tls=false"}, srv.Client(), notGRPC, &stdout, &stderr)
	want := "error: 127.0.0.1:9 answers, but not as a relay (its gRPC health check is not served there): the configured relay is 127.0.0.1:7 (nfltr status --server 127.0.0.1:7)\n"
	if code != 3 || stderr.String() != want || strings.Contains(stdout.String(), "online") {
		t.Fatalf("code=%d stdout=%q stderr=%q, want 3 and %q", code, stdout.String(), stderr.String(), want)
	}

	t.Setenv("NFLTR_SERVER", "")
	stderr.Reset()
	statusRunWithClient([]string{"--server", "127.0.0.1:9", "--tls=false"}, srv.Client(), notGRPC, &stdout, &stderr)
	if !strings.Contains(stderr.String(), "give --server the relay's address (host:port, the one port nfltr-relay serve prints)") {
		t.Errorf("no configured relay: stderr %q", stderr.String())
	}

	refused := func(string, bool) error { return errors.New("connection refused") }
	stderr.Reset()
	if code := statusRunWithClient([]string{"--server", "127.0.0.1:9", "--tls=false"}, srv.Client(), refused, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "the relay's gRPC at 127.0.0.1:9 does not answer: connection refused") {
		t.Errorf("refused: code=%d stderr %q", code, stderr.String())
	}
}

// A machine the relay revoked is told so, not "valid" from the local file:
// exit 4 and the fix.
func TestStatusSaysTheRelayRefusesTheMachine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/my/agents" {
			http.Error(w, "unknown machine certificate", http.StatusUnauthorized)
		}
	}))
	t.Cleanup(srv.Close)
	machinetest.Enrolled(t, machinecert.RelayHost(srv.URL))
	var stdout, stderr bytes.Buffer
	if code := statusRunWithClient([]string{"--server", srv.URL, "--tls=false"}, srv.Client(), healthy, &stdout, &stderr); code != 4 || !strings.Contains(stderr.String(), "no longer accepts this machine's certificate") {
		t.Fatalf("exit %d; stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
}

// TestJourney/revoked went red once in make ci: nfltr status on a machine
// just revoked said online, with no word on why. When the relay's answer
// on the certificate is not read (the connection drops) or is neither 200
// nor 401, status fails closed: never online without
// a completed check, exit 2, the reason and the re-run named.
func TestStatusFailsClosedWhenTheCertificateCheckIsNotDone(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(w http.ResponseWriter)
		reason string
	}{
		{"dropped", func(w http.ResponseWriter) {
			if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
				_ = c.Close()
			}
		}, "was not read"},
		{"500", func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) }, "HTTP 500"},
		{"404", func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }, "HTTP 404"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/my/agents" {
					tc.answer(w)
				}
			}))
			t.Cleanup(srv.Close)
			machinetest.Enrolled(t, machinecert.RelayHost(srv.URL))
			for _, args := range [][]string{nil, {"--quiet"}, {"--json"}} {
				var stdout, stderr bytes.Buffer
				code := statusRunWithClient(append([]string{"--server", srv.URL, "--tls=false"}, args...), srv.Client(), healthy, &stdout, &stderr)
				if code != 2 || strings.Contains(stdout.String(), "online") || strings.Contains(stdout.String(), `"healthy": true`) ||
					!strings.Contains(stderr.String(), "error: unknown: ") || !strings.Contains(stderr.String(), tc.reason) || !strings.HasSuffix(stderr.String(), "run nfltr status again\n") {
					t.Fatalf("%v: exit %d; stderr=%q stdout=%q", args, code, stderr.String(), stdout.String())
				}
			}
		})
	}
}

// On the machine of an organisation's root nfltr status reminds of the
// recovery keys until the owner said they are safe, online and not; it is
// no problem of the machine, so the exit status and the relay's word on the
// certificate stay as they were. --quiet and --json say nothing of it.
func TestStatusRemindsOfTheRecoveryKeys(t *testing.T) {
	//serial: sets NFLTR_CONFIG (t.Setenv)
	cfg := filepath.Join(t.TempDir(), "nfltr.json")
	t.Setenv("NFLTR_CONFIG", cfg)
	dir := filepath.Join(filepath.Dir(cfg), "org")
	orgclitest.WriteOrg(t, dir, "all")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(srv.Close)
	says := func(want bool, args ...string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := statusRunWithClient(append([]string{"--server", srv.URL, "--tls=false"}, args...), srv.Client(), healthy, &stdout, &stderr)
		if got := strings.Contains(stdout.String(), "Reminder: your organisation's two recovery keys"); code != 0 || got != want {
			t.Fatalf("%q: exit %d, reminds %v, want %v\n%s%s", args, code, got, want, stdout.String(), stderr.String())
		}
	}
	says(false) // no root here
	if err := os.WriteFile(filepath.Join(dir, "root-org.key"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	says(true)
	says(false, "--quiet")
	says(false, "--json")
	if err := os.WriteFile(filepath.Join(dir, orgissuer.RecoverySafeFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	says(false)
}
