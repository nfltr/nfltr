// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/relaytrust/relaytrusttest"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// upperService reads to EOF, then answers the upper-cased bytes and their
// count (half close in, reply after it). allow:wrapper
func upperService(t *testing.T) *service {
	return serve(t, func(c net.Conn) {
		b, _ := io.ReadAll(c)
		_, _ = c.Write([]byte(strings.ToUpper(string(b)) + ":" + strconv.Itoa(len(b))))
	})
}

// TestE2EE: a tcp service with e2ee: true is in organisation mode, TLS
// the agent ends with its machine's certificate; on an enrolled machine
// dial and a mapping are end to end encrypted by default and check that
// the agent is the organisation's machine its name says (never the
// relay's word). An enrolled client the service does not allow gets exit
// 10 (e2ee_client_refused), a service not in organisation mode exit 7
// naming --plain, which reaches it on purpose (dial --plain, plain: true);
// a plain open of an E2EE service is refused (exit 4). Status, metrics and
// events say which sessions are end to end encrypted.
func TestE2EE(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	c := r.enrolled(t)
	up := upperService(t)
	late := make(chan int64, 4)
	banner := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("banner"))
		_ = c.(*net.TCPConn).CloseWrite()
		n, _ := io.Copy(io.Discard, c)
		late <- n
	})
	agentStatus, agentBase := statusSock(t)
	agent := r.startE2EEAgent(t, "home", map[string]string{
		"vault":  fmt.Sprintf("{ tcp: %d, e2ee: true }", up.port()),
		"banner": fmt.Sprintf("{ tcp: %d, e2ee: true }", banner.port()),
		"plain":  fmt.Sprintf("{ tcp: %d, e2ee: false }", up.port()),
		"dflt":   fmt.Sprintf("{ tcp: %d }", up.port()),
	}, fmt.Sprintf("status: %q\n", agentStatus))

	t.Run("organisation session", func(t *testing.T) {
		out, p := c.dialRun(t, "hello", 0, "", "home/vault")
		if out != "HELLO:5" {
			t.Fatalf("stdout %q, want HELLO:5 (the answer after our half close)", out)
		}
		if open := p.events("open"); len(open) != 1 || open[0].E2EE == nil || !*open[0].E2EE {
			t.Fatalf("open events %+v: want e2ee true", open)
		}
	})
	t.Run("organisation remote half close", func(t *testing.T) {
		cmd := c.dial("home/banner")
		stdin, _ := cmd.StdinPipe()
		stdout, _ := cmd.StdoutPipe()
		p := startProc(t, "dial", cmd)
		if got, err := io.ReadAll(stdout); err != nil || string(got) != "banner" {
			t.Fatalf("stdout %q %v", got, err)
		}
		_, _ = stdin.Write([]byte("late"))
		_ = stdin.Close()
		if code := p.exitCode(t, 30*time.Second); code != 0 {
			t.Fatalf("exit %d", code)
		}
		if n := <-late; n != 4 {
			t.Fatalf("the remote read %d bytes after its half close, want 4", n)
		}
	})
	t.Run("exit 4 plain open of an e2ee service", func(t *testing.T) {
		r.dialRun(t, "x", 4, "refused", "home/vault")
		c.dialRun(t, "x", 4, "refused", "home/vault", "--plain")
	})
	t.Run("exit 10 a client the service does not allow", func(t *testing.T) {
		r.as(t, "eve", "ci").dialRun(t, "x", 10, "e2ee_client_refused", "home/vault")
	})
	t.Run("exit 7 a service not in organisation mode names --plain", func(t *testing.T) {
		for _, svc := range []string{"home/plain", "home/dflt"} { // dflt: the relay's default here, off
			if _, p := c.dialRun(t, "x", 7, "e2ee_pin_mismatch", svc); !strings.Contains(p.events("error")[0].Message, "--plain") {
				t.Fatalf("%s: %+v, want --plain named", svc, p.events("error"))
			}
		}
	})
	t.Run("plain service, --plain or not enrolled", func(t *testing.T) {
		if out, _ := c.dialRun(t, "abc", 0, "", "home/plain", "--plain"); out != "ABC:3" {
			t.Fatalf("stdout %q", out)
		}
		if out, _ := r.dialRun(t, "abc", 0, "", "home/plain"); out != "ABC:3" {
			t.Fatalf("stdout %q", out)
		}
	})

	t.Run("organisation mapping, plain: true, status and metrics", func(t *testing.T) {
		statusSpec, base := statusSock(t)
		client := c.startClient(t, fmt.Sprintf(`connect:
  vault: { target: home/vault, listen: "127.0.0.1:0" }
  plain: { target: home/plain, listen: "127.0.0.1:0", plain: true }
status: "%s"
`, statusSpec))
		port, plainPort := client.boundPort(t, "vault"), client.boundPort(t, "plain")
		for p, want := range map[int]string{port: "MAP:3", plainPort: "MAP:3"} {
			conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(p))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = conn.Write([]byte("map"))
			_ = conn.(*net.TCPConn).CloseWrite()
			_ = stalltest.SetReadDeadline(conn, 15*time.Second)
			got, err := io.ReadAll(conn)
			_ = conn.Close()
			if err != nil || string(got) != want {
				t.Fatalf("through the mapping on %d: %q %v", p, got, err)
			}
		}
		var doc struct {
			Mappings []struct {
				Name string
				E2EE bool `json:"e2ee"`
			} `json:"mappings"`
		}
		getJSON(t, base+"/status", &doc)
		got := map[string]bool{}
		for _, m := range doc.Mappings {
			got[m.Name] = m.E2EE
		}
		if len(got) != 2 || !got["vault"] || got["plain"] {
			t.Fatalf("status %+v: want vault e2ee, plain not", doc)
		}
		if m := getText(t, base+"/metrics"); !strings.Contains(m, `nfltr_connect_sessions_opened_total{e2ee="true",mapping="vault"} 1`) {
			t.Fatalf("/metrics lacks the e2ee session:\n%s", m)
		}
		// both sessions' open events: plain's may land after its bytes did
		client.waitFor(t, 15*time.Second, func(out string) bool {
			return strings.Count(out, `"event":"open"`) >= 2
		})
		e2ee := map[string]bool{}
		for _, o := range client.events("open") {
			e2ee[o.Mapping] = *o.E2EE
		}
		if len(e2ee) != 2 || !e2ee["vault"] || e2ee["plain"] {
			t.Fatalf("open events %+v", client.events("open"))
		}
	})

	t.Run("agent status states each service's mode", func(t *testing.T) {
		var doc struct {
			Services []struct {
				Name string
				E2EE map[string]bool `json:"e2ee"`
			} `json:"services"`
		}
		getJSON(t, agentBase+"/status", &doc)
		want := map[string]bool{"vault": true, "banner": true, "plain": false, "dflt": false}
		if len(doc.Services) != 1 || fmt.Sprint(doc.Services[0].E2EE) != fmt.Sprint(want) {
			t.Fatalf("agent status %+v, want e2ee %v", doc, want)
		}
		_ = agent
	})
}

// TestE2EEPolicy: the relay operator's tcp.e2ee_policy. require: an agent
// declaring a plain service, and a plain mapping, are refused at startup
// with the reason; an unset service the relay makes end to end encrypted
// is refused at the agent unless in organisation mode (e2ee: true).
// forbid: the reverse. tcp.e2ee_default=true (the hosted relay's) makes an
// unset service end to end encrypted under allow. Nothing is downgraded.
func TestE2EEPolicy(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	up := upperService(t)
	refusedAtStartup := func(t *testing.T, p *proc, why string) {
		t.Helper()
		if code := p.exitCode(t, 60*time.Second); code == 0 || !strings.Contains(p.output(), why) {
			t.Fatalf("exit %d, want a refusal saying %q:\n%s", code, why, tail(p.output(), 20))
		}
	}
	mapping := func(r *relay, body string) *proc { // r: the client's machine
		cfg := writeFile(t, t.TempDir(), "client.yaml", body)
		return startProc(t, "client", r.nfltr("up", "-c", cfg, "--http-addr", "https://"+r.httpAddr()))
	}

	t.Run("require", func(t *testing.T) {
		r := startRelay(t, "TCP_E2EE_POLICY=require")
		refusedAtStartup(t, r.runAgent(t, "bad", map[string]string{"db": fmt.Sprintf("{ tcp: %d, e2ee: false }", up.port())}, ""), "requires end-to-end encryption")
		refusedAtStartup(t, r.runAgent(t, "unset", map[string]string{"db": fmt.Sprintf("{ tcp: %d }", up.port())}, ""), "not in organisation mode")
		r.startE2EEAgent(t, "home", map[string]string{"db": fmt.Sprintf("{ tcp: %d, e2ee: true }", up.port())}, "")
		r.dialRun(t, "x", 4, "refused", "home/db")
		if out, _ := r.enrolled(t).dialRun(t, "x", 0, "", "home/db"); out != "X:1" {
			t.Fatalf("organisation mode: %q", out)
		}
		refusedAtStartup(t, mapping(r, "connect:\n  db: { target: home/db, listen: \"127.0.0.1:0\" }\n"), "requires end-to-end encrypted")
	})
	t.Run("forbid", func(t *testing.T) {
		r := startRelay(t, "TCP_E2EE_POLICY=forbid")
		refusedAtStartup(t, r.runAgent(t, "bad", map[string]string{"db": fmt.Sprintf("{ tcp: %d, e2ee: true }", up.port())}, ""), "forbids end-to-end encryption")
		r.startAgent(t, "home", map[string]int{"db": up.port()})
		if out, _ := r.dialRun(t, "x", 0, "", "home/db"); out != "X:1" {
			t.Fatalf("plain: %q", out)
		}
		c := r.enrolled(t)
		c.dialRun(t, "x", 7, "e2ee_pin_mismatch", "home/db")
		refusedAtStartup(t, mapping(c, "connect:\n  db: { target: home/db, listen: \"127.0.0.1:0\" }\n"), "forbids end-to-end encrypted")
	})
	t.Run("default on", func(t *testing.T) {
		r := startRelay(t, "TCP_E2EE_DEFAULT=true")
		refusedAtStartup(t, r.runAgent(t, "unset", map[string]string{"db": fmt.Sprintf("{ tcp: %d }", up.port())}, ""), "not in organisation mode")
		r.startE2EEAgent(t, "home", map[string]string{
			"db":    fmt.Sprintf("{ tcp: %d, e2ee: true }", up.port()),
			"plain": fmt.Sprintf("{ tcp: %d, e2ee: false }", up.port()),
		}, "")
		r.dialRun(t, "x", 4, "refused", "home/db")
		if out, _ := r.enrolled(t).dialRun(t, "x", 0, "", "home/db"); out != "X:1" {
			t.Fatalf("organisation mode: %q", out)
		}
		if out, _ := r.dialRun(t, "y", 0, "", "home/plain"); out != "Y:1" {
			t.Fatalf("explicitly plain: %q", out)
		}
	})
}

// TestE2EEHostileRelay: a relay that answers the open but swaps the
// agent for another machine of the organisation (a TLS man in the middle
// with eve's real certificate), or drops the encryption and speaks plain
// bytes, is detected by an organisation session: exit 7, nothing
// delivered. The relay here is a stand-in that holds every key a real
// relay holds (its own certificate, the client's API key) and more.
func TestE2EEHostileRelay(t *testing.T) {
	t.Parallel()       // its own relay, agents and ports
	r := startRelay(t) // the client's binary and key; the relay it talks to is the stand-in
	c := r.enrolled(t)
	set := relaytrusttest.New(t)
	relayCert := set.Kinds[2].Cert
	r.machine(t, "eve", "web")
	eve, err := orgmachine.Open(orgmachine.Dir(filepath.Join(r.org.base, "eve")))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if standInNames(w, req, `[{"agent_id":"m-home-swap","services":[{"name":"swap"}]},{"agent_id":"m-home-strip","services":[{"name":"strip"}]}]`) { // online: a machine with no agent is waited for almost all the open timeout
			return
		}
		nc, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer nc.Close() //nolint:errcheck
		m, err := dataplane.Accept(req.Context(), nc, 4<<20, "allow")
		if err != nil {
			return
		}
		_ = m.Serve(func(open *pb.TCPData, s *dataplane.Session) {
			defer s.Close() //nolint:errcheck
			_ = s.Accept()  // "open"
			var c net.Conn = s
			if open.GetTargetAddr() == "swap" {
				tc := tls.Server(s, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return eve.Certificate() }})
				if tc.Handshake() != nil {
					return
				}
				c = tc
			}
			_, _ = io.Copy(c, c)
		})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{relayCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	for _, target := range []string{"swap", "strip"} {
		t.Run(target, func(t *testing.T) {
			cmd := c.nfltr("pipe", "--server", srv.Listener.Addr().String(), "--cert-sha256", relaytrust.Fingerprint(relayCert.Leaf.Raw), "home/"+target)
			cmd.Stdin = strings.NewReader("secret")
			var stdout strings.Builder
			cmd.Stdout = &stdout
			p := startProc(t, "dial", cmd)
			if code := p.exitCode(t, 30*time.Second); code != 7 || stdout.Len() != 0 {
				t.Fatalf("exit %d, stdout %q; want 7 and nothing\n%s", code, stdout.String(), p.output())
			}
			if errs := p.events("error"); len(errs) != 1 || errs[0].Code != "e2ee_pin_mismatch" {
				t.Fatalf("error events %+v", errs)
			}
		})
	}
}

// TestE2EECost measures what end-to-end encryption costs a session through
// a connect: mapping on this machine: throughput of 64 MiB one way and the
// request/response round trip on an open connection, e2ee off and on. It
// asserts only that both work; the numbers are logged and, with
// CONNECT_CONFORMANCE_OUT set, written there as JSON.
func TestE2EECost(t *testing.T) {
	parallelUnlessMeasured(t)
	r := startRelay(t)
	sink := serve(t, func(c net.Conn) { // counts to EOF, answers the count
		n, _ := io.Copy(io.Discard, c)
		_, _ = c.Write([]byte(strconv.FormatInt(n, 10)))
	})
	pingPong := serve(t, func(c net.Conn) {
		buf := make([]byte, 64)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			if _, err := c.Write(buf[:n]); err != nil {
				return
			}
		}
	})
	r.startE2EEAgent(t, "home", map[string]string{
		"sink":     fmt.Sprintf("{ tcp: %d, e2ee: false }", sink.port()),
		"sinke2ee": fmt.Sprintf("{ tcp: %d, e2ee: true }", sink.port()),
		"ping":     fmt.Sprintf("{ tcp: %d, e2ee: false }", pingPong.port()),
		"pinge2ee": fmt.Sprintf("{ tcp: %d, e2ee: true }", pingPong.port()),
	}, "")
	ports := map[string]int{}
	var b strings.Builder
	b.WriteString("connect:\n")
	names := []string{"sink", "sinke2ee", "ping", "pinge2ee"}
	for _, name := range names {
		fmt.Fprintf(&b, "  %s: { target: home/%s, listen: \"127.0.0.1:0\"", name, name)
		if !strings.HasSuffix(name, "e2ee") {
			b.WriteString(", plain: true")
		}
		b.WriteString(" }\n")
	}
	client := r.enrolled(t).startClient(t, b.String())
	for _, name := range names {
		ports[name] = client.boundPort(t, name)
	}

	const size = 64 << 20
	throughput := func(name string) float64 {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(ports[name]))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		start := time.Now()
		chunk := make([]byte, 256<<10)
		for sent := 0; sent < size; sent += len(chunk) {
			if _, err := c.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		_ = c.(*net.TCPConn).CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
		got, err := io.ReadAll(c)
		if err != nil || string(got) != strconv.Itoa(size) {
			t.Fatalf("%s: the sink counted %q (%v), want %d", name, got, err, size)
		}
		return float64(size) / (1 << 20) / time.Since(start).Seconds()
	}
	roundTrips := func(name string) (p50, p99 time.Duration) {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(ports[name]))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		buf := make([]byte, 32)
		var ds []time.Duration
		for i := range 520 {
			// A bound per round trip, against a hang only: one for all 520
			// (60 s) ran out on a starved machine at load 38.
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			start := time.Now()
			if _, err := c.Write(buf); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(c, buf); err != nil {
				t.Fatal(err)
			}
			if i >= 20 { // past the open and TLS handshake
				ds = append(ds, time.Since(start))
			}
		}
		slices.Sort(ds)
		return ds[len(ds)/2], ds[len(ds)*99/100]
	}
	result := map[string]any{}
	for _, mode := range []struct{ name, sink, ping string }{{"plain", "sink", "ping"}, {"e2ee", "sinke2ee", "pinge2ee"}} {
		mbps := throughput(mode.sink)
		p50, p99 := roundTrips(mode.ping)
		t.Logf("%-5s 64 MiB at %.0f MiB/s; 32-byte round trip p50 %s p99 %s", mode.name, mbps, p50, p99)
		result[mode.name] = map[string]any{"mib_per_s": mbps, "rtt_p50_us": p50.Microseconds(), "rtt_p99_us": p99.Microseconds()}
	}
	if out := os.Getenv("CONNECT_CONFORMANCE_OUT"); out != "" {
		b, _ := json.MarshalIndent(result, "", "  ")
		if err := os.WriteFile(filepath.Join(out, "e2ee-cost.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func getJSON(t *testing.T, url string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(getText(t, url)), v); err != nil {
		t.Fatal(err)
	}
}

func getText(t *testing.T, url string) string {
	t.Helper()
	resp, err := statusClient.Get(url) //nolint:gosec // a status endpoint the test started
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}
