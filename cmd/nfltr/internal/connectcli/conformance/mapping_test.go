// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/sockdir"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestConnectMappings covers nfltr up's connect: mappings: TCP and unix
// endpoints, half close, a 0600 socket, an offline remote (the local
// connection held for --open-timeout, then closed with an event, the
// endpoint kept; an agent back within it gets the bytes), /status,
// /metrics, flow control, startup all-or-nothing and drain at shutdown.
func TestConnectMappings(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	upper := serve(t, func(c net.Conn) {
		b, _ := io.ReadAll(c)
		_, _ = c.Write([]byte(strings.ToUpper(string(b))))
	})
	flood := startFlood(t)
	r.startAgent(t, "home", map[string]int{"upper": upper.port(), "flood": flood.port()})

	// Machines nosuch and late exist, their agents offline: an open to
	// one is held (an unknown name is not found at once).
	r.named(t, "nosuch")
	late := r.named(t, "late")
	dir := sockdir.Make(t)
	sock := filepath.Join(dir, "upper.sock")
	statusSpec, base := statusSock(t)
	client := r.startClient(t, fmt.Sprintf(`connect:
  db:      { target: home/upper, listen: "127.0.0.1:0" }
  sock:    { target: home/upper, listen: "unix:%s" }
  flood:   { target: home/flood, listen: "127.0.0.1:0" }
  offline: { target: nosuch/db,  listen: "unix:%s" }
  late:    { target: late/upper,  listen: "127.0.0.1:0" }
status: "%s"
`, sock, filepath.Join(dir, "offline.sock"), statusSpec), "--open-timeout", "6s")
	tcpPort, floodPort, latePort := client.boundPort(t, "db"), client.boundPort(t, "flood"), client.boundPort(t, "late")

	roundTrip := func(t *testing.T, network, addr string) {
		t.Helper()
		c, err := net.Dial(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		_, _ = c.Write([]byte("hello"))
		_ = c.(interface{ CloseWrite() error }).CloseWrite()
		_ = stalltest.SetReadDeadline(c, 15*time.Second)
		got, err := io.ReadAll(c)
		if err != nil || string(got) != "HELLO" {
			t.Fatalf("%s %s: %q %v", network, addr, got, err)
		}
	}
	t.Run("tcp endpoint", func(t *testing.T) { roundTrip(t, "tcp", "127.0.0.1:"+strconv.Itoa(tcpPort)) })
	t.Run("unix endpoint", func(t *testing.T) {
		info, err := os.Lstat(sock)
		if err != nil || info.Mode().Type() != os.ModeSocket || info.Mode().Perm() != 0o600 {
			t.Fatalf("socket %v %v: want a 0600 socket", info.Mode(), err)
		}
		roundTrip(t, "unix", sock)
	})

	t.Run("offline remote", func(t *testing.T) {
		answers := func() (es []event) {
			for _, e := range client.events("error") {
				if e.Mapping == "offline" {
					es = append(es, e)
				}
			}
			return es
		}
		for i := range 2 { // the endpoint stays up after a failure
			if err := stalltest.Try(t, func() error { // a stall uses up the open timeout before the relay answers
				before := len(answers())
				c, err := net.Dial("unix", filepath.Join(dir, "offline.sock"))
				if err != nil {
					return err
				}
				_ = stalltest.SetReadDeadline(c, 15*time.Second)
				start, clock := time.Now(), stalltest.Start(t)
				n, err := c.Read(make([]byte, 1))
				_ = c.Close()
				if d := time.Since(start); n != 0 || err == nil || d < 5500*time.Millisecond || clock.Ran() > 12*time.Second {
					return fmt.Errorf("read %d, %v after %s: want the connection held for the 6 s open timeout, then closed", n, err, d)
				}
				waitUntil(t, 5*time.Second, func() bool { return len(answers()) > before })
				if es := answers(); es[len(es)-1].Code != "not_found" || es[len(es)-1].Reason != "ERROR_REASON_AGENT_OFFLINE" {
					return fmt.Errorf("answered %+v, want not_found, the agent offline", es[len(es)-1])
				}
				return nil
			}); err != nil {
				t.Fatalf("attempt %d: %v", i, err)
			}
		}
	})

	t.Run("agent back within the open timeout", func(t *testing.T) {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(latePort))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()                //nolint:errcheck
		_, _ = c.Write([]byte("held")) // buffered locally while the open is held
		_ = c.(*net.TCPConn).CloseWrite()
		late.startAgent(t, "upper", map[string]int{"upper": upper.port()}) // offline, late/upper is late's agent named like the service
		_ = stalltest.SetReadDeadline(c, 15*time.Second)
		got, err := io.ReadAll(c)
		if err != nil || string(got) != "HELD" {
			t.Fatalf("read %q, %v: want HELD once the agent connected", got, err)
		}
	})

	t.Run("bytes counted while a session is open", func(t *testing.T) {
		metricsURL := base + "/metrics"
		in := `nfltr_connect_bytes_total{direction="in",mapping="flood"}`
		out := `nfltr_connect_bytes_total{direction="out",mapping="flood"}`
		before := getText(t, metricsURL)
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(floodPort))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		// "out" is also flood's tag: flood writes once it has it.
		_, _ = c.Write([]byte("out"))
		_ = stalltest.SetReadDeadline(c, 15*time.Second)
		if _, err := io.ReadFull(c, make([]byte, 1<<20)); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, 5*time.Second, func() bool { // "out" is counted once the sidecar read it
			now := getText(t, metricsURL)
			return metricValue(now, in)-metricValue(before, in) >= 1<<20 && metricValue(now, out)-metricValue(before, out) >= 3
		})
		now := getText(t, metricsURL)
		for _, series := range []string{`nfltr_connect_open_seconds_count{mapping="flood"}`, `nfltr_connect_first_byte_seconds_count{mapping="flood"}`} {
			if metricValue(now, series)-metricValue(before, series) != 1 {
				t.Fatalf("%s did not count the session:\n%s", series, now)
			}
		}
	})

	t.Run("status and metrics", func(t *testing.T) {
		var doc struct {
			Relay    string `json:"relay"`
			Mappings []struct {
				Name, Direction, Target, Listen, State string
				E2EE                                   *bool `json:"e2ee"`
				Sessions                               int
				OpenedTotal                            int64                                 `json:"opened_total"`
				FailedTotal                            int64                                 `json:"failed_total"`
				LastError                              *struct{ Code, Message, Time string } `json:"last_error"`
			} `json:"mappings"`
		}
		resp, err := statusClient.Get(base + "/status")
		if err != nil {
			t.Fatal(err)
		}
		err = json.NewDecoder(resp.Body).Decode(&doc)
		_ = resp.Body.Close()
		if err != nil || doc.Relay != "ready" || len(doc.Mappings) != 5 {
			t.Fatalf("status %+v %v", doc, err)
		}
		byName := map[string]int{}
		for i, m := range doc.Mappings {
			byName[m.Name] = i
			if m.Direction != "connect" || m.E2EE == nil || *m.E2EE {
				t.Fatalf("mapping %+v: want direction connect, e2ee false", m)
			}
		}
		if db := doc.Mappings[byName["db"]]; db.State != "ready" || db.OpenedTotal < 1 || db.Target != "home/upper" {
			t.Fatalf("db %+v", db)
		}
		if off := doc.Mappings[byName["offline"]]; off.State != "degraded" || off.FailedTotal < 2 || off.LastError == nil || off.LastError.Code != "not_found" {
			t.Fatalf("offline %+v", off)
		}
		resp, err = statusClient.Get(base + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		for _, want := range []string{`nfltr_connect_sessions_opened_total{e2ee="false",mapping="db"}`, `nfltr_connect_sessions_failed_total{code="not_found",mapping="offline",reason="ERROR_REASON_AGENT_OFFLINE"}`} {
			if !strings.Contains(string(b), want) {
				t.Fatalf("/metrics lacks %s", want)
			}
		}
	})

	t.Run("flow control", func(t *testing.T) {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(floodPort))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		_ = c.(*net.TCPConn).SetReadBuffer(64 << 10)
		_, _ = c.Write([]byte("flw"))
		assertStalls(t, flood.written("flw"), client.cmd.Process.Pid) // never reads
	})

	t.Run("startup is all or nothing", func(t *testing.T) {
		cfg := writeFile(t, t.TempDir(), "taken.yaml", fmt.Sprintf(`connect:
  a: { target: home/upper, listen: "127.0.0.1:0" }
  b: { target: home/upper, listen: "127.0.0.1:%d" }
`, tcpPort)) // b's port is the running client's
		p := startProc(t, "taken", r.nfltr("up", "-c", cfg, "--http-addr", "https://"+r.httpAddr()))
		if code := p.exitCode(t, 30*time.Second); code != 1 {
			t.Fatalf("exit %d, want 1", code)
		}
	})

	t.Run("drain at shutdown", func(t *testing.T) {
		opened := len(client.events("open")) // before the dial: its open event may come at once
		held, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(tcpPort))
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()             //nolint:errcheck
		_, _ = held.Write([]byte("x")) // an open session, never ended by the client
		waitUntil(t, 10*time.Second, func() bool { return len(client.events("open")) > opened })
		_ = client.cmd.Process.Signal(syscall.SIGTERM)
		start, clock := time.Now(), stalltest.Start(t)
		if code := client.exitCode(t, 30*time.Second); code != 0 {
			t.Fatalf("exit %d", code)
		}
		if d := time.Since(start); d < 4*time.Second || clock.Ran() > 15*time.Second {
			t.Fatalf("shutdown took %s: want the open session drained for the default 5s, then closed", d)
		}
		if _, err := os.Lstat(sock); !os.IsNotExist(err) {
			t.Fatalf("socket left after shutdown: %v", err)
		}
	})
}

// metricValue is series' value in a /metrics text, 0 when absent.
func metricValue(text, series string) float64 {
	for line := range strings.SplitSeq(text, "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			f, _ := strconv.ParseFloat(v, 64)
			return f
		}
	}
	return 0
}
