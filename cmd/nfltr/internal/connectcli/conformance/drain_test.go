// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// relayDrainWindow is the relay's drain window under
// TERMINATION_GRACE_PERIODSECONDS=15 (the grace less 5 s, 10 s at least).
const relayDrainWindow = 10 * time.Second

// TestRelayDrain: a relay that leaves (SIGTERM) drains its clients' data
// connections. A session open across the drain keeps its bytes until the
// drain's deadline, then ends typed: dial exits 6 (reset) with reason
// drain_deadline, a mapping's session resets the application's connection
// (ECONNRESET, never a clean end) and ends with an error event of that
// reason, counted in /status (last_error.reason) and /metrics
// (nfltr_connect_sessions_failed_total{reason="drain_deadline"}). The
// mapping's endpoint stays up and opens its next session through the
// relay that comes back.
func TestRelayDrain(t *testing.T) {
	t.Parallel()                                                                     // its own relay, agents and ports
	if err := stalltest.Try(t, func() error { return relayDrains(t) }); err != nil { // a stall uses up the drain's time
		t.Fatal(err)
	}
}

// relayDrains is one drain, from a relay of its own.
func relayDrains(t *testing.T) error {
	t.Helper()
	r := startHeldRelay(t, "TERMINATION_GRACE_PERIODSECONDS=15")
	svc := serve(t, echo)
	r.startAgent(t, "home", map[string]int{"echo": svc.port()})
	statusSpec, base := statusSock(t)
	client := r.startClient(t, fmt.Sprintf(`connect:
  db: { target: home/echo, listen: "127.0.0.1:0" }
status: "%s"
`, statusSpec))
	mapPort := client.boundPort(t, "db")

	ping := func(w io.Writer, rd io.Reader, msg string) error {
		if _, err := w.Write([]byte(msg)); err != nil {
			return err
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(rd, got); err != nil || string(got) != msg {
			return fmt.Errorf("echo %q: %q %v", msg, got, err)
		}
		return nil
	}
	cmd := r.dial("home/echo")
	stdin, _ := cmd.StdinPipe()
	defer stdin.Close() //nolint:errcheck
	stdout, _ := cmd.StdoutPipe()
	dial := startProc(t, "dial", cmd)
	if err := ping(stdin, stdout, "before"); err != nil {
		return err
	}
	held, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(mapPort))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close() //nolint:errcheck
	_ = held.SetDeadline(time.Now().Add(time.Minute))
	if err := ping(held, held, "before"); err != nil {
		return err
	}

	_ = r.proc.cmd.Process.Signal(syscall.SIGTERM)
	start := time.Now()
	time.Sleep(relayDrainWindow / 2) //realclock: real nfltr and relay processes
	if err := ping(stdin, stdout, "while draining"); err != nil {
		return err
	}
	if err := ping(held, held, "while draining"); err != nil {
		return err
	}

	if code := dial.exitCode(t, 2*relayDrainWindow); code != 6 {
		t.Fatalf("dial: exit %d, want 6\n%s", code, dial.output())
	}
	if d := time.Since(start); d < relayDrainWindow-time.Second {
		t.Fatalf("dial's session ended %s into a %s drain: want it open until the deadline", d, relayDrainWindow)
	}
	if errs := dial.events("error"); len(errs) != 1 || errs[0].Code != "reset" || errs[0].Reason != "drain_deadline" {
		t.Fatalf("dial error events %+v, want one reset with reason drain_deadline", errs)
	}
	if n, err := held.Read(make([]byte, 1)); n != 0 || !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("the mapping's session after the deadline: read %d, %v; want it reset (ECONNRESET), not a clean end", n, err)
	}
	// By the time the application sees its connection end, /status says why.
	var now struct {
		Mappings []struct {
			LastError *struct{ Reason string } `json:"last_error"`
		} `json:"mappings"`
	}
	getJSON(t, base+"/status", &now)
	if len(now.Mappings) != 1 || now.Mappings[0].LastError == nil || now.Mappings[0].LastError.Reason != "drain_deadline" {
		t.Fatalf("status right after the mapping's connection ended: %+v, want last_error.reason drain_deadline", now)
	}
	waitUntil(t, 5*time.Second, func() bool {
		for _, e := range client.events("error") {
			if e.Mapping == "db" && e.Code == "reset" && e.Reason == "drain_deadline" {
				return true
			}
		}
		return false
	})
	if code := r.proc.exitCode(t, 5*time.Second); code != 0 { // its sessions ended: it stops
		t.Fatalf("relay exit %d after its drain, want 0", code)
	}

	var doc struct {
		Mappings []struct {
			Name      string
			LastError *struct{ Code, Reason string } `json:"last_error"`
		} `json:"mappings"`
	}
	resp, err := statusClient.Get(base + "/status")
	if err != nil {
		t.Fatal(err)
	}
	err = json.NewDecoder(resp.Body).Decode(&doc)
	_ = resp.Body.Close()
	if err != nil || len(doc.Mappings) != 1 || doc.Mappings[0].LastError == nil || doc.Mappings[0].LastError.Reason != "drain_deadline" {
		t.Fatalf("status %+v %v: want db's last error reason drain_deadline", doc, err)
	}
	resp, err = statusClient.Get(base + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if want := `nfltr_connect_sessions_failed_total{code="reset",mapping="db",reason="drain_deadline"} 1`; !strings.Contains(string(b), want) {
		t.Fatalf("/metrics lacks %s", want)
	}

	// The relay comes back: the mapping's endpoint, never closed, opens its
	// next session through it, at the address it knows: held while the
	// relay was down, so no other process took it (startHeldRelay).
	if ln, err := net.Listen("tcp", r.httpAddr()); err == nil {
		_ = ln.Close()
		t.Fatalf("the relay's HTTPS address %s was free while the relay was down", r.httpAddr())
	}
	r.start(t)
	waitUntil(t, 60*time.Second, func() bool {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(mapPort))
		if errors.Is(err, syscall.ECONNRESET) {
			// A session that cannot open yet is reset at once; on Linux the
			// reset can reach the client before its connect returns.
			return false
		}
		if err != nil {
			t.Fatalf("the mapping's endpoint after the drain: %v", err)
		}
		defer c.Close() //nolint:errcheck
		_ = stalltest.SetDeadline(c, 5*time.Second)
		got := make([]byte, 5)
		_, _ = c.Write([]byte("after"))
		_, err = io.ReadFull(c, got)
		return err == nil && string(got) == "after"
	})
	return nil
}
