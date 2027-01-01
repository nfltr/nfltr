// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// recTarget is a UDP service on loopback that echoes every datagram and
// records the source port each came from (the agent's socket of a flow);
// "port2:" is also answered from a second socket, another port, as a
// protocol that negotiates one would (SIP/RTP, FTP-like).
type recTarget struct {
	pc, pc2 *net.UDPConn
	mu      sync.Mutex
	ports   map[uint16]int
}

func newRecTarget(t *testing.T) *recTarget {
	t.Helper()
	g := &recTarget{ports: map[uint16]int{}}
	for _, p := range []**net.UDPConn{&g.pc, &g.pc2} {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		*p = c
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := g.pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			g.mu.Lock()
			g.ports[from.Port()]++
			g.mu.Unlock()
			if bytes.HasPrefix(buf[:n], []byte("port2:")) {
				_, _ = g.pc2.WriteToUDPAddrPort([]byte("other port"), from)
				_, _ = g.pc.WriteToUDPAddrPort([]byte("service port"), from)
				continue
			}
			_, _ = g.pc.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return g
}

// sources is how many source ports (agent sockets) the target has seen.
func (g *recTarget) sources() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.ports)
}

// echoOn sends p on c and wants it back whole, asking again twice (a
// datagram may be lost); false when nothing came back.
func echoOn(t *testing.T, c net.Conn, p []byte) bool {
	t.Helper()
	buf := make([]byte, 65536)
	for try := range 3 {
		if _, err := c.Write(p); err != nil {
			t.Fatalf("write %d bytes: %v", len(p), err)
		}
		_ = stalltest.SetReadDeadline(c, time.Duration(try+1)*time.Second)
		if n, err := c.Read(buf); err == nil {
			if !bytes.Equal(buf[:n], p) {
				t.Fatalf("echo of %d bytes: got %d bytes", len(p), n)
			}
			return true
		}
	}
	return false
}

// silent fails when c reads anything within d.
func silent(t *testing.T, c net.Conn, d time.Duration, what string) {
	t.Helper()
	buf := make([]byte, 65536)
	_ = stalltest.SetReadDeadline(c, d)
	if n, err := c.Read(buf); err == nil {
		t.Fatalf("%s: got %q, want nothing", what, buf[:n])
	}
}

// dgStatus is a udp: mapping's datagram counts in forward's /status.
type dgStatus struct {
	Flows      int               `json:"flows"`
	FlowsTotal uint64            `json:"flows_total"`
	Drops      map[string]uint64 `json:"drops"`
}

// TestNF1UDPGuarantees (web/docs/guides/address-for-a-friend.md
// "UDP"): what nfltr forward --udp to an nf1 address guarantees,
// through real binaries and a private relay, relayed. A flow is one source
// ip:port at the listener, one agent socket at the target, all in one
// association (one session); a new source port is a new flow and a new
// source port at the target; --udp-idle ends a flow (flow_close idle) and
// the next datagram from that source is a new flow; a datagram over
// --max-datagram is dropped and counted (too_large), the sender told
// nothing; relayed datagrams arrive in order; flows are capped (256 by
// default: a source past it is dropped, counted flows_full, the table never
// grows); a reply from another port of the target never reaches the client.
// forward's --status shows the counts.
func TestNF1UDPGuarantees(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startNF1Relay(t, "NF1_SOURCE_BURST=100", "NF1_OPEN_BURST=100")
	g := newRecTarget(t)
	grpc := "127.0.0.1:" + strconv.Itoa(r.port)
	serveSpec, serveBase := statusSock(t)
	serveStatus := serveBase + "/status"
	cmd := r.nfltr("serve", "rec", "--agent", "nfg", "--address", "--server", grpc, "--udp", "--forward", g.pc.LocalAddr().String(),
		"--status", serveSpec)
	cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), r.own(t, filepath.Join(t.TempDir(), "nfltr.json")))
	srv := startProc(t, "serve rec", cmd)
	srv.waitFor(t, 30*time.Second, func(out string) bool {
		return strings.Contains(out, "nfg/rec") && strings.Contains(out, "SERVICE") && printedAddress(out) != ""
	})
	addr := printedAddress(srv.output())

	// forward is an anonymous forward --udp with a /status endpoint.
	forward := func(extra ...string) (p *proc, listen string, status func() dgStatus) {
		t.Helper()
		spec, base := statusSock(t)
		args := append([]string{"forward", "--udp", "--server", r.httpAddr(), "--log-format", "json",
			"--listen", "udp:127.0.0.1:0", "--status", spec}, extra...)
		c := r.nfltr(viaFile(t, append(args, addr))...)
		c.Env = nil
		for _, kv := range r.env("NFLTR_CONFIG=" + filepath.Join(t.TempDir(), "none.json")) {
			if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
				c.Env = append(c.Env, kv)
			}
		}
		p = startProc(t, "forward "+strings.Join(extra, " "), c)
		listen = udpListen(t, p)
		return p, listen, func() dgStatus {
			t.Helper()
			var doc struct {
				Mappings []struct {
					Datagrams *dgStatus `json:"datagrams"`
				} `json:"mappings"`
			}
			getJSON(t, base+"/status", &doc)
			if len(doc.Mappings) != 1 || doc.Mappings[0].Datagrams == nil {
				t.Fatalf("status: %+v, want one udp mapping", doc)
			}
			return *doc.Mappings[0].Datagrams
		}
	}

	t.Run("flow per source port", func(t *testing.T) {
		fwd, la, status := forward()
		before := g.sources()
		c1, c2 := dialUDP(t, la), dialUDP(t, la)
		defer c1.Close()                           //nolint:errcheck
		defer c2.Close()                           //nolint:errcheck
		for i, c := range []net.Conn{c1, c2, c1} { // c1 twice: its own flow, kept
			if !echoOn(t, c, []byte("flow "+strconv.Itoa(i))) {
				t.Fatalf("no echo on socket %d", i)
			}
		}
		if st := status(); st.Flows != 2 || st.FlowsTotal != 2 {
			t.Fatalf("two source ports: status %+v, want 2 flows", st)
		}
		if n := g.sources() - before; n != 2 {
			t.Fatalf("two client source ports: the target saw %d new source ports, want 2", n)
		}
		if n := len(fwd.events("open")); n != 1 {
			t.Fatalf("%d association opens for 2 flows, want 1", n)
		}

		// Relayed datagrams keep their order: windows of 32 numbered
		// datagrams (half the flow queue) come back in the order sent.
		buf := make([]byte, 2048)
		next := uint64(0)
		for w := range 10 {
			for i := range 32 {
				p := make([]byte, 200)
				binary.BigEndian.PutUint64(p, uint64(w*32+i))
				if _, err := c1.Write(p); err != nil {
					t.Fatal(err)
				}
			}
			for range 32 {
				_ = stalltest.SetReadDeadline(c1, 10*time.Second)
				n, err := c1.Read(buf)
				if err != nil {
					t.Fatalf("window %d: datagram %d: %v (status %+v)", w, next, err, status())
				}
				if got := binary.BigEndian.Uint64(buf[:n]); got != next {
					t.Fatalf("relayed: datagram %d arrived where %d was due", got, next)
				}
				next++
			}
		}

		// A protocol that negotiates another port: the target's reply from
		// its second port never reaches the client (each flow's agent
		// socket is connected to the one service address).
		if _, err := c2.Write([]byte("port2:")); err != nil {
			t.Fatal(err)
		}
		_ = stalltest.SetReadDeadline(c2, 10*time.Second)
		if n, err := c2.Read(buf); err != nil || string(buf[:n]) != "service port" {
			t.Fatalf("port2: read %q, %v; want the service port's reply", buf[:n], err)
		}
		silent(t, c2, time.Second, "the reply from the target's other port")
		fwd.kill()
	})

	t.Run("idle ends a flow", func(t *testing.T) {
		fwd, la, _ := forward("--udp-idle", "1s")
		c := dialUDP(t, la)
		defer c.Close() //nolint:errcheck
		before := g.sources()
		if !echoOn(t, c, []byte("before idle")) {
			t.Fatal("no echo")
		}
		fwd.waitFor(t, 10*time.Second, func(string) bool {
			for _, e := range fwd.events("flow_close") {
				if e.Reason == "idle" {
					return true
				}
			}
			return false
		})
		// A reply slower than echoOn's retry answers "before idle" twice;
		// the second may still wait in c's buffer: skip it.
		echoed := false
		buf := make([]byte, 64)
		for try := 0; try < 3 && !echoed; try++ {
			if _, err := c.Write([]byte("after idle")); err != nil {
				t.Fatal(err)
			}
			_ = stalltest.SetReadDeadline(c, time.Duration(try+1)*time.Second)
			for !echoed {
				n, err := c.Read(buf)
				if err != nil {
					break
				}
				switch string(buf[:n]) {
				case "after idle":
					echoed = true
				case "before idle":
				default:
					t.Fatalf("after idle: got %q", buf[:n])
				}
			}
		}
		if !echoed {
			t.Fatal("no echo after the idle close")
		}
		// A reply slower than --udp-idle (a loaded machine) idles its flow
		// too and echoOn's retry opens the next: count the flows, never
		// assume one round trip per flow.
		opens, idleSeen, openAfterIdle := 0, false, false
		for _, e := range fwd.events("") {
			switch e.Event {
			case "flow_open":
				opens++
				openAfterIdle = openAfterIdle || idleSeen
			case "flow_close":
				if e.Reason != "idle" {
					t.Fatalf("flow_close %q, want idle: %s", e.Reason, fwd.output())
				}
				idleSeen = true
			}
		}
		if !openAfterIdle || opens < 2 {
			t.Fatalf("%d flow_open events, none after the idle close: the same source after an idle close is a new flow: %s", opens, fwd.output())
		}
		if n := g.sources() - before; n != opens {
			t.Fatalf("the target saw %d new source ports for %d flows: a new flow is a new agent socket", n, opens)
		}
		if n := len(fwd.events("open")); n != 1 {
			t.Fatalf("%d association opens, want 1: the association outlives its idle flows", n)
		}
		fwd.kill()
	})

	t.Run("max datagram", func(t *testing.T) {
		fwd, la, status := forward("--max-datagram", "1000")
		c := dialUDP(t, la)
		defer c.Close() //nolint:errcheck
		if !echoOn(t, c, bytes.Repeat([]byte{'u'}, 1000)) {
			t.Fatal("no echo of a 1000-byte datagram at --max-datagram 1000")
		}
		if _, err := c.Write(bytes.Repeat([]byte{'o'}, 1001)); err != nil {
			t.Fatalf("the sender is told nothing of a dropped datagram: write %v", err)
		}
		silent(t, c, time.Second, "a 1001-byte datagram at --max-datagram 1000")
		deadline := stalltest.NewDeadline(10 * time.Second)
		for status().Drops["too_large"] != 1 {
			if deadline.Passed() {
				t.Fatalf("status %+v, want drops too_large 1", status())
			}
			time.Sleep(50 * time.Millisecond)
		}
		// The default bound, 65535 bytes, is above what IPv4 carries: a
		// 65508-byte datagram is refused by the sender's own kernel.
		if _, err := c.Write(make([]byte, 65508)); err == nil {
			t.Fatal("a 65508-byte IPv4 datagram: the kernel sent it")
		}
		fwd.kill()
	})

	t.Run("flows bounded", func(t *testing.T) {
		const maxFlows, n = 256, 300 // the default udp_max_flows; 44 sources past it
		fwd, la, status := forward()
		cs := make([]net.Conn, n)
		for i := range cs {
			cs[i] = dialUDP(t, la)
			defer cs[i].Close() //nolint:errcheck
		}
		for i := range maxFlows {
			if !echoOn(t, cs[i], []byte(fmt.Sprint("flow ", i))) {
				t.Fatalf("no echo on flow %d of %d (status %+v)", i, maxFlows, status())
			}
		}
		for i := maxFlows; i < n; i++ {
			if _, err := cs[i].Write([]byte("past the cap")); err != nil {
				t.Fatal(err)
			}
		}
		for i := maxFlows; i < n; i++ {
			silent(t, cs[i], 50*time.Millisecond, fmt.Sprint("source ", i, " past the flow cap"))
		}
		st := status()
		if st.Flows != maxFlows || st.FlowsTotal != maxFlows || st.Drops["flows_full"] != n-maxFlows {
			t.Fatalf("%d sources at a cap of %d: status %+v, want %d flows and %d flows_full drops", n, maxFlows, st, maxFlows, n-maxFlows)
		}
		fwd.kill()
	})
	t.Run("serving side status", func(t *testing.T) {
		// serve --status: the service's flows across
		// every session, its datagrams each way, the direct and spilled
		// counts and its drops by reason (target_full and too_large are the
		// serving side's own: shown nowhere before).
		served := func() servedStatus {
			t.Helper()
			var doc struct {
				Services []struct {
					Datagrams map[string]servedStatus `json:"datagrams"`
				} `json:"services"`
			}
			getJSON(t, serveStatus, &doc)
			if len(doc.Services) != 1 {
				t.Fatalf("serve status: %+v, want one agent row", doc)
			}
			st, ok := doc.Services[0].Datagrams["rec"]
			if !ok {
				t.Fatalf("serve status: %+v, want the udp service rec's datagrams", doc)
			}
			return st
		}
		base := served()
		for _, k := range []string{"target_full", "too_large", "flows_full", "queue_full", "closed"} {
			if _, ok := base.Drops[k]; !ok {
				t.Fatalf("serve status drops %v: no %s", base.Drops, k)
			}
		}
		var fwds []*proc
		for range 2 { // two sessions, one flow each
			fwd, la, _ := forward()
			fwds = append(fwds, fwd)
			c := dialUDP(t, la)
			defer c.Close() //nolint:errcheck
			if !echoOn(t, c, []byte("served")) {
				t.Fatal("no echo")
			}
		}
		st := served()
		if st.Flows < 2 || st.FlowsTotal-base.FlowsTotal < 2 || st.DatagramsIn-base.DatagramsIn < 2 || st.DatagramsOut-base.DatagramsOut < 2 {
			t.Fatalf("two sessions echoed: serve status %+v (before %+v), want their two flows and datagrams", st, base)
		}
		for _, f := range fwds {
			f.kill()
		}
	})
	srv.kill()
}

// servedStatus is a udp service's serving side in serve's /status.
type servedStatus struct {
	Flows        int               `json:"flows"`
	FlowsTotal   uint64            `json:"flows_total"`
	DatagramsIn  uint64            `json:"datagrams_in"`
	DatagramsOut uint64            `json:"datagrams_out"`
	Drops        map[string]uint64 `json:"drops"`
}
