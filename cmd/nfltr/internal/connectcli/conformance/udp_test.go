// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/perfcli"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/capaddr"
)

// udpTarget is an in-process UDP service on loopback: a DNS query gets an
// A answer (192.0.2.53), "amp:" twenty 1200-byte datagrams, anything else
// its own bytes back.
func udpTarget(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			p := buf[:n]
			switch {
			case bytes.HasPrefix(p, []byte("amp:")):
				for range 20 {
					_, _ = pc.WriteToUDPAddrPort(make([]byte, 1200), from)
				}
			default:
				if a, ok := dnsAnswer(p); ok {
					p = a
				}
				_, _ = pc.WriteToUDPAddrPort(p, from)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// dnsAnswer answers a DNS A query with 192.0.2.53; ok false for bytes that
// are no query.
func dnsAnswer(q []byte) ([]byte, bool) {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil || m.Header.Response || len(m.Questions) != 1 {
		return nil, false
	}
	m.Header.Response = true
	m.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 53}},
	}}
	b, err := m.Pack()
	return b, err == nil
}

// lookup sends one A query for name from a socket of its own (a new
// source port: a new flow) to the udp: listen at addr and wants the answer.
func lookup(t *testing.T, addr, name string) {
	t.Helper()
	c := dialUDP(t, addr)
	defer c.Close() //nolint:errcheck
	lookupOn(t, c, name)
}

// dialUDP is a connected udp socket to addr; its source port is its own
// until it is closed.
func dialUDP(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// lookupOn asks c's peer for name's A record, as lookup does.
func lookupOn(t *testing.T, c net.Conn, name string) {
	t.Helper()
	addr := c.RemoteAddr().String()
	q := dnsmessage.Message{ID: 7, RecursionDesired: true,
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, _ := q.Pack()
	var m dnsmessage.Message
	buf := make([]byte, 1500)
	for try := range 3 { // datagrams may be lost: as a resolver, ask again
		_, _ = c.Write(b)
		_ = stalltest.SetReadDeadline(c, time.Duration(try+1)*2*time.Second)
		if n, err := c.Read(buf); err == nil && m.Unpack(buf[:n]) == nil {
			break
		}
	}
	if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{192, 0, 2, 53} {
		t.Fatalf("lookup %s through %s: %+v", name, addr, m)
	}
}

// echoSize sends one datagram of n bytes and wants it back whole; ok false
// when this machine's kernel refuses a datagram that large (macOS sends at
// most net.inet.udp.maxdgram, 9216 by default).
func echoSize(t *testing.T, addr string, n int) bool {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	p := bytes.Repeat([]byte{byte(n)}, n)
	buf := make([]byte, 65536)
	for try := range 3 {
		if _, err := c.Write(p); errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, syscall.ENOBUFS) {
			return false
		}
		_ = stalltest.SetReadDeadline(c, time.Duration(try+1)*2*time.Second)
		if got, err := c.Read(buf); err == nil {
			if !bytes.Equal(buf[:got], p) {
				t.Fatalf("echo of %d bytes: got %d bytes", n, got)
			}
			return true
		}
	}
	t.Fatalf("no echo of a %d-byte datagram through %s", n, addr)
	return false
}

// udpListen is the address a udp: listen bound (its listening event).
func udpListen(t *testing.T, p *proc) string {
	t.Helper()
	p.waitFor(t, 30*time.Second, func(string) bool { return len(p.events("listening")) == 1 })
	a, ok := strings.CutPrefix(p.events("listening")[0].Listen, "udp:")
	if !ok {
		t.Fatalf("listening %+v: no udp: address", p.events("listening")[0])
	}
	return a
}

// TestUDPDatagrams: datagram services through real binaries and a private relay. A DNS server
// answers through nfltr forward --udp to an nf1 address (no account)
// and to an organisation target, one flow per source port on one
// association; datagrams of 0, 1, 1200, 1232, 1400 and 65507 bytes come
// back whole (65507 where the kernel sends it); a tampered address is
// exit 7, a target of the other kind exit 1 both ways, a non-loopback
// listen without allow_sources exit 1; an nfltr up udp: mapping open to
// another address caps replies (budget drops in /status); replacing the
// address cuts the association (flow_close reset).
func TestUDPDatagrams(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startNF1Relay(t, "NF1_SOURCE_BURST=100", "NF1_OPEN_BURST=100")
	port := strconv.Itoa(udpTarget(t))
	grpc := "127.0.0.1:" + strconv.Itoa(r.port)
	cfg := filepath.Join(t.TempDir(), "nfltr.json")
	serveAddr := func(agent, name string, args ...string) (*proc, string) {
		t.Helper()
		cmd := r.nfltr(append([]string{"serve", name, "--agent", agent, "--address", "--server", grpc}, args...)...)
		cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), r.own(t, cfg))
		p := startProc(t, "serve "+name, cmd)
		p.waitFor(t, 30*time.Second, func(out string) bool {
			// The table's row for name, not only its header: the row is
			// printed after it, so reading on the header races the row.
			i := strings.Index(out, "SERVICE")
			if !strings.Contains(out, agent+"/"+name) || i < 0 {
				return false
			}
			rows := strings.Split(out[i:], "\n")
			if len(rows) < 2 { // the header not yet ended: rows[1:0] would panic
				return false
			}
			for _, row := range rows[1 : len(rows)-1] { // complete lines only
				if strings.Contains(row, name) {
					return true
				}
			}
			return false
		})
		return p, printedAddress(p.output())
	}
	udpSrv, addr := serveAddr("nfu", "dns", "--udp", "--forward", "127.0.0.1:"+port)
	if addr == "" || !strings.Contains(udpSrv.output(), "--udp") {
		t.Fatalf("no address, or a summary without --udp\n%s", udpSrv.output())
	}
	tcp := upperService(t)
	_, tcpAddr := serveAddr("nft", "up", "--forward", "127.0.0.1:"+strconv.Itoa(tcp.port()))

	anon := func(args ...string) *proc {
		cmd := r.nfltr(viaFile(t, args)...)
		cmd.Env = nil
		for _, kv := range r.env("NFLTR_CONFIG=" + filepath.Join(t.TempDir(), "none.json")) {
			if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		return startProc(t, strings.Join(args[:2], " "), cmd)
	}
	forward := func(target string, extra ...string) *proc {
		return anon(append([]string{"forward", "--udp", "--server", r.httpAddr(), "--log-format", "json", "--listen", "udp:127.0.0.1:0"}, append(extra, target)...)...)
	}
	exits := func(p *proc, code int, ev string) {
		t.Helper()
		if got := p.exitCode(t, 30*time.Second); got != code {
			t.Fatalf("%s: exit %d, want %d\n%s", p.name, got, code, p.output())
		}
		if errs := p.events("error"); ev != "" && (len(errs) == 0 || errs[len(errs)-1].Code != ev) {
			t.Fatalf("%s: error events %+v, want code %s", p.name, errs, ev)
		}
		if strings.Contains(p.output(), addr) || strings.Contains(p.output(), tcpAddr) {
			t.Fatalf("%s: the output shows an address", p.name)
		}
	}

	// A udp perf sink echoes what perf sends.
	_, perfAddr := serveAddr("nfp", "perf", "--udp", "--perf")
	perf := anon("perf", "--udp", "--server", r.httpAddr(), "--time", "1s", "--rate", "200", "--json", perfAddr)
	exits(perf, 0, "")
	var rep perfcli.DatagramReport
	for line := range strings.Lines(perf.output()) {
		if strings.HasPrefix(line, `{"path"`) {
			_ = json.Unmarshal([]byte(line), &rep)
		}
	}
	// Delivery, not the sender's pacing. On a busy machine the sink's own
	// queue (64 datagrams) drops part of a catch-up burst and perf cannot
	// count that (28 of 201 on a loaded machine), so here the bound is only
	// against a broken path: at least a queue's worth, or half, comes back.
	// That none is lost with neither side held up is perfcli's
	// TestDatagramEchoMeasured.
	if lost := rep.Sent - rep.Received - rep.Dropped; rep.Sent == 0 || lost < 0 || rep.Received < min(lost, 64) || rep.Duplicates != 0 || rep.RTTMax <= 0 {
		t.Fatalf("udp perf: %+v\n%s", rep, perf.output())
	}

	// nf1: one association, a flow per source port.
	fwd := forward(addr)
	la := udpListen(t, fwd)
	// Five sockets open at once: five source ports. A socket closed before
	// the next dials can give its port to the next one, whose lookup then
	// rides the first one's flow (four flow_open events, once on the runner).
	for i := range 5 {
		c := dialUDP(t, la)
		defer c.Close() //nolint:errcheck
		lookupOn(t, c, fmt.Sprintf("q%d.example.", i))
	}
	fwd.waitFor(t, 10*time.Second, func(string) bool { return len(fwd.events("flow_open")) >= 5 })
	if n := len(fwd.events("open")); n != 1 {
		t.Fatalf("%d association opens for 5 flows, want 1\n%s", n, fwd.output())
	}
	for _, n := range []int{0, 1, 1200, 1232, 1400, 65507} {
		if !echoSize(t, la, n) {
			t.Logf("this kernel does not send a %d-byte datagram: skipped", n)
		}
	}

	// The address replaced (the old one revoked): the association is cut.
	udpSrv.kill()
	cmd := r.nfltr("serve", "dns", "--agent", "nfu", "--address", "--new-address", "--server", grpc, "--udp", "--forward", "127.0.0.1:"+port)
	cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), r.own(t, cfg))
	udpSrv = startProc(t, "serve dns again", cmd)
	udpSrv.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "SERVICE") })
	fwd.waitFor(t, 30*time.Second, func(string) bool {
		for _, e := range fwd.events("flow_close") {
			if e.Reason == "reset" {
				return true
			}
		}
		return false
	})
	fwd.kill()
	addr = printedAddress(udpSrv.output())

	// Refusals at the start: a tampered address (its pin), the other kind
	// both ways, a reflector listen.
	a, err := capaddr.Parse(addr)
	if err != nil {
		t.Fatal(err)
	}
	tampered := a
	tampered.Secret[0] ^= 1
	exits(forward(tampered.String()), 7, "e2ee_pin_mismatch")
	exits(forward(tcpAddr), 1, "usage")
	pipe := anon("pipe", "--server", r.httpAddr(), addr)
	exits(pipe, 1, "usage")
	if !strings.Contains(pipe.output(), "kind_mismatch") {
		t.Fatalf("pipe to a udp address: no kind_mismatch\n%s", pipe.output())
	}
	exits(anon("forward", "--udp", "--server", r.httpAddr(), "--log-format", "json", "--listen", "udp:0.0.0.0:0", addr), 1, "usage")
	exits(anon("pipe", "--udp", "--server", r.httpAddr(), addr), 1, "usage")

	// Organisation mode: a machine's udp service, from an enrolled one.
	web := r.as(t, "web", "web").nfltr("serve", "dns", "--agent", "web", "--udp", "--forward", "127.0.0.1:"+port, "--e2ee", "--server", grpc)
	web.Env = append(web.Env, "NFLTR_PROXY_URL=https://"+r.httpAddr())
	ag := startProc(t, "agent web", web)
	ag.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "web/dns") })
	org := startProc(t, "org forward", r.enrolled(t).nfltr("forward", "--udp", "--server", r.httpAddr(), "--log-format", "json", "--listen", "udp:127.0.0.1:0", "web/dns"))
	ola := udpListen(t, org)
	lookup(t, ola, "org.example.")
	if opens := org.events("open"); len(opens) != 1 || opens[0].E2EE == nil || !*opens[0].E2EE {
		t.Fatalf("org forward: open events %+v, want one end to end", opens)
	}
	org.kill()

	// nfltr up: a udp: mapping on every address answers only 127.0.0.1
	// and caps each source's replies (10x plus 64 KiB per 10 s).
	statusSpec, base := statusSock(t)
	up := r.enrolled(t).startClient(t, fmt.Sprintf("connect:\n  dns: { target: web/dns, listen: \"udp:0.0.0.0:0\", allow_sources: \"127.0.0.1/32\" }\nstatus: %q\n", statusSpec))
	upLa := udpListen(t, up)
	_, p, _ := net.SplitHostPort(upLa)
	upLa = "127.0.0.1:" + p
	lookup(t, upLa, "up.example.")
	c, err := net.Dial("udp", upLa)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	for range 5 {
		_, _ = c.Write([]byte("amp:"))
	}
	var doc struct {
		Mappings []struct {
			Name      string `json:"name"`
			Datagrams *struct {
				FlowsTotal   uint64            `json:"flows_total"`
				DatagramsOut uint64            `json:"datagrams_out"`
				DatagramsIn  uint64            `json:"datagrams_in"`
				Drops        map[string]uint64 `json:"drops"`
			} `json:"datagrams"`
		} `json:"mappings"`
	}
	deadline := stalltest.NewDeadline(20 * time.Second)
	for {
		getJSON(t, base+"/status", &doc)
		if d := doc.Mappings[0].Datagrams; d != nil && d.Drops["budget"] > 0 {
			if d.FlowsTotal < 2 || d.DatagramsOut < 6 || d.DatagramsIn == 0 {
				t.Fatalf("status datagrams %+v", d)
			}
			break
		}
		if deadline.Passed() {
			t.Fatalf("no budget drops in /status: %+v\n%s", doc.Mappings[0].Datagrams, up.output())
		}
		// Replies lost on the way (a loaded runner's socket buffers: 46 of
		// 100 came in, the budget unspent) leave nothing to drop: ask again.
		_, _ = c.Write([]byte("amp:"))
		time.Sleep(200 * time.Millisecond)
	}
	if m := getText(t, base+"/metrics"); !strings.Contains(m, `nfltr_connect_datagram_drops_total{mapping="dns",reason="budget"}`) {
		t.Fatal("no budget drops in /metrics")
	}
}

// TestUDPDirect (the NAT lab's nf1-udp rows on loopback): a udp
// service under an address with --direct on in front of a UDP echo, and an
// anonymous nfltr perf --udp --direct: its datagrams ride the direct
// path (path direct, echoed but for its own loss: UDP's); without --direct the same
// service's association stays relayed. A udp perf sink refuses --direct
// (a queued service: exit 1). An earlier change: nfltr forward --udp
// --direct (a udp listen's association) rides the direct path too, and a
// SIGTERM'd serve ends every direct flow at once (the NAT lab's
// nf1-udp-revoke-TERM, one of five lived on until the detach bound: the
// agent's stop returned before it reset its direct sessions).
func TestUDPDirect(t *testing.T) {
	t.Parallel() // its own relay, agent and ports
	r := startNF1Relay(t, "NF1_SOURCE_BURST=100", "NF1_OPEN_BURST=100")
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() { // a UDP echo
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	grpc := "127.0.0.1:" + strconv.Itoa(r.port)
	serve := func(args ...string) *proc {
		cmd := r.nfltr(append([]string{"serve", "echo", "--agent", "nfud", "--address", "--udp", "--server", grpc}, args...)...)
		cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr(), r.own(t, filepath.Join(t.TempDir(), "nfltr.json")))
		return startProc(t, "serve", cmd)
	}
	if p := serve("--perf", "--direct", "on"); p.exitCode(t, 30*time.Second) != 1 {
		t.Fatalf("--udp --perf --direct on: want exit 1\n%s", p.output())
	}
	srvSpec, srvStatus := statusSock(t)
	p := serve("--forward", pc.LocalAddr().String(), "--direct", "on", "--status", srvSpec)
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "nfud/echo") && strings.Contains(out, "SERVICE") })
	addr := printedAddress(p.output())
	if addr == "" {
		t.Fatalf("no address printed\n%s", p.output())
	}
	serveDrops := func() int { // the serve's counted drops, every reason
		var doc struct {
			Services []struct {
				Datagrams map[string]struct {
					Drops map[string]int `json:"drops"`
				} `json:"datagrams"`
			} `json:"services"`
		}
		getJSON(t, srvStatus+"/status", &doc)
		n := 0
		for _, s := range doc.Services {
			for _, d := range s.Datagrams {
				for _, v := range d.Drops {
					n += v
				}
			}
		}
		return n
	}
	perf := func(args ...string) (int, perfcli.DatagramReport, string) {
		t.Helper()
		pp, code := finished(t, 60*time.Second, func() *proc {
			c := exec.Command(r.bin, viaFile(t, append([]string{"perf", "--udp", "--server", r.httpAddr(), "--time", "2s", "--rate", "200", "--json", addr}, args...))...)
			for _, kv := range r.env("NFLTR_CONFIG=" + filepath.Join(t.TempDir(), "none.json")) {
				if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
					c.Env = append(c.Env, kv)
				}
			}
			return startProc(t, "perf", c)
		})
		var rep perfcli.DatagramReport
		for l := range strings.Lines(pp.output()) {
			if strings.HasPrefix(l, `{"path"`) {
				_ = json.Unmarshal([]byte(l), &rep)
			}
		}
		return code, rep, pp.output()
	}
	for _, c := range []struct {
		args []string
		path string
	}{{[]string{"--direct"}, "direct"}, {nil, "direct"}, {[]string{"--direct=off"}, "relayed"}} { // direct by default
		// Delivery over the path, not the sender's pacing: perf's ticker
		// drops ticks on a starved machine (a loaded runner sent 195 of
		// 400), so every datagram it did send must come back, once, or be
		// a counted drop, the contract's ("every overflow is a counted
		// drop"): perf's (a stall
		// past its flow queue drops the rest of its catch-up burst)
		// or the serve's (a stall of the agent past its reply
		// queue: queue_full in its /status; nfltr 2a040fb1's CI run lost 1
		// of 400 that perf did not count, and the loaded runs
		// 91 of 500 relayed, each one the serve's). Relayed, nothing else
		// is lost; direct, datagrams are RFC 9221 frames, never resent
		// ("direct ones may be lost", "Ordering and loss"), so there the
		// bound is only against a broken path: half of the rest back.
		d0 := serveDrops()
		code, rep, out := perf(c.args...)
		lost := func() int { return rep.Sent - rep.Received - rep.Dropped - (serveDrops() - d0) }
		for end := stalltest.NewDeadline(10 * time.Second); lost() > 0 && !end.Passed(); { // a late reply's drop is counted as the agent reaches it
			time.Sleep(20 * time.Millisecond)
		}
		n := lost()
		delivered := n == 0
		if c.path == "direct" {
			delivered = n >= 0 && rep.Received >= n
		}
		if code != 0 || rep.Path != c.path || rep.Sent == 0 || !delivered || rep.Duplicates != 0 || rep.RTTMax <= 0 {
			t.Errorf("perf --udp %q: exit %d, report %+v, %d lost past the counted drops (the serve's: %d), want path %s, every datagram back or a counted drop (direct: half of the rest back)\n%s", c.args, code, rep, n, serveDrops()-d0, c.path, out)
		}
		if strings.Contains(out, addr) {
			t.Error("perf's output shows the address")
		}
	}

	anon := func(name string, args ...string) *proc {
		c := exec.Command(r.bin, viaFile(t, args)...)
		for _, kv := range r.env("NFLTR_CONFIG=" + filepath.Join(t.TempDir(), "none.json")) {
			if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
				c.Env = append(c.Env, kv)
			}
		}
		return startProc(t, name, c)
	}
	fwdSpec, fwdStatus := statusSock(t)
	fwd := anon("forward --direct", "forward", "--udp", "--direct", "--server", r.httpAddr(), "--log-format", "json", "--listen", "udp:127.0.0.1:0", "--status", fwdSpec, addr)
	la := udpListen(t, fwd)
	for i := range 3 {
		if !echoSize(t, la, 100+i) {
			t.Fatal("no echo through forward --udp --direct")
		}
	}
	fwd.waitFor(t, 30*time.Second, func(string) bool {
		for _, e := range fwd.events("path") {
			if e.Path == "direct" {
				return true
			}
		}
		return false
	})
	for i := range 20 { // on the direct path now
		if !echoSize(t, la, 200+i) {
			t.Fatal("no echo through forward --udp --direct on its direct path")
		}
	}
	// /status counts the datagrams sent direct and the spills: a flow's first datagram rides its open on the stream,
	// the next ones go direct, and one larger than a QUIC packet goes on
	// the stream (a spill).
	one, err := net.Dial("udp", la)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close() //nolint:errcheck
	for i := range 5 {
		if !echoOn(t, one, bytes.Repeat([]byte{'d'}, 100+i)) {
			t.Fatal("no echo on one flow")
		}
	}
	if !echoOn(t, one, bytes.Repeat([]byte{'s'}, 4000)) {
		t.Fatal("no echo of a datagram larger than a packet")
	}
	var fst struct {
		Mappings []struct {
			Datagrams *struct {
				Direct uint64 `json:"direct"`
				Spills uint64 `json:"spills"`
			} `json:"datagrams"`
		} `json:"mappings"`
	}
	getJSON(t, fwdStatus+"/status", &fst)
	if len(fst.Mappings) != 1 || fst.Mappings[0].Datagrams == nil || fst.Mappings[0].Datagrams.Direct == 0 || fst.Mappings[0].Datagrams.Spills == 0 {
		t.Fatalf("forward --udp --direct status %+v, want direct and spilled datagrams counted (serve: %s)", *fst.Mappings[0].Datagrams, getText(t, srvStatus+"/status"))
	}
	fwd.kill()

	for run := range 5 {
		perf := anon("perf --direct", "perf", "--udp", "--direct", "--server", r.httpAddr(), "--time", "60s", "--rate", "50", "--json", addr)
		perf.waitFor(t, 30*time.Second, func(string) bool {
			for _, e := range perf.events("path") {
				if e.Path == "direct" {
					return true
				}
			}
			return false
		})
		start := stalltest.Start(t)
		if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if code := perf.exitCode(t, 30*time.Second); code != 6 || start.Ran() > 10*time.Second {
			t.Fatalf("run %d: the direct flow ended %v after the serve's SIGTERM (exit %d), want exit 6 within 10 s\n%s", run, start.Ran(), code, perf.output())
		}
		_ = p.exitCode(t, 30*time.Second)
		if run < 4 {
			p = serve("--forward", pc.LocalAddr().String(), "--direct", "on")
			p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "nfud/echo") && strings.Contains(out, "SERVICE") })
			if addr = printedAddress(p.output()); addr == "" {
				t.Fatalf("no address printed\n%s", p.output())
			}
		}
	}
}
