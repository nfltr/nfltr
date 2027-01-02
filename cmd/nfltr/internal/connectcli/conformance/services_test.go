// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/machinecred"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/relaytrust/relaytrusttest"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// Services by name: <where>/<service>; a group's (db/pg) picks an instance per open,
// the client checks the group and the service (ALPN), never the machine;
// a machine's (web-1/pg) is that machine's.

// tagged is an echo that first sends tag: which instance served.
func tagged(tag byte) func(net.Conn) {
	return func(c net.Conn) {
		_, _ = c.Write([]byte{tag})
		echo(c)
	}
}

// publishAgent runs `nfltr up` on on's machine with agent name serving
// pg (backend port) in organisation mode (the rules admit group db), published under
// group db, and waits until it is connected; top are more top-level
// lines of its file (health:).
func (r *relay) publishAgent(t *testing.T, on *relay, name string, port int, top ...string) *proc {
	t.Helper()
	cfg := writeFile(t, t.TempDir(), "agent.yaml",
		fmt.Sprintf("agent: %s\n%sservices:\n  pg: { tcp: %d, e2ee: true, publish: db }\n", name, lines(top), port))
	p := startProc(t, "agent "+name, on.nfltr("up", "-c", cfg, "--server", "127.0.0.1:"+strconv.Itoa(r.port), "--http-addr", "https://"+r.httpAddr()))
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, name+"/") })
	return p
}

// TestGroupDial: web-1 and web-2 (group db) publish pg under db; the
// client cli (db) dials db/pg: its opens spread over both, and web-1/pg
// is web-1's alone; the removed form pg@db is a usage error; once web-2's
// agent is killed every new open reaches web-1; mal, a machine of another
// organisation whose certificate also says db, is refused by the
// client's check and excluded, so every open still reaches web-1, and once
// web-1 is gone too the dial is refused naming mal (exit 7). A
// client that is not enrolled is refused before any open (exit 1).
func TestGroupDial(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	c := r.enrolled(t)
	web1 := r.publishAgent(t, r.as(t, "web-1", "web", "db"), "web-1", serve(t, tagged('A')).port())
	web2 := r.publishAgent(t, r.as(t, "web-2", "web", "db"), "web-2", serve(t, tagged('B')).port())

	seen := map[string]int{}
	for range 20 {
		out, _ := c.dialRun(t, "x", 0, "", "db/pg")
		seen[out]++
	}
	if len(seen) != 2 || seen["Ax"] == 0 || seen["Bx"] == 0 {
		t.Fatalf("20 opens of db/pg read %v; want both instances (Ax, Bx)", seen)
	}
	for range 5 {
		if out, _ := c.dialRun(t, "x", 0, "", "web-1/pg"); out != "Ax" {
			t.Fatalf("web-1/pg read %q, want web-1's Ax", out)
		}
	}

	if _, p := r.dialRun(t, "x", 1, "usage", "db/pg"); !strings.Contains(p.output(), "nfltr join") {
		t.Errorf("a plain client's group dial: want the org join hint\n%s", p.output())
	}
	if _, p := c.dialRun(t, "x", 1, "usage", "pg@db"); !strings.Contains(p.output(), "<where>/<service>") {
		t.Errorf("pg@db: want the one form\n%s", p.output())
	}
	c.waitServices(t, "db/pg", 2)
	c.groupMappingInstances(t, "web-1", "web-2")

	web2.kill()
	for i := range 10 {
		if out, _ := c.dialRun(t, "x", 0, "", "db/pg"); out != "Ax" {
			t.Fatalf("open %d after web-2 died read %q, want web-1's Ax", i, out)
		}
	}
	c.waitServices(t, "db/pg", 1)

	// mal: enrolled by another organisation, group db, a relay machine of
	// this account; its agent publishes pg under db as web-1's does.
	other := orgmachinetest.New(t, time.Now())
	dir := filepath.Join(t.TempDir(), "mal")
	other.Enrol(t, orgmachine.Dir(dir), "mal", time.Now(), "db")
	mal := *r
	mal.extra = r.enrol(t, filepath.Join(dir, "config.yaml"), "mal", "admin")
	r.publishAgent(t, &mal, "mal", serve(t, tagged('M')).port())
	for i := range 10 {
		if out, _ := c.dialRun(t, "x", 0, "", "db/pg"); out != "Ax" {
			t.Fatalf("open %d with mal serving read %q, want web-1's Ax", i, out)
		}
	}
	// With web-1 gone mal is the only instance: refused, named (so it was
	// picked, and excluded: the relay then has none to give).
	web1.kill()
	if _, p := c.dialRun(t, "x", 7, "e2ee_pin_mismatch", "db/pg"); !strings.Contains(p.output(), "not a machine of group db serving pg: 1 instance(s) tried: mal (") {
		t.Errorf("db/pg with only mal: want mal named as refused\n%s", p.output())
	}
}

// lines are ls, one per line.
func lines(ls []string) string {
	var b strings.Builder
	for _, l := range ls {
		b.WriteString(l + "\n")
	}
	return b.String()
}

// TestGroupDialHealth: web-2's backend stops: its nfltr up probe marks
// pg down (health label), nfltr services lists that instance down and
// every db/pg open reaches web-1; the backend back on its port, pg is up
// again and the opens spread over both.
func TestGroupDialHealth(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	c := r.enrolled(t)
	health := "health: { interval: 200ms, timeout: 100ms }"
	r.publishAgent(t, r.as(t, "web-1", "web", "db"), "web-1", serve(t, tagged('A')).port(), health)
	b := serve(t, tagged('B'))
	r.publishAgent(t, r.as(t, "web-2", "web", "db"), "web-2", b.port(), health)
	c.waitServicesDown(t, "db/pg", 2, 0)

	b.stop(t)
	c.waitServicesDown(t, "db/pg", 2, 1)
	for i := range 10 {
		if out, _ := c.dialRun(t, "x", 0, "", "db/pg"); out != "Ax" {
			t.Fatalf("open %d with web-2's pg down read %q, want web-1's Ax", i, out)
		}
	}

	b.restart(t, tagged('B'))
	c.waitServicesDown(t, "db/pg", 2, 0)
	seen := map[string]int{}
	for range 20 {
		out, _ := c.dialRun(t, "x", 0, "", "db/pg")
		seen[out]++
	}
	if len(seen) != 2 || seen["Ax"] == 0 || seen["Bx"] == 0 {
		t.Fatalf("20 opens of db/pg after web-2's pg is up read %v; want both instances (Ax, Bx)", seen)
	}
}

// waitServices waits until `nfltr services --json <name>` lists name
// with n instances, all up.
func (r *relay) waitServices(t *testing.T, name string, n int) {
	t.Helper()
	r.waitServicesDown(t, name, n, 0)
}

// waitServicesDown waits until `nfltr services --json <name>` lists name
// with n instances, down of them down.
func (r *relay) waitServicesDown(t *testing.T, name string, n, down int) {
	t.Helper()
	var last string
	for deadline := stalltest.NewDeadline(20 * time.Second); !deadline.Passed(); time.Sleep(200 * time.Millisecond) {
		out, err := r.nfltr("services", "--server", r.httpAddr(), "--json", name).Output()
		last = string(out)
		var rows []struct {
			Name      string
			Instances []struct{ Down bool }
		}
		if err == nil && json.Unmarshal(out, &rows) == nil && len(rows) == 1 && rows[0].Name == name && len(rows[0].Instances) == n {
			d := 0
			for _, i := range rows[0].Instances {
				if i.Down {
					d++
				}
			}
			if d == down {
				return
			}
		}
	}
	t.Fatalf("services %s: want %d instances, %d down, last listing:\n%s", name, n, down, last)
}

// groupMappingInstances runs a connect: mapping to db/pg with a status
// endpoint, opens 10 sessions through it and checks /status names the
// machines they used, among machines, 10 sessions in all.
func (r *relay) groupMappingInstances(t *testing.T, machines ...string) {
	t.Helper()
	statusSpec, base := statusSock(t)
	client := r.startClient(t, fmt.Sprintf("connect:\n  db: { target: db/pg, listen: \"127.0.0.1:0\" }\nstatus: %q\n", statusSpec))
	listen := client.boundPort(t, "db")
	defer client.kill()
	for range 10 {
		nc, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(listen))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = nc.Write([]byte("x"))
		_ = nc.(*net.TCPConn).CloseWrite()
		_ = stalltest.SetReadDeadline(nc, 15*time.Second)
		if got, err := io.ReadAll(nc); err != nil || len(got) != 2 {
			t.Fatalf("db/pg mapping read %q %v", got, err)
		}
		_ = nc.Close()
	}
	resp, err := statusClient.Get(base + "/status")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Mappings []struct {
			Instances []struct {
				Machine  string
				Sessions int
			}
		}
	}
	err = json.NewDecoder(resp.Body).Decode(&doc)
	_ = resp.Body.Close()
	if err != nil || len(doc.Mappings) != 1 {
		t.Fatalf("status %+v %v", doc, err)
	}
	total := 0
	for _, i := range doc.Mappings[0].Instances {
		if !slices.Contains(machines, i.Machine) {
			t.Errorf("instance %q, want one of %v", i.Machine, machines)
		}
		total += i.Sessions
	}
	if total != 10 {
		t.Errorf("instances %+v: %d sessions, want 10", doc.Mappings[0].Instances, total)
	}
}

// TestMachineDialBindsTheService: a relay that routes web-1's pg to
// web-1's vault (another organisation service of the same machine, whose
// certificate is the same) is refused: the session's ALPN names pg, the
// agent serves vault only under vault's (exit 7, nothing delivered). The
// stand-in relay holds its own certificate and forwards to the real relay,
// changing only the open's target; unchanged, the dial goes through.
func TestMachineDialBindsTheService(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	c := r.enrolled(t)
	cfg := writeFile(t, t.TempDir(), "agent.yaml", fmt.Sprintf("agent: web-1\nservices:\n"+
		"  pg: { tcp: %d, e2ee: true }\n  vault: { tcp: %d, e2ee: true }\n",
		serve(t, tagged('P')).port(), serve(t, tagged('V')).port()))
	agent := startProc(t, "agent web-1", r.as(t, "web-1", "web").nfltr("up", "-c", cfg, "--server", "127.0.0.1:"+strconv.Itoa(r.port), "--http-addr", "https://"+r.httpAddr()))
	agent.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, "web-1/") })

	// The stand-in's own way to the relay: the rig's machine certificate
	// (the client's organisation certificate still proves cli end to end).
	rig := machinecred.ForRelay(filepath.Join(r.dir, "rig"), r.httpAddr())
	if rig == nil {
		t.Fatal("the rig holds no certificate")
	}
	nc, err := tls.Dial("tcp", r.httpAddr(), rig.TLSConfig(relaytrust.WithPin(&tls.Config{ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}, r.pin)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nc.Close() })
	up, _, err := dataplane.Upgrade(t.Context(), nc, r.httpAddr(), "", 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = up.Serve(nil) }()
	set := newStandIn(t, up)

	for target, want := range map[string]int{"pg": 0, "vault": 7} {
		t.Run(target, func(t *testing.T) {
			set.swap.Store(target)
			cmd := c.nfltr("pipe", "--server", set.addr, "--cert-sha256", set.pin, "web-1/pg")
			cmd.Stdin = strings.NewReader("x")
			var stdout strings.Builder
			cmd.Stdout = &stdout
			p := startProc(t, "dial", cmd)
			code := p.exitCode(t, 30*time.Second)
			switch {
			case want == 0 && (code != 0 || stdout.String() != "Px"):
				t.Fatalf("through the stand-in: exit %d, read %q; want 0 and Px\n%s", code, stdout.String(), p.output())
			case want == 7 && (code != 7 || stdout.Len() != 0):
				t.Fatalf("pg routed to vault: exit %d, read %q; want 7 and nothing\n%s", code, stdout.String(), p.output())
			}
		})
	}
}

// standIn is a relay that forwards every open to up with its target
// replaced by swap.
type standIn struct {
	addr, pin string
	swap      atomic.Value // string
}

func newStandIn(t *testing.T, up *dataplane.Mux) *standIn {
	t.Helper()
	cert := relaytrusttest.New(t).Kinds[2].Cert
	s := &standIn{pin: relaytrust.Fingerprint(cert.Leaf.Raw)}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if standInNames(w, req, `[{"agent_id":"m-web-1-web-1","services":[{"name":"pg"}]}]`) { // web-1's agent web-1 serves pg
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
		_ = m.Serve(func(open *pb.TCPData, ds *dataplane.Session) {
			defer ds.Close() //nolint:errcheck
			us, err := up.Open(&pb.TCPData{AgentId: open.GetAgentId(), TargetAddr: s.swap.Load().(string), E2Ee: true, Answer: true})
			if err != nil {
				return
			}
			defer us.Close() //nolint:errcheck
			ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if us.Answered(ctx) != nil || ds.Accept() != nil {
				return
			}
			go func() { _, _ = io.Copy(us, ds); _ = us.CloseWrite() }()
			_, _ = io.Copy(ds, us)
			_ = ds.CloseWrite()
		})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	s.addr = srv.Listener.Addr().String()
	return s
}
