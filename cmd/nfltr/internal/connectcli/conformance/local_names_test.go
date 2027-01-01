// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"context"
	"io"
	"net"
	"regexp"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

var (
	localDNSRe  = regexp.MustCompile(`dns (127\.0\.0\.1:[0-9]+)`)
	localOrgRe  = regexp.MustCompile(`\*\.([a-z0-9-]+)\.nfltr\.internal`)
	localAddrRe = regexp.MustCompile(`local names: pg\.db\.[a-z0-9-]+\.nfltr\.internal -> ([0-9.]+:[0-9]+)`)
)

// TestLocalNames: the client's nfltr up with local_names:
// answers pg.db.<org>.nfltr.internal, asked of its own stub (never the
// host's resolver, which the test leaves alone), with an address where a
// listener already serves db/pg; a connection there is a session to the
// group's instance, web-1's backend, admitted as any db/pg session.
func TestLocalNames(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	c := r.enrolled(t)
	r.publishAgent(t, r.as(t, "web-1", "web", "db"), "web-1", serve(t, tagged('A')).port())
	c.waitServices(t, "db/pg", 1)
	cfg := writeFile(t, t.TempDir(), "names.yaml", "local_names: 127.0.0.1:0\n")
	p := startProc(t, "names", c.nfltr("up", "-c", cfg, "--http-addr", "https://"+r.httpAddr()))
	p.waitFor(t, 30*time.Second, func(out string) bool { return localDNSRe.MatchString(out) && localOrgRe.MatchString(out) })
	dns, org := localDNSRe.FindStringSubmatch(p.output())[1], localOrgRe.FindStringSubmatch(p.output())[1]

	ctx, cancel := stalltest.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", dns)
	}}
	ips, err := res.LookupHost(ctx, "pg.db."+org+".nfltr.internal")
	if err != nil || len(ips) != 1 {
		t.Fatalf("lookup: %v %v\n%s", ips, err, p.output())
	}
	p.waitFor(t, 10*time.Second, func(out string) bool { return localAddrRe.MatchString(out) })
	addr := localAddrRe.FindStringSubmatch(p.output())[1]
	if host, _, _ := net.SplitHostPort(addr); host != ips[0] {
		t.Fatalf("answered %s, listener at %s", ips[0], addr)
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	_ = stalltest.SetDeadline(conn, 20*time.Second)
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "Ax" {
		t.Fatalf("through the local name read %q %v, want web-1's Ax\n%s", got, err, p.output())
	}
	if _, err := res.LookupHost(ctx, "redis.db."+org+".nfltr.internal"); err == nil {
		t.Errorf("a service nobody serves resolved")
	}
}
