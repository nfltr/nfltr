// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/internal/platform/sockdir"
)

// TestHints runs grpc-go applications through connect: mappings, each
// doing one thing a hint names (docs/guides/connect-sidecar.md "Hints")
// beside one that does it right, and reads /status and /metrics: every
// hint appears on its mapping only. The application's own TLS is opaque
// (no hints), inspect: false is off.
func TestHints(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	svc := &echoService{ctxErrs: make(chan error, 256)}
	plain := startGRPC(t, svc, nil)
	cert, pool := selfSignedCert(t, "grpc.conformance.test")
	tlsSrv := startGRPC(t, svc, credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	// startGRPC's server pings every second, which a client counts as
	// activity: its keepalive would never ping. quiet does not ping.
	quietLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	quiet := grpc.NewServer(grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: time.Second, PermitWithoutStream: true}))
	quiet.RegisterService(svc.desc(), svc)
	go func() { _ = quiet.Serve(quietLn) }()
	t.Cleanup(quiet.Stop)
	r.startAgent(t, "home", map[string]int{"grpc": port(plain), "grpctls": port(tlsSrv), "quiet": port(quietLn)})

	// The mappings listen on sockets in a directory of this test's own: a
	// loopback port it got could be one another test's client still
	// redials (TestHints in make ci: a TLS client's 1490 bytes, once a
	// second, made nodl's inspection opaque).
	names := []string{"ka", "noka", "nodl", "dl", "percall", "reuse", "stall", "read", "tls", "off"}
	dir := sockdir.Make(t)
	sock := func(name string) string { return filepath.Join(dir, name+".sock") }
	var b strings.Builder
	b.WriteString("connect:\n")
	for _, name := range names {
		target, extra := "home/grpc", ""
		switch name {
		case "tls":
			target = "home/grpctls"
		case "ka", "noka":
			target = "home/quiet"
		case "off":
			extra = ", inspect: false"
		}
		fmt.Fprintf(&b, "  %s: { target: %s, listen: \"unix:%s\"%s }\n", name, target, sock(name), extra)
	}
	statusSpec, base := statusSock(t)
	fmt.Fprintf(&b, "status: %q\n", statusSpec)
	r.startClient(t, b.String())
	addr := func(name string) string { return "unix://" + sock(name) }
	noKeepalive := grpc.WithKeepaliveParams(keepalive.ClientParameters{})
	call := func(cc *grpc.ClientConn, deadline bool) {
		t.Helper()
		ctx := context.Background()
		if deadline { // a hang bound: starved, one call through the relay took over 10 s
			ctx = ctxT(t, time.Minute)
		}
		if _, err := echoCall(ctx, cc, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}

	// Keepalive: a 10 s client keepalive on an idle channel against none.
	start := time.Now()
	call(newClient(t, addr("ka"), nil), true)
	call(newClient(t, addr("noka"), nil, noKeepalive), true)

	// Deadlines.
	nodl, dl := newClient(t, addr("nodl"), nil, noKeepalive), newClient(t, addr("dl"), nil, noKeepalive)
	for range 5 {
		call(nodl, false)
		call(dl, true)
	}

	// A channel per call against one channel for all.
	perCall := func() {
		for range 12 {
			cc := newClient(t, addr("percall"), nil, noKeepalive)
			call(cc, true)
			_ = cc.Close()
		}
	}
	perCall()
	reuse := newClient(t, addr("reuse"), nil, noKeepalive)
	for range 12 {
		call(reuse, true)
	}

	// A stream whose echoes the application does not read, against one
	// that reads them (a static 64 KiB window: no BDP growth).
	chat := func(name string, read bool) {
		cc := newClient(t, addr(name), nil, noKeepalive, grpc.WithInitialWindowSize(1<<16), grpc.WithInitialConnWindowSize(1<<16))
		st, err := cc.NewStream(ctxT(t, 60*time.Second), &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, "/"+svcName+"/Chat")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for range 8 {
				if st.SendMsg(wrapperspb.Bytes(make([]byte, 64<<10))) != nil {
					return
				}
				if read && st.RecvMsg(new(wrapperspb.BytesValue)) != nil {
					return
				}
			}
		}()
	}
	chat("stall", false)
	chat("read", true)

	// The application's own TLS, and inspection off: calls without deadlines.
	tlsCC := newClient(t, addr("tls"), credentials.NewTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}),
		grpc.WithAuthority("grpc.conformance.test"), noKeepalive)
	call(tlsCC, false)
	call(newClient(t, addr("off"), nil, noKeepalive), false)

	// /status until every hint this test causes is there (ka's second idle
	// ping comes 20 s after its call, the stall's count after 5 s), not a
	// fixed time a starved machine outlasts; the bound only catches
	// a hint that never comes.
	cases := []struct{ pos, neg, kind, key string }{
		{"ka", "noka", "client_keepalive", "idle_pings_under_15s"},
		{"nodl", "dl", "no_deadline", "calls_without_deadline"},
		{"percall", "reuse", "connection_per_call", "short_sessions_in_burst"},
		{"stall", "read", "app_not_reading", "stalls"},
	}
	var rows map[string]connectcli.MappingStatus
	hint := func(name, kind string) *connectcli.Hint {
		for _, h := range rows[name].Hints {
			if h.Kind == kind {
				return &h
			}
		}
		return nil
	}
	for deadline := start.Add(2 * time.Minute); ; time.Sleep(time.Second) {
		var doc struct{ Mappings []connectcli.MappingStatus }
		getJSON(t, base+"/status", &doc)
		rows = map[string]connectcli.MappingStatus{}
		for _, m := range doc.Mappings {
			rows[m.Name] = m
		}
		all := true
		for _, c := range cases {
			if h := hint(c.pos, c.kind); h == nil || h.Evidence[c.key] < 1 {
				all = false
			}
		}
		if all || time.Now().After(deadline) {
			break
		}
		if hint("percall", "connection_per_call") == nil {
			// A starved machine closes some sessions later than one
			// call's (TestHints, make ci at load 16): call again.
			perCall()
		}
	}
	for _, c := range cases {
		if h := hint(c.pos, c.kind); h == nil || h.Evidence[c.key] < 1 || h.Message == "" || h.FirstSeen == "" || h.LastSeen == "" {
			t.Errorf("%s: %s hint %+v, want evidence %s (row %+v)", c.pos, c.kind, h, c.key, rows[c.pos])
		}
		if h := hint(c.neg, c.kind); h != nil {
			t.Errorf("%s: %s hint %+v, want none", c.neg, c.kind, h)
		}
		if rows[c.pos].Inspect != "h2c" || rows[c.neg].Inspect != "h2c" {
			t.Errorf("%s/%s: inspect %q/%q, want h2c", c.pos, c.neg, rows[c.pos].Inspect, rows[c.neg].Inspect)
		}
	}
	if h := hint("nodl", "no_deadline"); h != nil && (h.Share != 1 || len(h.TopPaths) != 1 || h.TopPaths[0].Path != "/"+svcName+"/Echo" || h.TopPaths[0].Calls != 5) {
		t.Errorf("nodl: share and top paths %+v", h)
	}
	if g := rows["nodl"].GRPC; g == nil || g.Calls != 5 || g.CallsWithoutDeadline != 5 || g.Status["OK"] != 5 {
		t.Errorf("nodl: grpc counts %+v", g)
	}
	for name, want := range map[string]string{"tls": "opaque", "off": "off"} {
		if m := rows[name]; m.Inspect != want || len(m.Hints) != 0 || m.GRPC != nil {
			t.Errorf("%s: inspect %q hints %+v grpc %+v, want %s and nothing else", name, m.Inspect, m.Hints, m.GRPC, want)
		}
	}

	metrics := getText(t, base+"/metrics")
	for _, want := range []string{
		`nfltr_connect_hint_evidence_total{kind="no_deadline",mapping="nodl"} 5`,
		`nfltr_connect_hint_evidence_total{kind="app_not_reading",mapping="stall"} 1`,
		`nfltr_connect_grpc_status_total{code="OK",mapping="nodl"} 5`,
		`nfltr_connect_grpc_calls_total{mapping="dl"} 5`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	if strings.Contains(metrics, svcName) || strings.Contains(metrics, `grpc_calls_total{mapping="off"}`) {
		t.Error("/metrics carries a path, or counts an uninspected mapping")
	}
}

// TestInspectCost measures what the HTTP/2 inspection costs a gRPC
// application through a mapping on this machine: Chat echoing 1 MiB
// messages (64 MiB through the sidecar per round) and the round trip of a
// small unary call, inspection on and off, interleaved over rounds. It
// asserts only that both work; the numbers are logged and, with
// CONNECT_CONFORMANCE_OUT set, written there as inspect-cost.json.
func TestInspectCost(t *testing.T) {
	parallelUnlessMeasured(t)
	r := startRelay(t)
	svc := &echoService{ctxErrs: make(chan error, 256)}
	plain := startGRPC(t, svc, nil)
	r.startAgent(t, "home", map[string]int{"grpc": port(plain)})
	client := r.startClient(t, "connect:\n  on: { target: home/grpc, listen: \"127.0.0.1:0\" }\n  off: { target: home/grpc, listen: \"127.0.0.1:0\", inspect: false }\n")
	on, off := client.boundPort(t, "on"), client.boundPort(t, "off")
	clients := map[string]*grpc.ClientConn{
		"on":  newClient(t, "127.0.0.1:"+strconv.Itoa(on), nil),
		"off": newClient(t, "127.0.0.1:"+strconv.Itoa(off), nil),
	}
	msg := wrapperspb.Bytes(make([]byte, 1<<20))
	throughput := func(cc *grpc.ClientConn) float64 {
		st, err := cc.NewStream(ctxT(t, 60*time.Second), &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, "/"+svcName+"/Chat")
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		for range 32 {
			if err := st.SendMsg(msg); err != nil {
				t.Fatal(err)
			}
			if err := st.RecvMsg(new(wrapperspb.BytesValue)); err != nil {
				t.Fatal(err)
			}
		}
		_ = st.CloseSend()
		return 64 / time.Since(start).Seconds()
	}
	roundTrips := func(cc *grpc.ClientConn) []time.Duration {
		ds := make([]time.Duration, 0, 500)
		for range 500 {
			start := time.Now()
			if _, err := echoCall(ctxT(t, 10*time.Second), cc, []byte("x")); err != nil {
				t.Fatal(err)
			}
			ds = append(ds, time.Since(start))
		}
		return ds
	}
	for _, cc := range clients { // warm: the session open, BDP growth
		throughput(cc)
		roundTrips(cc)
	}
	mbps := map[string][]float64{}
	rtts := map[string][]time.Duration{}
	for range 6 {
		for _, mode := range []string{"on", "off"} {
			mbps[mode] = append(mbps[mode], throughput(clients[mode]))
			rtts[mode] = append(rtts[mode], roundTrips(clients[mode])...)
		}
	}
	result := map[string]any{}
	for _, mode := range []string{"on", "off"} {
		slices.Sort(mbps[mode])
		slices.Sort(rtts[mode])
		ds := rtts[mode]
		med := (mbps[mode][2] + mbps[mode][3]) / 2
		t.Logf("inspect %-3s: Chat 64 MiB at %.0f MiB/s (median of 6, min %.0f max %.0f); unary round trip p50 %s p99 %s",
			mode, med, mbps[mode][0], mbps[mode][5], ds[len(ds)/2], ds[len(ds)*99/100])
		result[mode] = map[string]any{"mib_per_s_median": med, "mib_per_s": mbps[mode], "rtt_p50_us": ds[len(ds)/2].Microseconds(), "rtt_p99_us": ds[len(ds)*99/100].Microseconds()}
	}
	if out := os.Getenv("CONNECT_CONFORMANCE_OUT"); out != "" {
		b, _ := json.MarshalIndent(result, "", "  ")
		if err := os.WriteFile(filepath.Join(out, "inspect-cost.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
