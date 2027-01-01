// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// The commands over the Fleet API: the relay's redirect to its dashboard host
// (the same port, the request unchanged) is followed with the key; a machine is named by name or id; a
// refusal is the service's own words and exit 1; bad usage is exit 2.
func TestMachines(t *testing.T) {
	var got []string
	admin := true
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name, port, _ := net.SplitHostPort(r.Host); name != "dashboard.relay.test" {
			http.Redirect(w, r, "https://dashboard.relay.test:"+port+r.URL.Path, http.StatusTemporaryRedirect)
			return
		}
		if !admin {
			http.Error(w, "admin_required: an admin's or the owner's machine", http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
		switch {
		case r.Method == http.MethodGet && r.URL.Path == machinesPath:
			_, _ = w.Write([]byte(`{"machines":[{"id":"m-aaaaaaaaaaaaaaaaaaaaaaaaaa","group":"default","name":"hub","admin":true},{"id":"m-bbbbbbbbbbbbbbbbbbbbbbbbbb","group":"default","name":"box1"}],"groups":[{"name":"default","machines":2}],"rules":[{"id":"r1","from_group":"ci","to_group":"default","actions":["dial"]}]}`))
		case strings.HasSuffix(r.URL.Path, "/rename") && strings.Contains(string(body), `"taken"`):
			http.Error(w, "a machine of this account has that name", http.StatusConflict)
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()
	namesOnLoopback(t)
	machinetest.Enrolled(t, "nfltr.xyz")
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
	env := map[string]string{"NFLTR_PROXY_URL": strings.Replace(srv.URL, "127.0.0.1", "relay.test", 1)}
	getenv := func(k string) string { return env[k] }
	run := func(f func([]string, func(string) string, io.Writer, io.Writer) int, args ...string) (string, int) {
		var out bytes.Buffer
		code := f(args, getenv, &out, &out)
		return out.String(), code
	}

	if out, code := run(machinesRun); code != 0 || !strings.Contains(out, "box1") || !strings.Contains(out, "m-bbbbbbbbbbbbbbbbbbbbbbbbbb") ||
		!strings.Contains(out, "ADMIN true: its person is the owner or an admin") {
		t.Fatalf("list: %d %s", code, out)
	}
	out, _ := run(machinesRun, "list", "--json")
	var ms []machine
	if err := json.Unmarshal([]byte(out), &ms); err != nil || len(ms) != 2 || !ms[0].Admin {
		t.Fatalf("list --json: %v %s", err, out)
	}
	got = nil
	for _, args := range [][]string{
		{"rename", "box1", "box2"},
		{"revoke", "box1"},
	} {
		if out, code := run(machinesRun, args...); code != 0 {
			t.Fatalf("%v: %d %s", args, code, out)
		}
	}
	for i, want := range []string{
		`POST /api/v1/dashboard/machines/m-bbbbbbbbbbbbbbbbbbbbbbbbbb/rename {"name":"box2"}`,
		`DELETE /api/v1/dashboard/machines/m-bbbbbbbbbbbbbbbbbbbbbbbbbb `,
	} {
		idx := map[int]int{0: 1, 1: 3}[i]
		if len(got) <= idx || strings.TrimSpace(got[idx]) != strings.TrimSpace(want) {
			t.Fatalf("requests %q, want %q at %d", got, want, idx)
		}
	}
	if out, code := run(machinesRun, "rename", "box1", "taken"); code != 1 || !strings.Contains(out, "409") || !strings.Contains(out, "has that name") {
		t.Fatalf("a taken name: %d %s", code, out)
	}
	if out, code := run(machinesRun, "revoke", "desk"); code != 1 || !strings.Contains(out, `no machine "desk"`) {
		t.Fatalf("an unknown machine: %d %s", code, out)
	}
	if _, code := run(machinesRun, "rename", "box1"); code != 2 {
		t.Fatal("bad usage is exit 2")
	}

	admin = false
	if out, code := run(machinesRun); code != 1 || !strings.Contains(out, "admin_required") {
		t.Fatalf("a member's machine: %d %s", code, out)
	}
}

// namesOnLoopback makes every name resolve to 127.0.0.1 until t ends: a
// relay and its dashboard host are two names on one port.
func namesOnLoopback(t *testing.T) {
	saved := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = saved })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		c, dns := net.Pipe() // no PacketConn: a message follows its length, as over TCP
		go func() {
			defer dns.Close() //nolint:errcheck
			var size [2]byte
			if _, err := io.ReadFull(dns, size[:]); err != nil {
				return
			}
			query := make([]byte, binary.BigEndian.Uint16(size[:]))
			var m dnsmessage.Message
			if _, err := io.ReadFull(dns, query); err != nil || m.Unpack(query) != nil {
				return
			}
			q := m.Questions[0]
			m.Response, m.Additionals = true, nil
			if q.Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class},
					Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
				}}
			}
			answer, err := m.Pack()
			if err != nil {
				return
			}
			_, _ = dns.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
		}()
		return c, nil
	}}
}
