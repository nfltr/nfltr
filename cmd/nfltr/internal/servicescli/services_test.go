// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package servicescli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/presenceclient"
	presencev1 "github.com/nfltr/nfltr/relay/proto/nfltr/presence/v1"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// listing is a fleet: db/pg on two machines (one down), web-1's own
// http service, an agent that declares none and one that names no
// machine.
func listing() *presencev1.ListAgentsResponse {
	return &presencev1.ListAgentsResponse{Cursor: "c1", Agents: []*presencev1.Agent{
		{AgentId: "m1-db", Labels: map[string]string{"nfltr.machine": "web-1"}, Services: []*presencev1.Service{{Name: "pg", Kind: "tcp", E2Ee: "e2ee", Group: "db", Direct: "on"}, {Name: "admin", Kind: "http"}}},
		{AgentId: "m2-db", Labels: map[string]string{"nfltr.machine": "web-2"}, Services: []*presencev1.Service{{Name: "pg", Kind: "tcp", E2Ee: "e2ee", Group: "db", Direct: "on", Down: true}}},
		{AgentId: "m3-worker"},
		{AgentId: "m4-old", Services: []*presencev1.Service{{Name: "ssh", Kind: "tcp"}}},
	}}
}

// fakeGet answers List with list and each Watch with the next of watches
// (then waits for ctx).
func fakeGet(list *presencev1.ListAgentsResponse, watches ...*presencev1.WatchResponse) presenceclient.Get {
	return func(ctx context.Context, path string) ([]byte, int, error) {
		var m proto.Message = list
		if strings.HasPrefix(path, presenceclient.EventsPath) {
			if len(watches) == 0 {
				<-ctx.Done()
				return nil, 0, ctx.Err()
			}
			m, watches = watches[0], watches[1:]
		}
		b, err := protojson.Marshal(m)
		return b, http.StatusOK, err
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s:\n%s\nwant:\n%s", name, got, want)
	}
}

// TestServicesListing: the table, one name's instances and the JSON
// (golden), each exit 0.
func TestServicesListing(t *testing.T) {
	for _, c := range []struct {
		golden string
		o      options
	}{
		{"table.txt", options{org: "acme"}},
		{"instances.txt", options{filter: "db/pg"}},
		{"listing.json", options{js: true, org: "acme"}},
	} {
		var out, errOut bytes.Buffer
		c.o.get = fakeGet(listing())
		if code := run(t.Context(), c.o, &out, &errOut); code != 0 {
			t.Fatalf("%s: exit %d (%s)", c.golden, code, errOut.String())
		}
		golden(t, c.golden, out.Bytes())
	}
}

// TestServicesNoneFound: nothing to list, or no instance of the name
// asked for, is exit 3 with the reason.
func TestServicesNoneFound(t *testing.T) {
	for _, c := range []struct {
		list   *presencev1.ListAgentsResponse
		filter string
		want   string
	}{
		{&presencev1.ListAgentsResponse{Cursor: "c"}, "", "no agent online"},
		{listing(), "db/redis", "no instance of db/redis online"},
	} {
		var out, errOut bytes.Buffer
		if code := run(t.Context(), options{get: fakeGet(c.list), filter: c.filter}, &out, &errOut); code != 3 || !strings.Contains(errOut.String(), c.want) {
			t.Fatalf("filter %q: exit %d, stderr %q; want 3, %q", c.filter, code, errOut.String(), c.want)
		}
	}
}

// TestServicesRelayRefused: a relay that refuses the credential is exit 2,
// said as nfltr status says it, with the command that fixes it
// (a revoked machine saw "relay presence: HTTP 401 : unknown machine
// certificate").
func TestServicesRelayRefused(t *testing.T) {
	get := func(context.Context, string) ([]byte, int, error) { return []byte(`{}`), http.StatusUnauthorized, nil }
	var out, errOut bytes.Buffer
	if code := run(t.Context(), options{get: get}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "the relay no longer accepts this machine") || !strings.Contains(errOut.String(), "nfltr login") {
		t.Fatalf("exit %d, want 2 naming the fix (%s)", code, errOut.String())
	}
}

// TestServicesWatch: --watch --json prints the listing as added changes,
// then one line per change: a health label down and up, an agent down, a
// new instance up; a reset lists again.
func TestServicesWatch(t *testing.T) {
	pg := &presencev1.Service{Name: "pg", Kind: "tcp", E2Ee: "e2ee", Group: "db"}
	watches := []*presencev1.WatchResponse{
		{Cursor: "c2", Events: []*presencev1.PresenceEvent{
			{AgentId: "m2-db", Change: &presencev1.PresenceEvent_Labels{Labels: &presencev1.LabelsChanged{Labels: map[string]string{"nfltr.machine": "web-2"}}}},
			{AgentId: "m1-db", Change: &presencev1.PresenceEvent_Labels{Labels: &presencev1.LabelsChanged{Labels: map[string]string{"nfltr.health.pg": "down", "nfltr.machine": "web-1"}}}},
		}},
		{Cursor: "c3", Events: []*presencev1.PresenceEvent{
			{AgentId: "m3-worker", Change: &presencev1.PresenceEvent_Down{Down: &presencev1.AgentDown{}}},
			{AgentId: "m4-db", Change: &presencev1.PresenceEvent_Up{Up: &presencev1.AgentUp{Services: []*presencev1.Service{pg}}}},
		}},
		{Cursor: "c4", Reset_: true},
	}
	ctx, cancel := stalltest.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var out lockedBuffer
	done := make(chan int)
	go func() {
		done <- run(ctx, options{get: fakeGet(listing(), watches...), watch: true, js: true, filter: "", retryAfter: time.Millisecond}, &out, &bytes.Buffer{})
	}()
	var changes []Change
	for ctx.Err() == nil {
		changes = parseChanges(t, out.String())
		if len(changes) >= 13 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d", code)
	}
	var got []string
	for _, c := range changes {
		got = append(got, c.Event+" "+c.Name+" "+c.Instance)
	}
	want := []string{
		"added db/pg m1-db", "added db/pg m2-db", "added m3-worker m3-worker", "added m4-old m4-old", "added web-1/admin m1-db",
		"down db/pg m1-db", "up db/pg m2-db",
		"added db/pg m4-db", "removed m3-worker m3-worker",
		// the reset's listing is the original one again
		"up db/pg m1-db", "down db/pg m2-db", "removed db/pg m4-db", "added m3-worker m3-worker",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("changes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

var timeRe = regexp.MustCompile(`"time":"[^"]*"`)

func parseChanges(t *testing.T, s string) []Change {
	var out []Change
	for line := range strings.Lines(timeRe.ReplaceAllString(s, `"time":""`)) {
		var c Change
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		out = append(out, c)
	}
	return out
}

// lockedBuffer is a bytes.Buffer safe for one writer and one reader.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A relay that does not answer is said with the fix, not as Go's dial
// error; with no certificate the enrol command is the configured relay's.
func TestServicesUnreachableAndUnenrolledNameTheFix(t *testing.T) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(nfltrtestbin.RefusedPort(t)))
	get := func(ctx context.Context, path string) ([]byte, int, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+path, nil)
		_, err := http.DefaultClient.Do(req)
		return nil, 0, err
	}
	var out, errOut bytes.Buffer
	if code := run(t.Context(), options{get: get, relay: addr}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "not running") || strings.Contains(errOut.String(), "dial tcp") {
		t.Fatalf("exit %d: %q", code, errOut.String())
	}
	cfg := filepath.Join(t.TempDir(), "nfltr.json")
	if err := os.WriteFile(cfg, []byte(`{"server":"relay.lan:8443","proxy_url":"https://relay.lan:8444"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NFLTR_CONFIG", cfg)
	errOut.Reset()
	if _, code := parse(nil, &errOut); code != 2 || !strings.Contains(errOut.String(), "nfltr login --relay relay.lan:8443") {
		t.Fatalf("no certificate: exit %d: %q", code, errOut.String())
	}
}

// An earlier change (nfltr-relay's spec/MachineAuth.tla RenewalBeforeExpiry,
// mutant keeper-not-run): nfltr services --watch runs for hours on this
// machine's certificate, so it renews it while it watches.
func TestServicesWatchRenewsTheMachineCertificate(t *testing.T) {
	machinetest.EnrolledGuard(t)
	o, code := parse([]string{"--watch"}, &bytes.Buffer{})
	if code >= 0 || o.machine == nil {
		t.Fatalf("parse --watch: exit %d, machine %v", code, o.machine)
	}
	ctx, cancel := context.WithCancel(t.Context())
	o.get = fakeGet(listing())
	done := make(chan int)
	go func() { done <- run(ctx, o, &lockedBuffer{}, &bytes.Buffer{}) }()
	for deadline := stalltest.NewDeadline(5 * time.Second); !o.machine.Renewing(); time.Sleep(10 * time.Millisecond) {
		if deadline.Passed() {
			t.Fatal("the watch did not renew the machine certificate")
		}
	}
	cancel()
	<-done
}
