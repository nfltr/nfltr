// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	crand "crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// perfReport is nfltr perf --json's report, the fields the campaign reads.
type perfReport struct {
	Target     string          `json:"target"`
	Path       string          `json:"path"`
	E2EE       bool            `json:"e2ee"`
	Parallel   int             `json:"parallel"`
	Bulk       string          `json:"bulk"`
	Bytes      int64           `json:"bytes"`
	MbitPerS   float64         `json:"mbit_per_s"`
	RTTIdle    struct{ N int } `json:"rtt_idle"`
	RTTLoad    struct{ N int } `json:"rtt_load"`
	CPU        float64         `json:"client_cpu_ms_per_mb"`
	RelayBytes int64           `json:"relay_bytes"`
	BytesTotal int64           `json:"bytes_total"`
}

// perf runs nfltr perf on r and returns its exit code, report and output.
func (r *relay) perf(t *testing.T, args ...string) (int, perfReport, string) {
	t.Helper()
	p, code := finished(t, 60*time.Second, func() *proc {
		return startProc(t, "perf", r.nfltr(append([]string{"perf", "--server", r.httpAddr(), "--json"}, args...)...))
	})
	var rep perfReport
	out := p.output()
	for l := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(l, `{"target"`) {
			if err := json.Unmarshal([]byte(l), &rep); err != nil {
				t.Fatalf("perf report %q: %v", l, err)
			}
		}
	}
	return code, rep, out
}

// TestPerf: an
// agent's tcp: perf sink measured through a private relay, relayed (plain,
// account mode) and on a direct path (organisation mode, direct: true);
// the report's shape; a service that is no perf sink refused (exit 4).
func TestPerf(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	echoSvc := serve(t, echo)
	r.startE2EEAgent(t, "plab", map[string]string{"perf": "{ tcp: perf, e2ee: false }", "echo": fmt.Sprintf("{ tcp: %d, e2ee: false }", echoSvc.port())}, "")

	code, rep, out := r.perf(t, "plab/perf", "--time", "2s", "--parallel", "2")
	if code != 0 || rep.Path != "relayed" || rep.E2EE || rep.Parallel != 2 || rep.Bulk != "ok" || rep.Bytes <= 0 || rep.MbitPerS <= 0 ||
		rep.RTTIdle.N != 20 || rep.RTTLoad.N == 0 || rep.RelayBytes != rep.BytesTotal || rep.BytesTotal < rep.Bytes {
		t.Errorf("relayed perf: exit %d, report %+v\n%s", code, rep, out)
	}
	if code, _, out := r.perf(t, "plab/echo", "--time", "1s"); code != 4 || !strings.Contains(out, `"code":"refused"`) {
		t.Errorf("perf of an echo service: exit %d, want 4 refused\n%s", code, out)
	}

	r.startE2EEAgent(t, "dlab", map[string]string{"perf": "{ tcp: perf, e2ee: true, direct: true }"}, "")
	code, rep, out = r.enrolled(t).perf(t, "dlab/perf", "--time", "2s", "--direct", "--parallel", "3")
	if code != 0 || !rep.E2EE || rep.Bulk != "ok" || rep.Bytes <= 0 {
		t.Fatalf("direct perf: exit %d, report %+v\n%s", code, rep, out)
	}
	t.Logf("direct: %+v", rep)
	if rep.Path != "direct" || rep.RelayBytes >= rep.BytesTotal/10 {
		t.Errorf("direct perf: path %s, relay bytes %d of %d, want direct with the bulk off the relay\n%s", rep.Path, rep.RelayBytes, rep.BytesTotal, out)
	}
	code, rep, out = r.enrolled(t).perf(t, "dlab/perf", "--time", "1s", "--relayed")
	if code != 0 || rep.Path != "relayed" || rep.RelayBytes != rep.BytesTotal {
		t.Errorf("--relayed perf in organisation mode: exit %d, report %+v\n%s", code, rep, out)
	}
}

// TestPerfLoopbackCampaign is the private loopback relay's part of the
// perf campaign nfltr perf relayed plain, relayed and direct in
// organisation mode, 1 and 8 upload sessions, 10 s each, one report per
// line into $CONNECT_CONFORMANCE_OUT/perf-loopback.jsonl. A measurement,
// run only when that is set; TestPerf holds the claims.
func TestPerfLoopbackCampaign(t *testing.T) {
	out := os.Getenv("CONNECT_CONFORMANCE_OUT")
	if out == "" {
		t.Skip("a measurement: CONNECT_CONFORMANCE_OUT=<dir> records it")
	}
	r := startRelay(t)
	r.startE2EEAgent(t, "plab", map[string]string{"perf": "{ tcp: perf, e2ee: false }"}, "")
	r.startE2EEAgent(t, "dlab", map[string]string{"perf": "{ tcp: perf, e2ee: true, direct: true }"}, "")
	var lines []string
	for _, row := range []struct {
		name string
		on   *relay
		args []string
	}{
		{"relayed-plain", r, []string{"plab/perf"}},
		{"relayed-org", r.enrolled(t), []string{"dlab/perf", "--relayed"}},
		{"direct-org", r.enrolled(t), []string{"dlab/perf", "--direct"}},
	} {
		for _, n := range []string{"1", "8"} {
			code, rep, o := row.on.perf(t, append(row.args, "--time", "10s", "--parallel", n, "--open-timeout", "20s")...)
			if code != 0 || rep.Bulk != "ok" {
				t.Errorf("%s x%s: exit %d %+v\n%s", row.name, n, code, rep, o)
				continue
			}
			for l := range strings.SplitSeq(o, "\n") {
				if l = strings.TrimSpace(l); strings.HasPrefix(l, `{"target"`) {
					lines = append(lines, `{"row":"`+row.name+`",`+l[1:])
				}
			}
			t.Logf("%s x%s: %s %.0f Mbit/s, relay bytes %d of %d", row.name, n, rep.Path, rep.MbitPerS, rep.RelayBytes, rep.BytesTotal)
		}
	}
	if err := os.WriteFile(filepath.Join(out, "perf-loopback.jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestCatPerfCpCampaign is the measurement of nfltr perf and
// nfltr cp on a private loopback relay rounds that interleave perf relayed plain,
// perf relayed in organisation mode (1 upload session, 10 s each) and a cp
// of a 200 MiB random file to a --recv service, so machine load affects every
// row alike. One line per run into $CONNECT_CONFORMANCE_OUT/cat-campaign.jsonl
// (CAT_CAMPAIGN_ROUNDS, default 5); medians in the log. A measurement, run only
// when that is set; TestPerf and TestCatExecAndCp hold the claims.
func TestCatPerfCpCampaign(t *testing.T) {
	out := os.Getenv("CONNECT_CONFORMANCE_OUT")
	if out == "" {
		t.Skip("a measurement: CONNECT_CONFORMANCE_OUT=<dir> records it")
	}
	rounds := 5
	if n, err := strconv.Atoi(os.Getenv("CAT_CAMPAIGN_ROUNDS")); err == nil && n > 0 {
		rounds = n
	}
	r := startRelay(t)
	r.startE2EEAgent(t, "plab", map[string]string{"perf": "{ tcp: perf, e2ee: false }"}, "")
	r.startE2EEAgent(t, "dlab", map[string]string{"perf": "{ tcp: perf, e2ee: true }"}, "")
	web, cli := r.as(t, "web", "web"), r.as(t, "cli", "db")
	inbox := t.TempDir()
	cmd := web.nfltr("serve", "inbox", "--agent", "inbox", "--e2ee", "--recv", inbox, "--server", "127.0.0.1:"+strconv.Itoa(r.port))
	cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr())
	startProc(t, "serve inbox", cmd).waitFor(t, 30*time.Second, func(o string) bool { return strings.Contains(o, "inbox/inbox") })

	const size = 200 << 20
	src := t.TempDir()
	body := make([]byte, size)
	if _, err := crand.Read(body); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "big.bin"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	var lines []string
	rates := map[string][]float64{}
	for i := 1; i <= rounds; i++ {
		for _, row := range []struct {
			name string
			on   *relay
			args []string
		}{
			{"perf-relayed-plain", r, []string{"plab/perf"}},
			{"perf-relayed-org", cli, []string{"dlab/perf", "--relayed"}},
		} {
			code, rep, o := row.on.perf(t, append(row.args, "--time", "10s", "--parallel", "1", "--open-timeout", "20s")...)
			if code != 0 || rep.Bulk != "ok" {
				t.Fatalf("%s round %d: exit %d %+v\n%s", row.name, i, code, rep, o)
			}
			for l := range strings.SplitSeq(o, "\n") {
				if l = strings.TrimSpace(l); strings.HasPrefix(l, `{"target"`) {
					lines = append(lines, fmt.Sprintf(`{"row":%q,"round":%d,%s`, row.name, i, l[1:]))
				}
			}
			rates[row.name] = append(rates[row.name], rep.MbitPerS)
		}
		// A fresh name per round (recv refuses an existing one): a hard link.
		name := fmt.Sprintf("big-%d.bin", i)
		if err := os.Link(filepath.Join(src, "big.bin"), filepath.Join(src, name)); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		p := startProc(t, "cp", cli.nfltr("cp", "--server", r.httpAddr(), filepath.Join(src, name), "web/inbox"))
		code := p.exitCode(t, 5*time.Minute)
		sec := time.Since(start).Seconds()
		st, err := os.Stat(filepath.Join(inbox, name))
		if code != 0 || err != nil || st.Size() != size {
			t.Fatalf("cp round %d: exit %d, received %v %v\n%s", i, code, st, err, p.output())
		}
		mbit := float64(size) * 8 / 1e6 / sec
		lines = append(lines, fmt.Sprintf(`{"row":"cp-org-200MiB","round":%d,"bytes":%d,"seconds":%.3f,"mbit_per_s":%.1f}`, i, size, sec, mbit))
		rates["cp-org-200MiB"] = append(rates["cp-org-200MiB"], mbit)
		_ = os.Remove(filepath.Join(inbox, name)) // keep the disk use at one copy
		_ = os.Remove(filepath.Join(src, name))
	}
	for _, k := range slices.Sorted(maps.Keys(rates)) {
		v := slices.Sorted(slices.Values(rates[k]))
		t.Logf("%s: median %.0f Mbit/s over %d runs (min %.0f, max %.0f)", k, v[len(v)/2], len(v), v[0], v[len(v)-1])
	}
	if err := os.WriteFile(filepath.Join(out, "cat-campaign.jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}
