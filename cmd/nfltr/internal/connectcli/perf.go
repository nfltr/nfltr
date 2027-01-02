// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/perfcli"
	"github.com/nfltr/nfltr/internal/platform/proxyurl"
	relayagent "github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/dgram"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

const perfUsage = `nfltr perf — measure the path to a perf service

Usage:
  nfltr perf <where>/<service> [--time 10s] [--parallel N] [--direct|--relayed] [--json]
  nfltr perf --address-file <file> [flags]
  nfltr perf --udp <target> [--time 10s] [--rate 50] [--size 160] [--direct] [--json]

The service is a perf sink: nfltr serve <service> --perf (--address
for an nf1... address), or tcp: perf under agent: in the agent's nfltr up
file. perf first measures the idle round trip (20 pings), then uploads on
--parallel sessions for --time while one more session pings every 100 ms
(the round trip under load). It reports the path the sessions took
(relayed, direct, or mixed), throughput, both round trips' p50 and p99,
this process's CPU per MB uploaded, and the bytes that went through the
relay beside all bytes, so the relay bytes a direct path avoided are their
difference.

With --direct (organisation mode or an nf1... address, the service needs
direct: on) the
sessions wait, together at most --open-timeout, for their direct paths
before anything is measured; one never punched is measured relayed (path
relayed or mixed).
--relayed keeps every session on the relay.

With --udp the service is a udp perf sink (nfltr serve <service>
--udp --perf, or udp: perf under agent:, or any udp service in front of a
UDP echo): perf sends --rate datagrams of --size bytes a second on one
association for --time, the sink echoes each, and it reports the path,
loss, reordering, duplicates and the round trip's p50, p99 and max (no
one-way delay: that needs both clocks). With --direct (the service needs
direct: on; a udp perf sink has none yet, a udp: <port> service in front
of an echo does) it waits, at most --open-timeout, for the direct path
first and its datagrams ride it while it holds. A flow that ends before
--time (its association cut) exits 6 (reset) after the report. On a
shared relay it sends at most 64 KiB.

A shared relay (the hosted nfltr.xyz) carries no benchmark bulk: relayed,
perf measures the idle round trip only (a probe of at most 64 KiB) and
reports bulk refused; with --direct a session uploads only while direct
and stops at a fall back to the relay. Bulk relayed numbers come from a
private relay (nfltr relay serve).

stderr carries the session events (path, error) as JSON lines (on a
terminal, only errors, as text: nfltr: <code>: <message>); exit status
as nfltr pipe's (1 usage, 2 auth, 3 not_found, 4 refused, 5 unreachable,
6 reset).

Flags:
`

// perfIdlePings, perfLoadInterval, perfWarmInterval: the idle probe, the
// under-load pinger's cadence (60 s of it within the 64 KiB probe) and
// the unmeasured pings of a session waiting for its direct path.
const (
	perfIdlePings    = 20
	perfLoadInterval = 100 * time.Millisecond
	perfWarmInterval = 100 * time.Millisecond
)

// perfOptions are one perf run's.
type perfOptions struct {
	SessionOptions
	Time     time.Duration
	Parallel int
	Shared   bool // the relay is a shared one: no relayed bulk
}

// PerfCmd implements `nfltr perf`.
func PerfCmd(args []string) int {
	ev := &Events{W: os.Stderr, Format: StderrFormat(os.Stderr)}
	fs := flag.NewFlagSet("nfltr perf", flag.ContinueOnError)
	sf := addSessionFlags(fs)
	sf.stdin = os.Stdin
	dur := fs.Duration("time", 10*time.Second, "upload for this `duration` (at most 60s)")
	parallel := fs.Int("parallel", 1, fmt.Sprintf("upload on this many sessions at once (1-%d)", perfcli.MaxParallel))
	relayed := fs.Bool("relayed", false, "keep every session on the relay (--direct=off)")
	asJSON := fs.Bool("json", false, "print the report as one JSON object")
	udp := fs.Bool("udp", false, "a udp perf sink: send datagrams for --time and report loss, reordering and the round trip")
	rate := fs.Int("rate", 50, fmt.Sprintf("--udp: datagrams per second (1-%d)", perfcli.MaxRate))
	size := fs.Int("size", 160, fmt.Sprintf("--udp: bytes per datagram (%d-%d)", perfcli.DatagramHeader, dgram.MaxDatagram))
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, perfUsage)
		fs.PrintDefaults()
	}
	target, err := cliutil.ParseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		_, code := usageError(ev, err)
		return code
	}
	if err := checkPerfFlags(*dur, *parallel, *relayed, sf); err != nil {
		_, code := usageError(ev, err)
		return code
	}
	if *udp {
		if err := checkUDPPerfFlags(*rate, *size, *parallel); err != nil {
			_, code := usageError(ev, err)
			return code
		}
	}
	if *relayed {
		sf.direct, sf.directSet = relayagent.DirectOff, true
	}
	so, code := sf.options(target, ev)
	if code >= 0 {
		return code
	}
	o := perfOptions{SessionOptions: so, Time: *dur, Parallel: *parallel, Shared: proxyurl.IsHostedRelay(so.relay)}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *udp {
		return runUDPPerf(ctx, o, *rate, *size, *asJSON)
	}
	rep, err := runPerf(ctx, o)
	if err != nil {
		fallback := nfnet.CodeReset
		if errors.Is(err, perfcli.ErrRefused) {
			fallback = nfnet.CodeRefused
		}
		e := o.errorEvent(err, fallback)
		ev.Emit(e)
		return ExitCodes[e.Code]
	}
	if *asJSON {
		b, _ := json.Marshal(rep)
		fmt.Println(string(b))
	} else {
		fmt.Print(rep.Text())
	}
	return 0
}

func checkPerfFlags(dur time.Duration, parallel int, relayed bool, sf *sessionFlags) error {
	switch {
	case dur <= 0 || dur > perfcli.MaxTime:
		return fmt.Errorf("--time %s: want more than 0 and at most %s", dur, perfcli.MaxTime)
	case parallel < 1 || parallel > perfcli.MaxParallel:
		return fmt.Errorf("--parallel %d: want 1 to %d", parallel, perfcli.MaxParallel)
	case relayed && sf.directSet && sf.direct != relayagent.DirectOff:
		return errors.New("--relayed and --direct: give one")
	}
	return nil
}

// perfSession is one open session, its path and its byte count.
type perfSession struct {
	perfcli.Conn
	path  *perfcli.PathLog
	bytes *atomic.Int64
}

func (s perfSession) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	s.bytes.Add(int64(n))
	return n, err
}

func (s perfSession) Write(b []byte) (int, error) {
	n, err := s.Conn.Write(b)
	s.bytes.Add(int64(n))
	return n, err
}

// opener opens one perf session within ctx: the session and its path log.
type opener func(ctx context.Context) (perfcli.Conn, *perfcli.PathLog, error)

// open opens one session.
func (o perfOptions) open(ctx context.Context, op opener, total *atomic.Int64) (perfSession, error) {
	octx, cancel := context.WithTimeout(ctx, o.OpenTimeout)
	defer cancel()
	s, log, err := op(octx)
	if err != nil {
		return perfSession{}, err
	}
	return perfSession{Conn: s, path: log, bytes: total}, nil
}

// settled is closed once s may be measured: at once without a direct
// path asked, else at its first path event (direct, or a punch that
// failed) or when wait ends (one bound for every session of a run: a
// session after a failed punch waits out the pair's backoff silently).
func (o perfOptions) settled(wait context.Context, s perfSession) <-chan struct{} {
	ch := make(chan struct{})
	if o.Dial.Direct == relayagent.DirectOff {
		close(ch)
		return ch
	}
	go func() {
		defer close(ch)
		select {
		case <-s.path.Settled():
		case <-wait.Done():
		}
	}()
	return ch
}

// runPerf runs o on its relay; with direct paths asked the relay bytes
// are the direct client's count of its relayed paths.
func runPerf(ctx context.Context, o perfOptions) (perfcli.Report, error) {
	var logs sync.Map // session id -> *perfcli.PathLog: a path event may come before its Dial returns
	pathLog := func(id string) *perfcli.PathLog {
		l, _ := logs.LoadOrStore(id, perfcli.NewPathLog())
		return l.(*perfcli.PathLog)
	}
	d, err := o.newDialer(func(e nfnet.Event) {
		pathLog(e.Session).Set(e.Path)
		o.Events.Emit(pathEvent(o.target(), e))
	})
	if err != nil {
		return perfcli.Report{}, err
	}
	defer d.Close() //nolint:errcheck
	rep, err := runPerfWith(ctx, o, func(ctx context.Context) (perfcli.Conn, *perfcli.PathLog, error) {
		t, err := o.resolve(ctx)
		if err != nil {
			return nil, nil, err
		}
		c, err := d.DialTarget(ctx, t, o.Dial)
		if err != nil {
			return nil, nil, err
		}
		return c, pathLog(c.Info().Session), nil
	})
	if ds, ok := d.DirectStats(); ok && err == nil {
		rep.RelayBytes = int64(ds.RelayedSent + ds.RelayedReceived)              // #nosec G115 -- byte counters of one run
		rep.BytesTotal = rep.RelayBytes + int64(ds.DirectSent+ds.DirectReceived) // #nosec G115 -- byte counters of one run
	}
	return rep, err
}

// runPerfWith runs o on sessions op opens: the idle probe on the
// pinger, then the load phase.
func runPerfWith(ctx context.Context, o perfOptions, op opener) (perfcli.Report, error) {
	var total atomic.Int64
	rep := perfcli.Report{Target: o.target(), E2EE: o.E2EE, Parallel: o.Parallel, Seconds: o.Time.Seconds(), CPUMsPerMB: -1}
	// Every session is opened and started (both ends' TLS done) at
	// once, so they all settle on their path before the measurement
	// starts (once also to dodge a stall of a session opened after its
	// pair was direct, fixed in the relay SDK).
	bulk := !o.Shared || o.Dial.Direct != relayagent.DirectOff
	n := 1
	if bulk {
		n += o.Parallel
	}
	sessions := make([]perfSession, n)
	defer func() {
		for _, s := range sessions {
			if s.Conn != nil {
				_ = s.Close()
			}
		}
	}()
	var (
		opened  sync.WaitGroup
		pinger  *perfcli.RTT
		uploads = make([]*perfcli.Upload, n-1)
		errs    = make([]error, n)
	)
	for i := range sessions {
		opened.Go(func() {
			s, err := o.open(ctx, op, &total)
			if err != nil {
				errs[i] = err
				return
			}
			sessions[i] = s
			if i == 0 {
				pinger, errs[i] = perfcli.StartRTT(s)
			} else {
				uploads[i-1], errs[i] = perfcli.StartUpload(s)
			}
		})
	}
	opened.Wait()
	for _, err := range errs {
		if err != nil {
			return rep, err
		}
	}
	ls := sessions[0]
	// The pinger pings and every upload's count read is pending while
	// the sessions settle: a session moves only while it is read, and
	// none is read before all are started.
	for _, u := range uploads {
		u.Pend()
	}
	wait, cancelWait := context.WithTimeout(ctx, o.OpenTimeout)
	defer cancelWait()
	all := make(chan struct{})
	go func() {
		defer close(all)
		for _, s := range sessions {
			<-o.settled(wait, s)
		}
	}()
	if err := pinger.Warm(ctx, all, perfWarmInterval); err != nil {
		return rep, err
	}
	rtts, err := pinger.Pings(ctx, perfIdlePings, 10*time.Millisecond)
	if err != nil {
		return rep, err
	}
	rep.RTTIdle = perfcli.RTTStats(rtts)
	if !bulk {
		rep.Bulk = "refused: " + o.relay + " is a shared relay, which carries no benchmark bulk; --direct (organisation mode) or a private relay (nfltr relay serve)"
		rep.Path = perfcli.Paths([]string{ls.path.Last()})
		rep.RelayBytes, rep.BytesTotal = total.Load(), total.Load()
		return rep, nil
	}

	runCtx, cancel := context.WithTimeout(ctx, o.Time)
	defer cancel()
	cpu0 := perfcli.CPUTime()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		stopped  string
		seconds  float64
	)
	note := func(err error, why string) {
		mu.Lock()
		defer mu.Unlock()
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if why != "" {
			stopped = why
		}
	}
	for i, u := range uploads {
		s := sessions[i+1]
		var stop <-chan struct{}
		if o.Shared {
			// Only direct bytes on a shared relay: a session never
			// punched sends none, one that falls back stops.
			if s.path.Last() == relayagent.PathRelayed {
				note(nil, "refused: a session found no direct path, and "+o.relay+" is a shared relay")
				stop = closedChan
			} else {
				stop = s.path.Lost()
			}
		}
		wg.Go(func() {
			n, d, err := u.Run(runCtx, stop)
			if err != nil {
				note(err, "")
				return
			}
			if o.Shared && closed(s.path.Lost()) {
				note(nil, "stopped: a session fell back to "+o.relay+", a shared relay")
			}
			mu.Lock()
			rep.Bytes += n
			seconds = max(seconds, d.Seconds())
			mu.Unlock()
		})
	}
	var load []time.Duration
	wg.Go(func() {
		var err error
		load, err = pinger.Pings(runCtx, int(o.Time/perfLoadInterval), perfLoadInterval)
		if err != nil && runCtx.Err() == nil {
			note(err, "")
		}
	})
	wg.Wait()
	if firstErr != nil {
		return rep, firstErr
	}
	cpu := perfcli.CPUTime() - cpu0
	rep.RTTLoad = perfcli.RTTStats(load)
	var paths []string
	for _, s := range sessions {
		paths = append(paths, s.path.Last())
	}
	rep.Path = perfcli.Paths(paths)
	rep.Bulk = "ok"
	if stopped != "" {
		rep.Bulk = stopped
	}
	if seconds > 0 {
		rep.Seconds = seconds
		rep.MbitPerS = float64(rep.Bytes) * 8 / 1e6 / seconds
	}
	if cpu >= 0 && rep.Bytes > 0 {
		rep.CPUMsPerMB = float64(cpu.Microseconds()) / 1000 / (float64(rep.Bytes) / 1e6)
	}
	rep.RelayBytes, rep.BytesTotal = total.Load(), total.Load()
	return rep, nil
}

var closedChan = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
