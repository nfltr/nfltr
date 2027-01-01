// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/send/xfer"
)

var (
	transferMB = flag.Int("transfer-mb", 256, "BenchmarkDirectCPU: MiB per transfer")
	benchK     = flag.String("bench-k", "1", "BenchmarkDirectCPU, BenchmarkRelayedCPU: the --connections of their sub-benchmarks, in order (k=<n>)")
)

func cpuTime() time.Duration {
	var r syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &r)
	return time.Duration(r.Utime.Nano() + r.Stime.Nano())
}

// BenchmarkDirectCPU: one file of -transfer-mb, served with no account and
// received over the direct path (loopback), sender and receiver in this
// process, over -bench-k's --connections in turn (k=<n>, a relay each:
// anonymous listens are rate limited); reports both ends' CPU seconds per
// GiB (getrusage) and the rate.
// bench/cpu/netem.sh runs two builds of it interleaved behind netem, so a CPU difference between builds is measured, not inferred
// from cloud runs on different machines.
func BenchmarkDirectCPU(b *testing.B) { benchCPU(b, nfnet.DirectOn) }

// BenchmarkRelayedCPU: BenchmarkDirectCPU through the relay (the sender
// has the relay's key, the receiver direct off): the relayed path's
// pathswitch session over the agent link.
func BenchmarkRelayedCPU(b *testing.B) { benchCPU(b, nfnet.DirectOff) }

func benchCPU(b *testing.B, mode nfnet.DirectMode) {
	dir := filepath.Join(b.TempDir(), "offer")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		b.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "big"))
	if err != nil {
		b.Fatal(err)
	}
	rng, buf := rand.NewChaCha8([32]byte{1}), make([]byte, 1<<20)
	for range *transferMB {
		_, _ = rng.Read(buf)
		if _, err := f.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	src, err := xfer.NewSource([]string{dir})
	if err != nil {
		b.Fatal(err)
	}
	for _, ks := range strings.Split(*benchK, ",") {
		k, err := strconv.Atoi(ks)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("k="+ks, func(b *testing.B) { transferCPU(b, anonRelay(b, true), src, mode, k) })
	}
}

// transferCPU is one sub-benchmark of benchCPU: k sessions at once.
func transferCPU(b *testing.B, r *relaycoretest.Relay, src *xfer.Source, mode nfnet.DirectMode, k int) {
	cfg := nfnet.Config{Relay: "relay.test", AgentRelay: r.GRPC, Plaintext: true}
	if mode == nfnet.DirectOff {
		cfg.Token = r.Key
	}
	var cpu, wall time.Duration
	stages := map[string]float64{}
	for b.Loop() {
		c0, w0 := cpuTime(), time.Now()
		pr, pw := io.Pipe()
		go func() {
			serve(b.Context(), cfg, nfnet.DirectOn, nil, src, true, "", pw, io.Discard)
			_ = pw.Close()
		}()
		addr, err := bufio.NewReader(pr).ReadString('\n')
		if err != nil {
			b.Fatal(err)
		}
		go func() { _, _ = io.Copy(io.Discard, pr) }()
		tg, err := nfnet.ParseTarget(addr[:len(addr)-1])
		if err != nil {
			b.Fatal(err)
		}
		var out bytes.Buffer
		rcfg := nfnet.Config{Relay: tg.Address.Relay, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", r.Proxy)
		}}
		if code := receiveTo(b.Context(), &out, rcfg, tg, mode, b.TempDir(), 3, k, true, 0); code != 0 {
			b.Fatalf("receive exit %d: %s", code, out.String())
		}
		cpu, wall = cpu+cpuTime()-c0, wall+time.Since(w0)
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		var sum struct{ Stages map[string]float64 }
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &sum); err != nil {
			b.Fatal(err)
		}
		for name, s := range sum.Stages {
			stages[name] += s
		}
	}
	for name, s := range stages { // the receiver's stages, seconds per GiB (xfer.Stages)
		b.ReportMetric(s/(float64(*transferMB)/1024*float64(b.N)), name+"-s/GiB")
	}
	gib := float64(*transferMB) / 1024 * float64(b.N)
	b.ReportMetric(cpu.Seconds()/gib, "cpu-s/GiB")
	b.ReportMetric(gib*8*1024*1.048576/wall.Seconds(), "Mbit/s")
}
