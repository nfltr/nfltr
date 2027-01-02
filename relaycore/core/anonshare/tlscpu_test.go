// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package anonshare

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestCarrierTLSCPU (a measurement; ANON_TLS_CPU_MB=n runs it, make
// bench-carrier-tls-cpu): n MB of RECs over a TLS carrier through an
// in-process relay to a reader, the client's TLS writes batched and not,
// alternating three times; it logs each run's process CPU seconds per GB
// (client, relay and reader together: only the client's writes differ).
func TestCarrierTLSCPU(t *testing.T) {
	t.Parallel()
	//realclock: kernel behaviour (process CPU time and wall MB/s over a real TLS socket)
	mb, _ := strconv.Atoi(os.Getenv("ANON_TLS_CPU_MB"))
	if mb <= 0 {
		t.Skip("a measurement: ANON_TLS_CPU_MB=<MB> runs it")
	}
	rv := NewRendezvous(Limits{Cap: 1 << 40, DayBytes: 1 << 40, PerHour: 100, Channels: 99, Sources: 99, Sessions: 99, Queued: 1 << 30}, nil)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch op := r.URL.Path[len("/s/v1/"):]; op {
		case "open":
			ServeOpen(w, r, rv, Kind(r.URL.Path[1:2]), ipA)
		case "claim":
			ServeClaim(w, r, rv, Kind(r.URL.Path[1:2]), ipB, nil)
		default:
			ServeCarrier(w, r, rv.End(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
		}
	}))
	srv.StartTLS()
	defer srv.Close()
	n := mb << 20 / MaxFrame
	body := make([]byte, MaxFrame)
	for round := 0; round < 3; round++ {
		for _, batched := range []bool{false, true} {
			tr := srv.Client().Transport.(*http.Transport).Clone()
			if !batched { // a caller's own TLS dialer stays: crypto/tls alone
				cfg := tr.TLSClientConfig.Clone()
				tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					c, err := (&tls.Dialer{Config: cfg}).DialContext(ctx, network, addr)
					return c, err
				}
			}
			snd, rcv := pairOverHTTP(t, &Client{HTTP: &http.Client{Transport: tr}, Base: srv.URL})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			done := make(chan error, 1)
			go func() {
				for i := 0; i < n; i++ {
					if _, err := rcv.Recv(ctx); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			c0, w0 := cpu(), time.Now()
			for i := 0; i < n; i++ {
				if err := snd.Send(ctx, Frame{FrameWord, body}); err != nil {
					t.Fatal(err)
				}
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			gb := float64(n*MaxFrame) / 1e9
			t.Logf("batched=%v: %.2f CPU-s/GB, %.0f MB/s", batched, (cpu()-c0).Seconds()/gb, gb*1e3/time.Since(w0).Seconds())
			cancel()
			snd.Close()
			rcv.Close()
		}
	}
}

// cpu is the process's user and system CPU time so far.
func cpu() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
