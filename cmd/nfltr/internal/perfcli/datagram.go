// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package perfcli

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/dgram"
)

// A udp perf sink (`nfltr up` `udp: perf`) echoes every datagram of every flow; the client stamps each with
// its sequence number and send time and measures loss, reordering and the
// round trip. A one-way delay needs both clocks agreeing, so it is not
// measured.

// DatagramHeader is the client's stamp: sequence and send time (ns since
// the run's start), 8 bytes each, big endian.
const DatagramHeader = 16

// MaxRate bounds --rate (datagrams per second); DatagramMaxBytes caps
// what a run sends through a shared relay (the hosted nfltr.xyz carries
// no benchmark bulk).
const (
	MaxRate          = 10000
	DatagramMaxBytes = 64 << 10
)

// ServeDatagramEcho serves the associations accepted from accept until it
// fails: each flow echoes what it reads.
func ServeDatagramEcho(accept func() (net.Conn, error)) error {
	for {
		c, err := accept()
		if err != nil {
			return err
		}
		go func() {
			_ = dgram.Serve(context.Background(), c, dgram.Config{}, func() (net.Conn, error) {
				mine, theirs := dgram.Pipe(64, nil, nil)
				go func() {
					defer mine.Close() //nolint:errcheck
					buf := make([]byte, dgram.MaxDatagram)
					for {
						n, err := mine.Read(buf)
						if err != nil {
							return
						}
						_, _ = mine.Write(buf[:n])
					}
				}()
				return theirs, nil
			})
		}()
	}
}

// Dropped is the datagrams st's side of an association dropped, every
// reason: a perf run's loss that is not the path's. A relayed path loses
// nothing on the wire, so a relayed run's lost datagrams are drops, here
// or at the agent.
func Dropped(st dgram.Stats) int {
	d := st.Drops
	return int(d.SourceRefused + d.FlowsFull + d.QueueFull + d.TooLarge + d.Budget + d.TargetFull + d.Closed) // #nosec G115 -- counts
}

// DatagramReport is a udp perf run's result.
type DatagramReport struct {
	Path        string        `json:"path"`
	Size        int           `json:"size_bytes"`
	Rate        int           `json:"rate_pps"`
	Duration    time.Duration `json:"duration_ns"`
	Sent        int           `json:"sent"`
	Received    int           `json:"received"`
	Dropped     int           `json:"dropped"` // of the lost, dropped and counted here (a full flow queue: Dropped)
	LossPct     float64       `json:"loss_pct"`
	Reordered   int           `json:"reordered"`
	Duplicates  int           `json:"duplicates"`
	RTTP50      time.Duration `json:"rtt_p50_ns"`
	RTTP99      time.Duration `json:"rtt_p99_ns"`
	RTTMax      time.Duration `json:"rtt_max_ns"`
	CappedBytes bool          `json:"capped_bytes,omitempty"` // a shared relay: sending stopped at DatagramMaxBytes
	Ended       bool          `json:"ended,omitempty"`        // the flow ended (its association cut) before d
}

// Text is the report for a terminal.
func (r DatagramReport) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "path       %s\n", r.Path)
	fmt.Fprintf(&b, "datagrams  %d sent, %d received (%d bytes at %d/s for %s)\n", r.Sent, r.Received, r.Size, r.Rate, r.Duration)
	fmt.Fprintf(&b, "loss       %.2f %%, %d reordered, %d duplicated\n", r.LossPct, r.Reordered, r.Duplicates)
	if r.Dropped > 0 {
		fmt.Fprintf(&b, "dropped    %d here (this side's flow queue was full)\n", r.Dropped)
	}
	fmt.Fprintf(&b, "rtt        p50 %s, p99 %s, max %s\n", r.RTTP50, r.RTTP99, r.RTTMax)
	if r.CappedBytes {
		fmt.Fprintf(&b, "note       a shared relay: sending stopped at %d bytes\n", DatagramMaxBytes)
	}
	if r.Ended {
		fmt.Fprintf(&b, "note       the flow ended after %s\n", r.Duration)
	}
	return b.String()
}

// MeasureDatagrams sends size-byte datagrams at rate per second on c for
// d (on a shared relay at most DatagramMaxBytes), then waits for the last
// echoes up to grace, and reports what came back. A flow that ends first
// (c's reads fail: its association was cut) ends the run (Ended).
func MeasureDatagrams(ctx context.Context, c net.Conn, size, rate int, d, grace time.Duration, shared bool) DatagramReport {
	size = max(size, DatagramHeader)
	r := DatagramReport{Path: "relayed", Size: size, Rate: rate}
	start := time.Now()
	type got struct {
		seq uint64
		rtt time.Duration
	}
	recv := make(chan got, 1024)
	go func() {
		defer close(recv)
		buf := make([]byte, dgram.MaxDatagram)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			if n >= DatagramHeader {
				sent := time.Duration(binary.BigEndian.Uint64(buf[8:16])) // #nosec G115 -- our own stamp
				recv <- got{binary.BigEndian.Uint64(buf[:8]), time.Since(start) - sent}
			}
		}
	}()
	p := make([]byte, size)
	tick := time.NewTicker(time.Second / time.Duration(rate))
	defer tick.Stop()
	end := time.After(d)
	var rtts []time.Duration
	seen := map[uint64]bool{}
	var high uint64
	take := func(g got) {
		if seen[g.seq] {
			r.Duplicates++
			return
		}
		seen[g.seq] = true
		if g.seq < high {
			r.Reordered++
		}
		high = max(high, g.seq)
		rtts = append(rtts, g.rtt)
	}
	// sendDue sends every datagram due by now: a ticker drops the ticks a
	// held-up sender missed, which sent half the rate on a loaded machine
	// (TestDatagramRateKeptAfterAStall). False once a shared relay's cap is
	// reached.
	sendDue := func() bool {
		for due := int(time.Since(start) * time.Duration(rate) / time.Second); r.Sent < due; {
			if shared && (r.Sent+1)*size > DatagramMaxBytes {
				r.CappedBytes = true
				return false
			}
			binary.BigEndian.PutUint64(p[:8], uint64(r.Sent))              // #nosec G115 -- a count
			binary.BigEndian.PutUint64(p[8:16], uint64(time.Since(start))) // #nosec G115 -- positive
			if _, err := c.Write(p); err != nil {
				break
			}
			r.Sent++
		}
		return true
	}
send:
	for {
		select {
		case <-ctx.Done():
			break send
		case <-end:
			sendDue() // a sender held up past the end sees it before the tick
			break send
		case g, ok := <-recv:
			if !ok { // the flow ended: nothing more comes back
				r.Ended = true
				break send
			}
			take(g)
		case <-tick.C:
			if !sendDue() {
				break send
			}
		}
	}
	r.Duration = time.Since(start)
	wait := time.After(grace)
drain:
	for len(seen) < r.Sent {
		select {
		case g, ok := <-recv:
			if !ok {
				break drain
			}
			take(g)
		case <-wait:
			break drain
		case <-ctx.Done():
			break drain
		}
	}
	r.Received = len(seen)
	if r.Sent > 0 {
		r.LossPct = 100 * float64(r.Sent-r.Received) / float64(r.Sent)
	}
	if len(rtts) > 0 {
		slices.Sort(rtts)
		r.RTTP50, r.RTTP99, r.RTTMax = rtts[len(rtts)/2], rtts[len(rtts)*99/100], rtts[len(rtts)-1]
	}
	return r
}
