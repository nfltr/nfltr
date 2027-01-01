// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package perfcli

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/dgram"
)

// TestDatagramEchoMeasured: an association to the echo sink returns every
// datagram, counted once, with a round trip; a shared relay's run stops
// at DatagramMaxBytes. In a bubble no side is starved, so no queue drops
// one: on a busy machine the echo side's queue did, which this side cannot
// count.
func TestDatagramEchoMeasured(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for _, shared := range []bool{false, true} {
			a, b := net.Pipe()
			accepted := make(chan net.Conn, 1)
			accepted <- b
			go func() {
				_ = ServeDatagramEcho(func() (net.Conn, error) {
					c, ok := <-accepted
					if !ok {
						return nil, net.ErrClosed
					}
					return c, nil
				})
			}()
			cl := dgram.NewClient(&delayed{Conn: a, by: time.Millisecond}, dgram.Config{})
			c, err := cl.Dial(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			size := 160
			if shared {
				size = 8 << 10 // eight fit in 64 KiB
			}
			r := MeasureDatagrams(context.Background(), c, size, 500, 300*time.Millisecond, 2*time.Second, shared)
			close(accepted)
			_ = cl.Close()
			switch {
			case r.Sent == 0 || r.Received != r.Sent || r.Duplicates != 0 || r.RTTMax < time.Millisecond:
				t.Fatalf("shared %v: %+v", shared, r)
			case shared && (r.Sent != DatagramMaxBytes/size || !r.CappedBytes):
				t.Fatalf("shared: sent %d, want %d and capped: %+v", r.Sent, DatagramMaxBytes/size, r)
			}
		}
	})
}

// pause waits d on the bubble's clock.
func pause(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// delayed is a stream whose writes take by: the round trip's time.
type delayed struct {
	net.Conn
	by time.Duration
}

func (d *delayed) Write(p []byte) (int, error) {
	pause(d.by)
	return d.Conn.Write(p)
}

// TestDatagramRunEndsWithItsFlow: a flow that ends mid-run (its
// association cut) ends the measurement at once, marked Ended, instead of
// sending into it until the run's time is up.
func TestDatagramRunEndsWithItsFlow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		go func() { // echo for 300 ms, then cut
			buf := make([]byte, 2048)
			end := time.Now().Add(300 * time.Millisecond)
			for time.Now().Before(end) {
				n, err := b.Read(buf)
				if err != nil {
					return
				}
				_, _ = b.Write(buf[:n])
			}
			_ = b.Close()
		}()
		t0 := time.Now()
		r := MeasureDatagrams(context.Background(), a, 64, 100, 30*time.Second, time.Second, false)
		if !r.Ended || r.Received == 0 || time.Since(t0) > 5*time.Second {
			t.Fatalf("report %+v after %s, want Ended within 5 s with the echoes before the cut", r, time.Since(t0))
		}
	})
}

// stallFirst is a conn whose first Write stalls (a starved machine's
// scheduler, a slow syscall), the rest are fast; reads block until Close.
type stallFirst struct {
	net.Conn
	stall  time.Duration
	writes int
}

func (s *stallFirst) Write(p []byte) (int, error) {
	if s.writes++; s.writes == 1 {
		pause(s.stall)
	}
	return len(p), nil
}

// TestDatagramRateKeptAfterAStall: a sender held up (here its first write,
// 300 ms of a 500 ms run) sends the datagrams that fell due meanwhile, so
// --rate R for --time d offers R*d datagrams on a loaded machine too; a
// ticker's missed ticks sent 97 of 200 (TestUDPDatagrams on the CI runner).
// One held up past the run's end sends them too: the run ended with 5 of
// 178 sent whenever the end was seen before the tick.
func TestDatagramRateKeptAfterAStall(t *testing.T) {
	t.Parallel()
	for name, stall := range map[string]time.Duration{"within the run": 300 * time.Millisecond, "past its end": 600 * time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			// Past the end, the tick and the end are both ready when the write
			// returns and select takes either: 20 runs meet both.
			for range 20 {
				synctest.Test(t, func(t *testing.T) {
					a, b := net.Pipe()
					defer b.Close() //nolint:errcheck
					c := &stallFirst{Conn: a, stall: stall}
					r := MeasureDatagrams(context.Background(), c, 64, 200, 500*time.Millisecond, 10*time.Millisecond, false)
					if due := int(r.Duration * 200 / time.Second); r.Sent != due {
						t.Fatalf("sent %d at 200/s in %s, want %d: %+v", r.Sent, r.Duration, due, r)
					}
				})
			}
		})
	}
}

// stallStream is an association's stream whose first Write stalls (the
// sender's goroutine starved, as on a loaded CI runner).
type stallStream struct {
	net.Conn
	stall time.Duration
	once  bool
}

func (s *stallStream) Write(p []byte) (int, error) {
	if !s.once {
		s.once = true
		pause(s.stall)
	}
	return s.Conn.Write(p)
}

// TestDatagramLossIsTheCountedDrops: a sender stalled past its flow's
// queue (64 datagrams: 320 ms at 200/s) drops what does not fit, counted
// (queue_full), and the report says so: every datagram sent is received
// or dropped here, so a relayed run's loss is only the drops the contract
// allows (TestUDPDirect lost 9 of 401 under test-under-load).
func TestDatagramLossIsTheCountedDrops(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		big := dgram.Config{QueueLen: 1 << 12, QueueBytes: 1 << 24} // the echo side drops nothing
		go func() {
			_ = dgram.Serve(context.Background(), b, big, func() (net.Conn, error) {
				mine, theirs := dgram.Pipe(big.QueueLen, nil, nil)
				go func() {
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
		cl := dgram.NewClient(&stallStream{Conn: a, stall: 500 * time.Millisecond}, dgram.Config{})
		defer cl.Close() //nolint:errcheck
		c, err := cl.Dial(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := MeasureDatagrams(context.Background(), c, 64, 200, time.Second, 2*time.Second, false)
		r.Dropped = Dropped(cl.Stats())
		if r.Dropped == 0 || r.Received+r.Dropped != r.Sent || r.Duplicates != 0 {
			t.Fatalf("report %+v: want drops from the stall, and every datagram received or dropped here", r)
		}
	})
}
