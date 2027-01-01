// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"testing"
	"testing/synctest"
	"time"
)

// startRTTs is what a start takes, by its relay legs (true: QUIC), half a
// round trip of room each (QUIC's packets are paced). Six round trips of the
// first bytes were the session's own relay connection, opened only once the
// person accepted (nfnet.Dialer.Ready: opened as the claim starts), and its
// ClientHello waiting for the listener's answer (relay spec/FirstWords.tla).
// Three (QUIC) to four of the direct path's were its control session's relay
// connection, which Ready opens too.
var startRTTs = map[bool]struct{ first, direct float64 }{
	false: {13.5, 20.5},
	true:  {17.7, 20.5},
}

// TestFirstBytesNoLaterForTheMove: a direct path that comes up while the
// first chunk is on its way over the relay does not make it later: a move
// loses the bytes under way, so the session waits for them, six round trips
// at most (agent moveHold). At 2 MB/s over the relay the first bytes came
// 906 to 939 ms after the accept in 80 runs, 997 to 1,013 ms without the
// wait. At 640 kB/s they need about four of the round trips; with three the
// session moved 50 ms before them, in 78 of 80 runs (the planted fault is two). At 256 kB/s the wait runs out: direct at
// 1.68 s, as when the path itself came up later (1.70 s), 1.86 s with eight.
func TestFirstBytesNoLaterForTheMove(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		rate          int64
		first, direct time.Duration // at most
		held          bool          // the move comes after the first bytes, or once the wait ran out
	}{
		"2 MB/s":   {2 << 20, 970 * time.Millisecond, 1100 * time.Millisecond, true},
		"640 kB/s": {5 << 17, 2 * time.Second, 2100 * time.Millisecond, true}, // the order is the point: 1.2 s as a rule, 1.55 s once in 100 runs
		"256 kB/s": {1 << 18, 2 * time.Second, 1770 * time.Millisecond, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := &sameLAN{quic: true, bytes: 16 << 20, oneWay: 45 * time.Millisecond, apart: 45 * time.Millisecond, rate: c.rate, shook: true}
				s.run(t)
				first := s.claim.Add(s.firstClaim).Sub(s.accept)
				if first > c.first {
					t.Errorf("the first bytes came %v after the accept, want within %v", first, c.first)
				}
				if s.direct == 0 || s.direct > c.direct {
					t.Errorf("direct %v after the accept, want within %v", s.direct, c.direct)
				}
				if c.held && s.direct < first && s.direct < 1450*time.Millisecond { // the wait ends at about 1.54 s
					t.Errorf("direct %v after the accept, before the first bytes (%v)", s.direct, first)
				}
			})
		})
	}
}

// TestSmallShareEndsWhereItIs: a small share whose direct path comes up
// under way ends over the relay: moving 1 MiB took it 1.2 s more at 275 ms
// and 0.5 s at 111 ms (agent moveLeft). At 275 ms the wait must not end by
// the round trip QUIC assumes before it has measured one.
func TestSmallShareEndsWhereItIs(t *testing.T) {
	t.Parallel()
	for _, rtt := range []time.Duration{111 * time.Millisecond, 275 * time.Millisecond} {
		t.Run(rtt.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := &sameLAN{quic: true, bytes: 1 << 20, oneWay: rtt / 4, apart: rtt / 2, rate: 50 << 20, shook: true}
				s.run(t)
				if s.direct != 0 {
					t.Errorf("the share moved to its direct path %v after the accept", s.direct)
				}
			})
		})
	}
}

// TestStartRoundTrips: how long a share takes to start, from the
// receiver's claim to its first bytes and to its direct path, counted in
// round trips to the relay: every hop is a delay and nothing else (no
// rate, no loss), so a message that waits for another shows here as time.
// The two people are as far from each other as over the relay. A start
// that needs more round trips than startRTTs fails.
func TestStartRoundTrips(t *testing.T) {
	t.Parallel()
	for _, rtt := range []time.Duration{20 * time.Millisecond, 75 * time.Millisecond, 90 * time.Millisecond} {
		for _, quic := range []bool{false, true} {
			name := rtt.String() + "/tcp"
			if quic {
				name = rtt.String() + "/quic"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					size := 96 << 20 // with no rate, half of it is over TCP's relay before the direct path is up
					if quic {
						size = 32 << 20
					}
					s := &sameLAN{quic: quic, bytes: size, oneWay: rtt / 2, apart: rtt, unrated: true, shook: true}
					s.run(t)
					direct := s.accept.Add(s.direct).Sub(s.claim)
					want := startRTTs[quic]
					if s.direct == 0 {
						t.Error("the share never went direct")
					}
					if got := float64(s.firstClaim) / float64(rtt); got > want.first {
						t.Errorf("the first bytes came after %.1f round trips, want at most %.1f", got, want.first)
					}
					if got := float64(direct) / float64(rtt); got > want.direct {
						t.Errorf("the share went direct after %.1f round trips, want at most %.1f", got, want.direct)
					}
					t.Logf("START rtt=%v quic=%v first=%v (%.1f RT) direct=%v (%.1f RT) accept=%v", rtt, quic,
						s.firstClaim, float64(s.firstClaim)/float64(rtt), direct, float64(direct)/float64(rtt), s.accept.Sub(s.claim))
				})
			})
		}
	}
}

// TestCodeRoundTrips: from the start of a share to its code, in round trips
// to the relay as TestStartRoundTrips counts them. The box is opened and
// the address registered side by side: neither needs what the other brings.
func TestCodeRoundTrips(t *testing.T) {
	t.Parallel()
	for name, quic := range map[string]bool{"tcp": false, "quic": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				const rtt = 100 * time.Millisecond
				s := &sameLAN{quic: quic, oneWay: rtt / 2, unrated: true, shook: true}
				l := s.lab(t)
				start := time.Now()
				o, err := Share(l.ctx, "", []string{tree(t)})
				must(t, err)
				defer o.Close() //nolint:errcheck
				got := float64(time.Since(start)) / float64(rtt)
				t.Logf("the code after %.1f round trips", got)
				if got > codeRTTs {
					t.Errorf("the code came after %.1f round trips, want at most %.1f", got, codeRTTs)
				}
			})
		})
	}
}

// codeRTTs is what a code takes, half a round trip of room: the registration's
// TCP and TLS handshakes, HTTP/2's settings, the relay's answer to the agent
// and its answer to the agent's stream. The box takes three meanwhile.
const codeRTTs = 5.5
