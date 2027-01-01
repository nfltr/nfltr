// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package dgram

import (
	"bufio"
	"net"
	"sync"
	"testing"
	"testing/synctest"
)

// peerScript writes b to w in chunks of n bytes, letting the other side
// settle after each (then running each), then ends the stream. The
// bubble's one waiter: call it from the test's goroutine.
func peerScript(w net.Conn, b []byte, n int, each func()) {
	for len(b) > 0 {
		c := min(n, len(b))
		if _, err := w.Write(b[:c]); err != nil {
			break // the association ended (a protocol error)
		}
		b = b[c:]
		synctest.Wait()
		each()
	}
	_ = w.Close()
}

// FuzzServerPeer runs the agent's side of an association against a client
// that sends any bytes: whatever they are, the agent's own frames stay
// well-formed and about flows the client opened, it holds at most MaxFlows
// flows, and at the stream's end it has ended with no flow and no
// goroutine left (the bubble fails on one).
func FuzzServerPeer(f *testing.F) {
	var seed []byte
	for _, fr := range []frame{{typ: frameOpen, id: 1, payload: []byte("a")}, {typ: frameData, id: 1, payload: []byte("b")},
		{typ: frameOpen, id: 2}, {typ: frameOpen, id: 1}, {typ: frameClose, id: 1, reason: ReasonClosed}, {typ: frameData, id: 1, payload: []byte("late")},
		{typ: frameOpen, id: 9, payload: make([]byte, 300)}, {typ: frameClose, id: 2}, {typ: frameData, id: 9}} {
		seed = appendFrame(seed, fr)
	}
	f.Add(seed, uint8(3))
	f.Add(seed, uint8(0))
	f.Add([]byte{'O', 1, 0, 'A', 1}, uint8(1))
	f.Add([]byte{'D', 5, 0}, uint8(7))
	f.Fuzz(func(t *testing.T, in []byte, chunk uint8) {
		if len(in) > 8<<10 {
			return
		}
		synctest.Test(t, func(t *testing.T) {
			const maxFlows = 4
			c1, c2 := net.Pipe()
			var dials int
			s := NewServer(c2, Config{MaxFlows: maxFlows, QueueLen: 4}, func() (net.Conn, error) {
				dials++ // from the reader, under the association's lock
				if dials%5 == 0 {
					return nil, net.ErrClosed // a target that cannot be dialled
				}
				return memEcho()
			})
			var wg sync.WaitGroup
			wg.Add(1)
			go func() { // the client's reader: checks every frame of the agent
				defer wg.Done()
				br := bufio.NewReader(c1)
				buf := make([]byte, MaxDatagram)
				accepted := map[uint64]bool{}
				for {
					fr, err := readFrame(br, buf)
					if err != nil {
						return
					}
					switch fr.typ {
					case frameAccept:
						if accepted[fr.id] {
							t.Errorf("flow %d accepted twice", fr.id)
						}
						accepted[fr.id] = true
					case frameData:
						if !accepted[fr.id] {
							t.Errorf("a datagram of flow %d, never accepted", fr.id)
						}
					case frameRefuse, frameClose:
					default:
						t.Errorf("the agent sent frame %q", fr.typ)
					}
				}
			}()
			peerScript(c1, in, int(chunk)+1, func() {
				if st := s.Stats(); st.Live > maxFlows {
					t.Fatalf("%d flows live, past MaxFlows %d", st.Live, maxFlows)
				}
			})
			<-s.Done()
			wg.Wait()
			if st := s.Stats(); st.Live != 0 {
				t.Fatalf("%d flows live after the association's end", st.Live)
			}
			if s.a.errNow() == nil {
				t.Fatal("the association ended with no error")
			}
			<-s.a.sent
		})
	})
}

// FuzzClientPeer runs the client's side against an agent that sends any
// bytes: a flow gets no datagram after it closed and is closed once, and
// at the stream's end every flow is closed and no goroutine is left.
func FuzzClientPeer(f *testing.F) {
	var seed []byte
	for _, fr := range []frame{{typ: frameAccept, id: 1}, {typ: frameData, id: 1, payload: []byte("r")}, {typ: frameRefuse, id: 2, reason: ReasonFull},
		{typ: frameData, id: 2, payload: []byte("x")}, {typ: frameClose, id: 1, reason: ReasonTarget}, {typ: frameClose, id: 1}, {typ: frameAccept, id: 3},
		{typ: frameData, id: 3, payload: make([]byte, 2000)}} {
		seed = appendFrame(seed, fr)
	}
	f.Add(seed, uint8(3), uint8(4))
	f.Add(seed, uint8(0), uint8(1))
	f.Add([]byte{'O', 1, 0}, uint8(1), uint8(2))
	f.Add([]byte{'A', 9}, uint8(1), uint8(2))
	f.Fuzz(func(t *testing.T, in []byte, chunk, flows uint8) {
		if len(in) > 8<<10 {
			return
		}
		synctest.Test(t, func(t *testing.T) {
			c1, c2 := net.Pipe()
			go func() { // the agent reads and drops what the client sends
				buf := make([]byte, 4096)
				for {
					if _, err := c2.Read(buf); err != nil {
						return
					}
				}
			}()
			c := NewClient(c1, Config{MaxFlows: 8, QueueLen: 4})
			n := int(flows % 6)
			var mu sync.Mutex
			closed := make([]int, n)
			for i := range n {
				fl, err := c.Open(FlowOptions{
					Deliver: func([]byte) {
						mu.Lock()
						defer mu.Unlock()
						if closed[i] != 0 {
							t.Errorf("flow %d got a datagram after it closed", i+1)
						}
					},
					Closed: func(Reason) { mu.Lock(); closed[i]++; mu.Unlock() }})
				if err != nil {
					t.Fatal(err)
				}
				fl.Send([]byte("first"))
			}
			synctest.Wait()
			peerScript(c2, in, int(chunk)+1, func() {})
			<-c.Done()
			synctest.Wait()
			<-c.a.sent
			mu.Lock()
			defer mu.Unlock()
			for i, k := range closed {
				if k != 1 {
					t.Fatalf("flow %d closed %d times by the association's end, want once", i+1, k)
				}
			}
			if st := c.Stats(); st.Live != 0 {
				t.Fatalf("%d flows live after the end", st.Live)
			}
		})
	})
}
