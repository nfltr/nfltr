// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// TestCutKeepsRawFrames: on a relay that drains carriers, a carrier cut
// with frames in flight either way loses none (spec/CarrierResume.tla
// Kept): each side keeps what it wrote until the other's ACK, and the next
// carrier resends it after FROM, the reader skipping what it has. Red
// before: a raw mailbox consumer (no record layer) lost the frames on the
// cut carrier, silently (the starved takeover tests: "frame 1293 lost or
// out of order" when the relay's silence bound cut a carrier).
func TestCutKeepsRawFrames(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		snd, rcv := rawPair(ctx, t, qr)
		const n = 600
		_, stop := cutEvery(snd, rcv)
		err := rawTraffic(ctx, snd, rcv, n, func(i int) int { return 1 + i*977%MaxFrame }, time.Millisecond) // a gap: the bubble's clock moves, cutEvery cuts
		cuts := stop()
		if err != nil {
			t.Fatalf("%v (%d cuts)", err, cuts)
		}
		if cuts < 3 { // a starved machine reconnects slower: fewer carriers up to cut
			t.Fatalf("%d cuts: the test proves nothing", cuts)
		}
		for _, mb := range []*HTTPMailbox{snd, rcv} {
			if n, _ := mb.Reconnects(); n != 0 {
				t.Fatalf("%d reconnects counted: a resumed carrier lost nothing, a Conn would rewind for none", n)
			}
		}
	})
}

// TestBothWaysBulkPassesTheRelaysWindow: bulk each way at once, no cut,
// through a relay whose box holds one frame a way and whose keep of
// unacked frames is bounded: every frame arrives, and no carrier's
// silence bound is what moved it (the test's ping is a minute). Red
// before (two runs in three, to the deadline): both of the relay's
// writers waited for a party's ACK with their keeps full, both of its
// readers held a frame the box had no room for, and each ACK sat in its
// party's stream behind that frame (spec/CarrierWindow.tla Jam). The
// relay now ends one carrier after what it wrote on it (Relief) and the
// party's next carrier leads with its ACK (Reopened; mutants no-relief,
// no-lead-ack). TestCutKeepsRawFrames met the same wait between its cuts.
func TestBothWaysBulkPassesTheRelaysWindow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		qr.tn.ping = time.Minute // no carrier ends for its silence within the test's bound: that cut would hide the wait
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		snd, rcv := rawPair(ctx, t, qr)
		start := time.Now()
		if err := rawTraffic(ctx, snd, rcv, 600, func(i int) int { return 1 + i*977%MaxFrame }, 0); err != nil {
			t.Fatalf("%v after %v", err, time.Since(start))
		}
		for _, mb := range []*HTTPMailbox{snd, rcv} {
			if n, _ := mb.Reconnects(); n != 0 {
				t.Fatalf("%d reconnects counted: a carrier the relay ended to pass an ACK lost nothing", n)
			}
		}
	})
}

// TestBothWaysBulkResumesAfterBothPause: both parties send bulk while
// neither reads, and then both read: every frame arrives. The two-way
// wait is certain here, not a matter of order: each party's ACK of what
// it reads at last is written behind a frame the relay's reader holds
// (mutant no-relief).
func TestBothWaysBulkResumesAfterBothPause(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		qr.tn.ping = time.Minute // as above
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		snd, rcv := rawPair(ctx, t, qr)
		const n = 120 // MaxFrame each: several times what the relay keeps and the streams hold
		errs := make(chan error, 4)
		for _, mb := range []*HTTPMailbox{snd, rcv} {
			go func() {
				for i := range n {
					body := make([]byte, MaxFrame)
					binary.BigEndian.PutUint32(body, uint32(i))
					if err := mb.Send(ctx, Frame{Kind: FrameWord, Body: body}); err != nil {
						errs <- err
						return
					}
				}
				errs <- nil
			}()
		}
		time.Sleep(5 * lingerTime) // every writer waits by now
		for _, mb := range []*HTTPMailbox{snd, rcv} {
			go func() {
				for i := range n {
					f, err := mb.Recv(ctx)
					if err == nil && (f.Kind != FrameWord || len(f.Body) != MaxFrame || binary.BigEndian.Uint32(f.Body) != uint32(i)) {
						err = errors.New("frame " + strconv.Itoa(i) + " lost or out of order")
					}
					if err != nil {
						errs <- err
						return
					}
				}
				errs <- nil
			}()
		}
		for range 4 {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	})
}

// TestResumedCarrierLeadsWithItsAck: a party's resumed carrier starts with
// FROM and then the ACK of every frame the party took on the carriers
// before, ahead of any frame of its own (spec/CarrierWindow.tla Reopened;
// mutant no-lead-ack): an ACK that died with the carrier before, or sat
// behind a frame the relay could not take, is the one the relay's full
// keep waits for.
func TestResumedCarrierLeadsWithItsAck(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		wrote := map[string][]*bytes.Buffer{} // by party: each carrier's writes
		qr := newQUICRelay(t, true)
		qr.tn.fault = func(tok string, rwc io.ReadWriteCloser, quic bool) io.ReadWriteCloser {
			b := new(bytes.Buffer)
			mu.Lock()
			wrote[tok] = append(wrote[tok], b)
			mu.Unlock()
			return teeWrite{rwc, &mu, b}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		snd, rcv := rawPair(ctx, t, qr)
		word := func() {
			t.Helper()
			if err := rcv.Send(ctx, Frame{Kind: FrameWord, Body: []byte("word")}); err != nil {
				t.Fatal(err)
			}
			if _, err := snd.Recv(ctx); err != nil {
				t.Fatal(err)
			}
		}
		for range 3 {
			word()
		}
		synctest.Wait() // the last word counted as taken (after Recv returned it)
		took := snd.hin.Load()
		mu.Lock()
		used := map[*bytes.Buffer]bool{} // the carriers that wrote before the cut
		for _, b := range wrote[snd.tok] {
			used[b] = b.Len() > 0
		}
		mu.Unlock()
		snd.cmu.Lock()
		c := snd.cur
		snd.cmu.Unlock()
		c.kill()
		word()          // on a resumed carrier
		synctest.Wait() // its resend written: the carrier is read meanwhile
		mu.Lock()
		defer mu.Unlock()
		after := 0
		for i, b := range wrote[snd.tok] {
			if used[b] || b.Len() == 0 {
				continue // the cut one; one that lost the race to be the carrier
			}
			r := bytes.NewReader(b.Bytes())
			f, err := ReadFrame(r)
			if n, _, ok := hopValue(f); err != nil || !ok || n != NoticeFrom {
				t.Fatalf("carrier %d after the cut starts with %v %v, want FROM", i, f.Kind, err)
			}
			f, err = ReadFrame(r)
			if n, v, ok := hopValue(f); err != nil || !ok || n != NoticeAck || v < took || v > took+1 { // a later one's: the last word too
				t.Fatalf("carrier %d after the cut: second frame %v %d %v, want the ACK of the frames taken (%d before the cut)", i, n, v, err, took)
			}
			after++
		}
		if after == 0 {
			t.Fatal("no carrier resumed after the cut: the test proves nothing")
		}
	})
}

// teeWrite copies each write into b (under mu).
type teeWrite struct {
	io.ReadWriteCloser
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w teeWrite) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.b.Write(p)
	w.mu.Unlock()
	return w.ReadWriteCloser.Write(p)
}

// TestTCPCarrierCutResumesExact: a share on TCP carriers alone (no QUIC
// here) whose carrier is killed mid-transfer, again and again, delivers
// every byte once, in order (sha256 of the stream): the relay's keep of
// what it wrote down, unacked, is what the next carrier resends. This is
// why a TCP carrier's keep stays (a network change resumes on it) and is
// charged (budget.go shareReserve). Go mutant tcp-no-keep (the relay
// keeps nothing) fails it.
func TestTCPCarrierCutResumesExact(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, false)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		snd, rcv := rawPair(ctx, t, qr)
		const n = 2000
		body := func(i int) []byte {
			b := make([]byte, 4+i*977%MaxFrame)
			binary.BigEndian.PutUint32(b, uint32(i)) // #nosec G115 -- i < n
			for j := 4; j < len(b); j++ {
				b[j] = byte(i + j)
			}
			return b
		}
		want, got := sha256.New(), sha256.New()
		// at most 128 frames (some 4 MiB) ahead of the receiver, as a socket's
		// buffers hold a real path's: memnettest's hold any, and the relay's
		// keep for the receiver then outgrew hopKeep before its ACK (errHopGap)
		ahead := make(chan struct{}, 128)
		go func() {
			for i := range n {
				select {
				case ahead <- struct{}{}:
				case <-ctx.Done():
					return
				}
				if snd.Send(ctx, Frame{Kind: FrameWord, Body: body(i)}) != nil {
					return
				}
			}
		}()
		cuts := 0 // every 100 frames received, the two in turn: progress, not a clock, paces the cuts
		for i := range n {
			want.Write(body(i))
			f, err := rcv.Recv(ctx)
			if err != nil {
				t.Fatalf("frame %d (%d cuts): %v", i, cuts, err)
			}
			got.Write(f.Body)
			<-ahead
			if i%100 == 50 && cutNow([]*HTTPMailbox{snd, rcv}[i/100%2]) {
				cuts++
			}
		}
		if !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
			t.Fatalf("%d cuts: the bytes received differ from the bytes sent", cuts)
		}
		if cuts < 3 || qr.quic.Load() != 0 {
			t.Fatalf("%d cuts, %d QUIC carrier requests: the test proves nothing about TCP", cuts, qr.quic.Load())
		}
	})
}

func unresumedCutEndsRawLoudly(t *testing.T, qr *quicRelay) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // a bound against a hang only
	defer cancel()
	snd, rcv := rawPair(ctx, t, qr)
	const n = 40 // fits the box and the sockets: the relay waits for no room past the test
	go func() {
		body := make([]byte, 1024)
		for i := range n {
			binary.BigEndian.PutUint32(body, uint32(i)) // #nosec G115 -- i < n
			if snd.Send(ctx, Frame{Kind: FrameWord, Body: body}) != nil {
				return
			}
		}
	}()
	for i := range n {
		f, err := rcv.Recv(ctx)
		if err != nil {
			if !errors.Is(err, errHopGap) {
				t.Fatalf("frame %d: %v, want errHopGap", i, err)
			}
			if err := rcv.Send(ctx, Frame{Kind: FrameWord, Body: make([]byte, 4)}); !errors.Is(err, errHopGap) {
				t.Fatalf("a REC sent after the gap: %v, want errHopGap", err)
			}
			if err := rcv.Send(ctx, Frame{Kind: FrameClose, Body: []byte(ReasonCancelled)}); err != nil { // the share's end still goes
				t.Fatalf("CLOSE after the gap: %v, want it sent", err)
			}
			for {
				if f, err := snd.Recv(ctx); err != nil || f.Kind == FrameClose {
					return
				}
			}
		}
		if got := binary.BigEndian.Uint32(f.Body); got != uint32(i) { // #nosec G115 -- i < n
			t.Fatalf("frame %d: got %d: a silent gap", i, got)
		}
		if i == 20 { // the share flows: cut the receiver's carrier
			c, err := rcv.carrier(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if c.resume {
				t.Fatal("an unresumed carrier (a Dial's, a relay's that does not drain) resumed")
			}
			c.kill()
		}
	}
	t.Fatalf("all %d frames arrived across the cut: none was in flight, the test proves nothing", n)
}

// TestCutUnderConn: a session's sealed words over resumed carriers cut
// every 40 ms, and the sender's carrier cut mid-transfer while the relay
// has not acked what it carried: each word arrives once, in order (a
// word the hop resends at a reconnect and the peer had would fail to
// open; one it does not resend is lost: TestCutUnderConn's mutant
// conn-no-resend). An attempt with no cut over unacked frames proves
// nothing.
func TestCutUnderConn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		conclusive(t, func() error { // a setup past its bound or no cut over unacked frames proves nothing: a fresh share
			qr := newQUICRelay(t, true)
			sctx, scancel := context.WithTimeout(context.Background(), setupBound)
			defer scancel()
			s, r, smb, rmb, err := shareConnsErr(t, sctx, qr.cl, nil)
			if err != nil {
				return setupErr(sctx, err)
			}
			// The bubble's minutes: a carrier cut every 80 ms each side and
			// dialled again 250 ms later (retryFirst) may carry as few as one word, and
			// a word waits for both ends: 600 words in under ten minutes.
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			_, stop := cutEvery(smb, rmb)
			midCuts := 0
			for range 30 { // 20 words a round, then a gap: the bubble's clock moves, cutEvery cuts
				transfer(t, ctx, s, r, 20, func() {
					if unacked(smb) > 0 && cutNow(smb) {
						midCuts++
					}
				})
				sleepIn(time.Millisecond)
			}
			if cuts := stop(); midCuts == 0 {
				return fmt.Errorf("%w: %d cuts, none over unacked frames", errProvesNothing, cuts)
			}
			return nil
		})
	})
}

// unacked is how many frames mb wrote that the relay has not acked.
func unacked(mb *HTTPMailbox) int {
	mb.hout.mu.Lock()
	defer mb.hout.mu.Unlock()
	return len(mb.hout.q)
}

// TestCloseDuringResend: Close while a resumed carrier, not yet the
// current one, writes its resend (held here): the carrier ends with the
// mailbox. Red before: Close killed only the current carrier, the resend
// then made it current, and run read it on (its pings kept it alive):
// Close waited forever (TestCutKeepsRawFrames' cleanup, under -race).
func TestCloseDuringResend(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var stok atomic.Value
		stok.Store("")
		held, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		qr := newQUICRelay(t, true)
		qr.tn.fault = func(tok string, rwc io.ReadWriteCloser, quic bool) io.ReadWriteCloser {
			if tok != stok.Load().(string) {
				return rwc
			}
			return holdWrite{rwc, func() { once.Do(func() { close(held); <-release }) }}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		snd, _ := rawPair(ctx, t, qr)
		stok.Store(snd.tok) // its next carrier's first write, the resend, waits
		snd.cmu.Lock()
		c := snd.cur
		snd.cmu.Unlock()
		c.kill()
		select {
		case <-held:
		case <-ctx.Done():
			t.Fatal("no next carrier")
		}
		closed := make(chan struct{})
		go func() { _ = snd.Close(); close(closed) }()
		time.Sleep(100 * time.Millisecond) // Close looked for the current carrier
		close(release)
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("Close did not return: the carrier resumed after it")
		}
	})
}

// holdWrite calls hold before each write.
type holdWrite struct {
	io.ReadWriteCloser
	hold func()
}

func (h holdWrite) Write(b []byte) (int, error) {
	h.hold()
	return h.ReadWriteCloser.Write(b)
}

// cutEvery cuts a party's carrier every 40 ms, the two in turn, once it
// took frames since its last cut (spec/CarrierResume.tla's cuts are
// finite: cut faster than a carrier resends, as -race can be, the hop
// makes no progress), until the returned stop, which says how many it cut
// (cuts: so far).
func cutEvery(a, b *HTTPMailbox) (cuts *atomic.Int64, stop func() int64) {
	cuts = new(atomic.Int64)
	done, exited := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(exited)
		var took [2]uint64
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			case <-afterIn(40 * time.Millisecond):
			}
			mb := []*HTTPMailbox{a, b}[i%2]
			if n := mb.hin.Load(); n == took[i%2] {
				continue
			} else {
				took[i%2] = n
			}
			if cutNow(mb) {
				cuts.Add(1)
			}
		}
	}()
	return cuts, func() int64 {
		close(done)
		<-exited
		return cuts.Load()
	}
}

// cutNow kills mb's current carrier, if it has one (false: none up).
func cutNow(mb *HTTPMailbox) bool {
	mb.cmu.Lock()
	c := mb.cur
	mb.cmu.Unlock()
	if c == nil {
		return false
	}
	c.kill()
	return true
}

// rawPair opens a pair session on qr and runs its handshake's frames (the
// relay forwards no REC before them).
func rawPair(ctx context.Context, t *testing.T, qr *quicRelay) (snd, rcv *HTTPMailbox) {
	t.Helper()
	o, err := qr.cl.Open(ctx, KindPair, 0)
	if err != nil {
		t.Fatal(err)
	}
	snd = o.Mailbox.(*HTTPMailbox)
	t.Cleanup(func() { _ = snd.Close() })
	if rcv, err = qr.cl.ClaimSID(ctx, o.SID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rcv.Close() })
	for _, st := range []struct {
		from, to *HTTPMailbox
		f        Frame
	}{
		{rcv, snd, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
		{snd, rcv, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
		{rcv, snd, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
		{snd, rcv, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
	} {
		if err := st.from.Send(ctx, st.f); err != nil {
			t.Fatal(err)
		}
		if _, err := st.to.Recv(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return snd, rcv
}

// rawTraffic sends n numbered RECs (size(i) bytes, gap apart) each way
// and checks each arrives once, in order.
func rawTraffic(ctx context.Context, a, b *HTTPMailbox, n int, size func(int) int, gap time.Duration) error {
	errs := make(chan error, 4)
	for _, p := range [][2]*HTTPMailbox{{a, b}, {b, a}} {
		from, to := p[0], p[1]
		go func() {
			for i := range n {
				body := make([]byte, max(size(i), 4))
				binary.BigEndian.PutUint32(body, uint32(i)) // #nosec G115 -- i < n
				if err := from.Send(ctx, Frame{Kind: FrameWord, Body: body}); err != nil {
					errs <- err
					return
				}
				sleepIn(gap)
			}
			errs <- nil
		}()
		go func() {
			for i := range n {
				f, err := to.Recv(ctx)
				if err != nil {
					errs <- err
					return
				}
				if f.Kind != FrameWord || len(f.Body) < 4 || binary.BigEndian.Uint32(f.Body) != uint32(i) { // #nosec G115 -- i < n
					got := -1
					if len(f.Body) >= 4 {
						got = int(binary.BigEndian.Uint32(f.Body))
					}
					errs <- errors.New("frame " + strconv.Itoa(i) + " lost or out of order: got " + string(f.Kind) + " " + strconv.Itoa(got))
					return
				}
			}
			errs <- nil
		}()
	}
	var first error
	for range 4 {
		if err := <-errs; err != nil && first == nil {
			first = err
		}
	}
	return first
}

// TestRelaySkipsResentFrames (spec/CarrierResume.tla, mutant
// relay-no-skip): a carrier cut after the relay read two frames and before
// its party heard the ACK resends them, and the peer gets each frame once.
// TestCutKeepsRawFrames meets this only when one of its cuts lands there.
func TestRelaySkipsResentFrames(t *testing.T) {
	t.Parallel()
	s, rv := paired(t, NewRendezvous(DefaultLimits, nil))
	ended := make(chan error, 2)
	go func() {
		for _, last := range []byte{2, 3} { // the cut carrier brought 1 and 2; the next resends them, then 3
			var up bytes.Buffer
			_ = WriteFrame(&up, hopNotice(NoticeFrom, 0))
			for i := byte(1); i <= last; i++ {
				_ = WriteFrame(&up, Frame{Kind: FrameWord, Body: []byte{i}})
			}
			ended <- serveUp(t.Context(), &up, s, func() {}, &carrierHop{wake: make(chan struct{}, 1)})
		}
	}()
	for want := byte(1); want <= 3; want++ {
		if f, err := rv.Recv(t.Context()); err != nil || f.Body[0] != want {
			t.Fatalf("frame %v, %v: want frame %d once", f.Body, err, want)
		}
	}
	for range 2 {
		if err := <-ended; err != io.EOF {
			t.Fatalf("a carrier ended with %v, want io.EOF", err)
		}
	}
	if n := s.hop.upN.Load(); n != 3 {
		t.Fatalf("%d frames counted, want 3", n)
	}
}

// TestDeadCarrierFrameUncounted (spec/CarrierResume.tla Take, mutant
// count-at-read): a frame the reader holds for a consumer that has not
// taken it when its resumed carrier dies is not counted, so the next
// carrier's FROM has the relay resend it; counted, it was gone.
func TestDeadCarrierFrameUncounted(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := (&Client{}).mailbox(KindShare, "tok", 0, true)
		defer m.cancel()
		var down bytes.Buffer
		_ = WriteFrame(&down, hopNotice(NoticeFrom, 0))
		_ = WriteFrame(&down, Frame{Kind: FrameWord, Body: []byte{1}})
		c := m.newCarrier(struct {
			io.Reader
			io.Writer
			io.Closer
		}{&down, io.Discard, io.NopCloser(nil)}, false)
		defer c.kill()
		got := make(chan bool, 1)
		go func() { broke, _ := m.read(c); got <- broke }()
		sleepIn(50 * time.Millisecond) // the reader holds the REC: nobody takes it
		c.kill()
		if broke := <-got; !broke {
			t.Fatal("the dead carrier's read did not end as a break")
		}
		if n := m.hin.Load(); n != 0 {
			t.Fatalf("%d frames counted: the one held when the carrier died was, and the relay would not resend it", n)
		}
	})
}
