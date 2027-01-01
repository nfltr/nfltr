// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfertest_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/send/xfer"
	"github.com/nfltr/nfltr/send/xfer/xfertest"
)

// offer is a directory of n random files of size bytes each.
func offer(t *testing.T, n, size int) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "offer")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		b := make([]byte, size)
		_, _ = rand.Read(b)
		if err := os.WriteFile(filepath.Join(d, string(rune('a'+i))), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func source(t *testing.T, dir string) *xfer.Source {
	t.Helper()
	s, err := xfer.NewSource([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Digest is every file's path and bytes under dir, as one SHA-256 (the
// parity tests' "same bytes"); "" for a dir that does not exist.
func digest(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		_, _ = io.WriteString(h, rel+"\n")
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p) // #nosec G304,G122 -- the test's own files
			_, _ = h.Write(b)
			return err
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	return c
}

// A striped transfer over in-memory sessions lands whole: the sessions
// are the transport, nothing else is needed.
func TestStripedTransferLands(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := offer(t, 4, 3*xferChunk+5)
		s := &xfertest.Sender{Source: source(t, src)}
		dst := t.TempDir()
		a, err := s.Receive(ctx(t), dst, 4)
		served := s.Wait()
		if err != nil || !a.OK || a.Files != 4 {
			t.Fatalf("receive %+v, %v", a, err)
		}
		if len(served) < 2 {
			t.Fatalf("%d sessions, want the transfer striped", len(served))
		}
		if digest(t, src) != digest(t, filepath.Join(dst, "offer")) {
			t.Fatal("differs from the source")
		}
	})
}

const xferChunk = 256 << 10 // verified.GroupSize: one data frame

// Invariant "one offer": a session opened after the first (a stripe)
// whose peer offers another manifest never puts its bytes in place: the
// receiver checks each session's manifest digest against the first's
// (receive's "a session of another offer"). The transport is what keeps
// a stranger off a stripe; this is the check behind it.
func TestStripeOfAnotherOfferIsRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := offer(t, 4, 2*xferChunk)
		other := offer(t, 4, 2*xferChunk) // same names and sizes, other bytes
		s := &xfertest.Sender{Source: source(t, src), Sources: map[int]*xfer.Source{2: source(t, other), 3: source(t, other), 4: source(t, other)}}
		dst := t.TempDir()
		a, err := s.Receive(ctx(t), dst, 4)
		s.Wait()
		got := digest(t, filepath.Join(dst, "offer"))
		if got == digest(t, other) {
			t.Fatal("another offer's session committed its bytes")
		}
		if err == nil && (!a.OK || got != digest(t, src)) {
			t.Fatalf("receive %+v and the files differ from the offer", a)
		}
		if err != nil && !errors.Is(err, xfer.ErrProtocol) {
			t.Fatalf("receive %+v, %v: want the other offer refused (ErrProtocol)", a, err)
		}
	})
}

// cut resets the session after n bytes were read through it. Its Read
// and Write run at the same time (the receiver echoes while it reads).
type cut struct {
	c *xfertest.Conn
	n atomic.Int64
}

// cutAfter is a cut of c after n bytes.
func cutAfter(c *xfertest.Conn, n int) *cut {
	x := &cut{c: c}
	x.n.Store(int64(n))
	return x
}

func (c *cut) Read(p []byte) (int, error) {
	left := c.n.Load()
	if left <= 0 {
		_ = c.c.Reset()
		return 0, xfertest.ErrReset
	}
	p = p[:min(int64(len(p)), left)]
	k, err := c.c.Read(p)
	c.n.Add(-int64(k))
	return k, err
}

func (c *cut) Write(p []byte) (int, error) {
	if c.n.Load() <= 0 {
		_ = c.c.Reset()
		return 0, xfertest.ErrReset
	}
	return c.c.Write(p)
}

// Invariant "resume is the offer's": a cut transfer resumes over new
// sessions with a new peer end (a later run: another code, another
// session key), keyed by the offer's manifest digest alone; the second
// run sends only what the first did not verify.
func TestCutTransferResumesOverNewSessions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := offer(t, 1, 16*xferChunk)
		dst := t.TempDir()
		// The receiver reads the sender's frames: cut the receiver's end
		// after about half the file.
		first := &xfertest.Sender{Source: source(t, src)}
		open := func(ctx context.Context) (xfer.Session, error) {
			c, err := first.Open(ctx)
			if err != nil {
				return nil, err
			}
			x := c.(*xfertest.Conn)
			return session{cutAfter(x, 8*xferChunk), x}, nil
		}
		f, _ := open(ctx(t))
		if _, err := xfer.ReceiveFrom(ctx(t), f, xfer.Receiving{Dir: dst, K: 1}); err == nil {
			t.Fatal("the cut transfer committed")
		}
		first.Wait()
		var held int64
		second := &xfertest.Sender{Source: source(t, src)}
		f, _ = second.Open(ctx(t))
		a, err := xfer.ReceiveFrom(ctx(t), f, xfer.Receiving{Dir: dst, K: 1, Start: func(_, h int64) { held = h }})
		served := second.Wait()
		if err != nil || !a.OK {
			t.Fatalf("resume %+v, %v", a, err)
		}
		if held < 4*xferChunk || served[0].Sent > 16*xferChunk-held {
			t.Fatalf("resume held %d and sent %d: want only what the cut run did not verify", held, served[0].Sent)
		}
		if digest(t, src) != digest(t, filepath.Join(dst, "offer")) {
			t.Fatal("differs from the source")
		}
	})
}

type session struct {
	io.ReadWriter
	c *xfertest.Conn
}

func (s session) Close() error { return s.c.Close() }
func (s session) Reset() error { return s.c.Reset() }

// Invariant "a cut is not an end": the receiver's End (nfltr-send's
// senderEnd) takes only the sender's clean close as its word that it read
// the answer; a session reset under the answer is ErrUnconfirmed (spec
// End.tla, mutant close-confirms). A transport whose close is not
// authenticated (a cut that reads as io.EOF) breaks this.
func TestResetAfterTheAnswerIsUnconfirmed(t *testing.T) {
	t.Parallel()
	src := source(t, offer(t, 1, 10))
	for _, tc := range []struct {
		name   string
		end    func(*xfertest.Conn) error
		unconf bool
	}{{"close", (*xfertest.Conn).Close, false}, {"reset", (*xfertest.Conn).Reset, true}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := xfertest.Pipe()
				go func() { _, _, _ = src.Serve(a); _ = tc.end(a) }()
				ans, err := xfer.ReceiveFrom(ctx(t), b, xfer.Receiving{Dir: t.TempDir(),
					End: func(c xfer.Session) error { _, err := io.Copy(io.Discard, c); return err }})
				if !ans.OK || errors.Is(err, xfer.ErrUnconfirmed) != tc.unconf {
					t.Fatalf("answer %+v, %v: want unconfirmed %v", ans, err, tc.unconf)
				}
			})
		})
	}
}

// Source.Sum is the digest the receiver reads, and Receiving.Sum refuses a
// first session of any other offer before a stage opens (an anonymous
// share's stripes are keyed by it).
func TestSumBindsTheOffer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := offer(t, 2, xferChunk+3)
		sum, err := source(t, src).Sum()
		if err != nil || len(sum) != 64 {
			t.Fatalf("Sum %q, %v", sum, err)
		}
		wrong := &xfertest.Sender{Source: source(t, src)}
		f, _ := wrong.Open(ctx(t))
		dst := t.TempDir()
		if _, err := xfer.ReceiveFrom(ctx(t), f, xfer.Receiving{Dir: dst, Sum: strings.Repeat("0", 64)}); !errors.Is(err, xfer.ErrProtocol) {
			t.Fatalf("another offer's sum: %v, want ErrProtocol", err)
		}
		wrong.Wait()
		if es, _ := os.ReadDir(dst); len(es) != 0 {
			t.Fatalf("refused, yet %d entries in the receiving directory", len(es))
		}
		right := &xfertest.Sender{Source: source(t, src)}
		f, _ = right.Open(ctx(t))
		if a, err := xfer.ReceiveFrom(ctx(t), f, xfer.Receiving{Dir: dst, Sum: sum}); err != nil || !a.OK {
			t.Fatalf("the offer's own sum: %+v, %v", a, err)
		}
		right.Wait()
	})
}

// moved ends the session with xfer.ErrMoved after n bytes were read (its
// path went away).
type moved struct{ *cut }

func (m *moved) Read(p []byte) (int, error) {
	if m.n.Load() <= 0 {
		_ = m.c.Reset()
		return 0, fmt.Errorf("direct path lost: %w", xfer.ErrMoved)
	}
	return m.cut.Read(p)
}

// A session whose path went away (ErrMoved) is not a failure: K of them
// would end a receive (no session opens after K failures), moved ones are
// reopened and the transfer commits.
func TestMovedSessionsAreNotFailures(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := offer(t, 4, 3*xferChunk+5)
		dst := t.TempDir()
		snd := &xfertest.Sender{Source: source(t, src)}
		var mu sync.Mutex
		n := 0
		open := func(ctx context.Context) (xfer.Session, error) {
			c, err := snd.Open(ctx)
			if err != nil {
				return nil, err
			}
			x := c.(*xfertest.Conn)
			mu.Lock()
			n++
			m := n <= 3
			mu.Unlock()
			if m {
				return session{&moved{cutAfter(x, xferChunk)}, x}, nil
			}
			return x, nil
		}
		f, _ := open(ctx(t))
		a, err := xfer.ReceiveFrom(ctx(t), f, xfer.Receiving{Dir: dst, K: 2, Open: open})
		snd.Wait()
		if err != nil || !a.OK {
			t.Fatalf("receive after 3 moved sessions (K=2): %+v, %v", a, err)
		}
	})
}

// BenchmarkSmallFiles is 1,000 files of 4 KiB over one session: the
// per-file cost (frames, not bytes) the pipe's buffering decides.
func BenchmarkSmallFiles(b *testing.B) {
	d := filepath.Join(b.TempDir(), "offer")
	if err := os.MkdirAll(d, 0o755); err != nil {
		b.Fatal(err)
	}
	for i := range 1000 {
		if err := os.WriteFile(filepath.Join(d, fmt.Sprintf("f%04d", i)), make([]byte, 4<<10), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	s, err := xfer.NewSource([]string{d})
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		snd := &xfertest.Sender{Source: s}
		if a, err := snd.Receive(context.Background(), b.TempDir(), 1); err != nil || !a.OK {
			b.Fatal(a, err)
		}
		snd.Wait()
	}
	b.ReportMetric(float64(b.Elapsed().Microseconds())/float64(b.N*1000), "us/file")
}

// BenchmarkPipeline is the engine's ceiling with no network: one transfer
// over an in-memory session into the benchmark's directory, with where the
// receive's time went (xfer.Stages, ms per transfer). One 180 MiB file (a
// phone's video) and 10,000 files of 64 KiB (a file's sync at its end is
// per file).
func BenchmarkPipeline(b *testing.B) {
	for _, c := range []struct {
		name    string
		n, size int
	}{{"1x180MiB", 1, 180 << 20}, {"10000x64KiB", 10000, 64 << 10}} {
		b.Run(c.name, func(b *testing.B) {
			d := filepath.Join(b.TempDir(), "offer")
			if err := os.MkdirAll(d, 0o755); err != nil {
				b.Fatal(err)
			}
			buf := make([]byte, c.size)
			for i := range c.n {
				_, _ = rand.Read(buf)
				if err := os.WriteFile(filepath.Join(d, fmt.Sprintf("f%05d", i)), buf, 0o644); err != nil {
					b.Fatal(err)
				}
			}
			s, err := xfer.NewSource([]string{d})
			if err != nil {
				b.Fatal(err)
			}
			var st xfer.Stages
			b.SetBytes(int64(c.n) * int64(c.size))
			b.ResetTimer()
			for range b.N {
				x, y := xfertest.Pipe()
				go func() { _, _, _ = s.Serve(x); _ = x.Close() }()
				a, err := xfer.ReceiveFrom(context.Background(), session{y, y}, xfer.Receiving{Dir: b.TempDir(),
					Stages: func(s xfer.Stages) {
						st.Read += s.Read
						st.Stalled += s.Stalled
						st.Hash += s.Hash
						st.Write += s.Write
						st.Sync += s.Sync
						st.Finish += s.Finish
					}})
				if err != nil || !a.OK {
					b.Fatal(a, err)
				}
			}
			ms := func(d time.Duration) float64 { return float64(d.Milliseconds()) / float64(b.N) }
			b.ReportMetric(ms(st.Read), "read-ms")
			b.ReportMetric(ms(st.Stalled), "stalled-ms")
			b.ReportMetric(ms(st.Hash), "hash-ms")
			b.ReportMetric(ms(st.Write), "write-ms")
			b.ReportMetric(ms(st.Sync), "sync-ms")
			b.ReportMetric(ms(st.Finish), "finish-ms")
		})
	}
}
