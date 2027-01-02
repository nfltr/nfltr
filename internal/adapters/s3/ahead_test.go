// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package s3_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/internal/adapters/s3/s3test"
)

// inMemory answers requests with a store in the same bubble, as a connection
// does: the header first, the body as it is written.
type inMemory struct {
	http.Handler
	far *far
}

// far is what a test sees of the ranges asked for, and does to one.
type far struct {
	mu       sync.Mutex
	asked    []string // the ranges
	now, top int      // on their way, and the most at once
	cut      string   // this one's body ends after its first MiB, once
}

func (f *far) begin(r string) (cut bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r == "" {
		return false
	}
	f.asked = append(f.asked, r)
	f.now++
	f.top = max(f.top, f.now)
	if cut = f.cut == r; cut {
		f.cut = ""
	}
	return cut
}

func (f *far) end(r string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r != "" {
		f.now--
	}
}

func (f *far) ranges() []string { f.mu.Lock(); defer f.mu.Unlock(); return slices.Clone(f.asked) }

type memAnswer struct {
	header http.Header
	status chan int
	body   *io.PipeWriter
	wrote  bool
	left   int // before the body is cut, when positive
}

func (a *memAnswer) Header() http.Header { return a.header }

func (a *memAnswer) WriteHeader(code int) {
	if !a.wrote {
		a.wrote = true
		a.status <- code
	}
}

func (a *memAnswer) Write(p []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	if a.left > 0 {
		if a.left -= len(p); a.left <= 0 {
			_ = a.body.CloseWithError(io.ErrUnexpectedEOF)
		}
	}
	return a.body.Write(p)
}

// closing is an answer's body; its Close is told once.
type closing struct {
	io.ReadCloser
	once sync.Once
	told func()
}

func (c *closing) Close() error { c.once.Do(c.told); return c.ReadCloser.Close() }

func (m inMemory) RoundTrip(req *http.Request) (*http.Response, error) {
	r, w := io.Pipe()
	a := &memAnswer{header: http.Header{}, status: make(chan int, 1), body: w}
	asked := req.Header.Get("Range")
	if m.far.begin(asked) {
		a.left = 1 << 20
	}
	in := req.Clone(req.Context())
	in.Host = req.URL.Host
	if in.Body == nil {
		in.Body = http.NoBody
	}
	stop := context.AfterFunc(req.Context(), func() { _ = w.CloseWithError(req.Context().Err()) })
	cut := make(chan struct{})
	go func() {
		defer stop()
		defer func() {
			if recover() != nil { // http.ErrAbortHandler: the connection is cut
				_ = w.CloseWithError(io.ErrUnexpectedEOF)
				close(cut)
				return
			}
			_ = w.Close()
		}()
		m.ServeHTTP(a, in)
		a.WriteHeader(http.StatusOK)
	}()
	select {
	case code := <-a.status:
		return &http.Response{StatusCode: code, Header: a.header, Body: &closing{ReadCloser: r, told: func() { m.far.end(asked) }}, Request: req}, nil
	case <-cut:
		m.far.end(asked)
		return nil, io.ErrUnexpectedEOF
	case <-req.Context().Done():
		m.far.end(asked)
		return nil, req.Context().Err()
	}
}

// farStore is a store whose first byte comes after 1.6 s, at 1.2 MB/s a
// connection, as one measured; and a file of n bytes in it.
func farStore(t *testing.T, n int) (*s3test.Store, *s3.Bucket, *far, []byte) {
	s, b := bucket(t)
	p := make([]byte, n)
	_, _ = rand.Read(p)
	s.Set("x", p)
	f := &far{}
	b.Through(inMemory{s, f})
	s.OnRequest(func(string, string) *s3test.Fault {
		return &s3test.Fault{Late: 1600 * time.Millisecond, Rate: 1_200_000}
	})
	return s, b, f, p
}

// chunk is what a transfer reads at once.
const chunk = 256 << 10

func readChunk(t *testing.T, r io.ReaderAt, p []byte, at int) {
	t.Helper()
	buf := make([]byte, chunk)
	n, err := r.ReadAt(buf, int64(at))
	if err != nil && !errors.Is(err, io.EOF) || !bytes.Equal(buf[:n], p[at:min(len(p), at+chunk)]) {
		t.Fatalf("at %d: %d bytes, %v", at, n, err)
	}
}

// inFar runs f in a bubble with a file of n bytes in a store far away, and
// then wants each buffer given back and no request left.
func inFar(t *testing.T, n int, f func(t *testing.T, s *s3test.Store, seen *far, p []byte, open func() *s3.Reader)) {
	s, b, seen, p := farStore(t, n)
	synctest.Test(t, func(t *testing.T) {
		_, tag, err := b.Stat(t.Context(), "x")
		must(t, err)
		f(t, s, seen, p, func() *s3.Reader { return b.Reader(t.Context(), "x", tag, int64(len(p))) })
		time.Sleep(time.Second) // the store's side of a connection ends too
		if n := s3.Pieces(); n != 0 || seen.now != 0 {
			t.Errorf("%d buffers are not given back, %d requests are left", n, seen.now)
		}
	})
}

// The time of a file from a store far away, and the longest that a reader waits
// on the way: a range is read while it comes, not once it is there.
func TestReaderReadsAhead(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv), and the buffers are the process's
	inFar(t, 64<<20, func(t *testing.T, _ *s3test.Store, _ *far, p []byte, open func() *s3.Reader) {
		r := open()
		began, last, longest := time.Now(), time.Now(), time.Duration(0)
		for at := 0; at < len(p); at += chunk {
			readChunk(t, r, p, at)
			longest, last = max(longest, time.Since(last)), time.Now()
		}
		took := time.Since(began)
		must(t, r.Close())
		t.Logf("64 MiB in %s (%.2f MB/s), the longest wait %s", took.Round(100*time.Millisecond), float64(len(p))/1e6/took.Seconds(), longest)
		if took > 25*time.Second { // 62 s range by range
			t.Errorf("64 MiB took %s", took)
		}
		if longest > 2*time.Second {
			t.Errorf("a reader waited %s", longest)
		}
	})
}

// A receive over a relay reads through eight sessions, each a chunk and then
// the eighth after it: together they are as fast as one that reads on, and no
// range is asked for twice, though each keeps its own pace.
func TestSessionsReadAheadTogether(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv), and the buffers are the process's
	inFar(t, 64<<20, func(t *testing.T, _ *s3test.Store, seen *far, p []byte, open func() *s3.Reader) {
		synctest.Wait() // the request for the tag has ended
		began := time.Now()
		var all sync.WaitGroup
		for k := range 8 {
			all.Go(func() {
				r := open()
				defer r.Close() //nolint:errcheck
				for at := k * chunk; at < len(p); at += 8 * chunk {
					readChunk(t, r, p, at)
					time.Sleep(time.Duration(k) * 5 * time.Millisecond)
				}
			})
		}
		all.Wait()
		took := time.Since(began)
		t.Logf("64 MiB through eight sessions in %s (%.2f MB/s), %d ranges", took.Round(100*time.Millisecond), float64(len(p))/1e6/took.Seconds(), len(seen.ranges()))
		if took > 25*time.Second { // 58 s with a range for each chunk
			t.Errorf("64 MiB took %s", took)
		}
		if n := len(seen.ranges()); n != 16 {
			t.Errorf("%d ranges for 16 times 4 MiB", n)
		}
	})
}

// However many files are read at once, the buffers are four: the others are read
// range by range, and all get their file.
func TestReadersShareTheBuffers(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv), and the buffers are the process's
	s, b, seen, p := farStore(t, 24<<20)
	s.Set("y", p)
	s.Set("z", p)
	synctest.Test(t, func(t *testing.T) {
		_, tag, err := b.Stat(t.Context(), "x")
		must(t, err)
		var mu sync.Mutex
		most := 0
		var all sync.WaitGroup
		for _, name := range []string{"x", "y", "z"} {
			all.Go(func() {
				r := b.Reader(t.Context(), name, tag, int64(len(p)))
				defer r.Close() //nolint:errcheck
				for at := 0; at < len(p); at += chunk {
					readChunk(t, r, p, at)
					mu.Lock()
					most = max(most, s3.Pieces())
					mu.Unlock()
				}
			})
		}
		all.Wait()
		if most != 4 || seen.top > 4+2 || seen.top < 4 {
			t.Errorf("%d buffers, %d ranges at once for three files", most, seen.top)
		}
		if n := s3.Pieces(); n != 0 || seen.now != 0 {
			t.Errorf("%d buffers are not given back, %d requests are left", n, seen.now)
		}
		time.Sleep(time.Second)
	})
}

// A session that reads elsewhere, or fell behind, reads alone and leaves the
// window where it is; a window that nobody reads in goes where the reads are,
// with one range until a second read; and the last to go away leaves nothing on
// its way.
func TestWindowMovesAndEnds(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv), and the buffers are the process's
	inFar(t, 96<<20, func(t *testing.T, _ *s3test.Store, seen *far, p []byte, open func() *s3.Reader) {
		asked := 0
		more := func(what string, want int) {
			t.Helper()
			synctest.Wait()
			if n := len(seen.ranges()); n-asked != want {
				t.Errorf("%s: %d ranges asked for, want %d", what, n-asked, want)
			}
			asked = len(seen.ranges())
		}
		r, r2 := open(), open()
		readChunk(t, r, p, 0)
		more("the start", 4)
		readChunk(t, r2, p, 40<<20)
		more("elsewhere", 1)
		readChunk(t, r, p, chunk)
		more("where the window is", 0)
		time.Sleep(4 * time.Second) // nobody reads
		readChunk(t, r, p, 60<<20)
		more("the window moves", 1)
		if n := s3.Pieces(); n != 4 {
			t.Errorf("%d buffers", n)
		}
		readChunk(t, r, p, 60<<20+chunk)
		more("a second read there", 3)
		for at := 64 << 20; at < 76<<20; at += chunk { // what is left of the range at 60 MiB is nobody's
			readChunk(t, r, p, at)
		}
		more("read on", 3) // for two that were read, and for what was left
		readChunk(t, r2, p, 60<<20+2*chunk)
		more("fell behind", 1)
		must(t, r2.Close())
		if seen.now == 0 || s3.Pieces() != 4 {
			t.Errorf("one of two is away: %d ranges on their way, %d buffers", seen.now, s3.Pieces())
		}
		began := time.Now()
		must(t, r.Close())
		if d := time.Since(began); d != 0 || s3.Pieces() != 0 || seen.now != 0 {
			t.Errorf("closed after %s, %d ranges on their way, %d buffers", d, seen.now, s3.Pieces())
		}
	})
}

// A range that failed before anybody wanted it is asked for again when somebody
// does; whoever waited for it hears of it. A read ends with its context.
func TestWindowAfterAFailure(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv), and the buffers are the process's
	s, b, _, p := farStore(t, 64<<20)
	synctest.Test(t, func(t *testing.T) {
		_, tag, err := b.Stat(t.Context(), "x")
		must(t, err)
		r := b.Reader(t.Context(), "x", tag, int64(len(p)))
		readChunk(t, r, p, 0)
		s.OnRequest(func(string, string) *s3test.Fault { return &s3test.Fault{Status: 503, Code: "SlowDown"} })
		at := chunk
		for ; at < 16<<20; at += chunk { // what is on its way comes; the ranges after it do not
			readChunk(t, r, p, at)
		}
		time.Sleep(time.Minute)
		s.OnRequest(nil)
		readChunk(t, r, p, at)
		s.OnRequest(func(string, string) *s3test.Fault { return &s3test.Fault{Status: 503, Code: "SlowDown"} })
		began := time.Now()
		for err = nil; err == nil && at < len(p); at += chunk {
			_, err = r.ReadAt(make([]byte, chunk), int64(at))
		}
		if d := time.Since(began); err == nil || d > 10*time.Second { // Patient's 5 s, twice at most
			t.Errorf("a store that is down: %v after %s", err, d)
		}
		must(t, r.Close())

		s.OnRequest(func(string, string) *s3test.Fault { return &s3test.Fault{Late: 4 * time.Second} })
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		began = time.Now()
		r = b.Reader(ctx, "x", tag, int64(len(p)))
		if _, err := r.ReadAt(make([]byte, chunk), 0); !errors.Is(err, context.DeadlineExceeded) || time.Since(began) != time.Second {
			t.Errorf("%v after %s", err, time.Since(began))
		}
		must(t, r.Close())
		time.Sleep(time.Second)
	})
}

// A range that is cut has its rest asked for again, and nothing else is.
func TestReaderAsksForOneRangeAgain(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv), and the buffers are the process's
	inFar(t, 24<<20, func(t *testing.T, _ *s3test.Store, seen *far, p []byte, open func() *s3.Reader) {
		seen.cut = fmt.Sprintf("bytes=%d-%d", 8<<20, 12<<20-1)
		r := open()
		for at := 0; at < len(p); at += chunk {
			readChunk(t, r, p, at)
		}
		must(t, r.Close())
		var again []string
		for _, a := range seen.ranges() {
			var from, to int
			if _, err := fmt.Sscanf(a, "bytes=%d-%d", &from, &to); err != nil || from%(4<<20) != 0 {
				again = append(again, a)
				if from < 8<<20 || to != 12<<20-1 {
					t.Errorf("asked again: %s", a)
				}
			}
		}
		if len(again) != 1 || len(seen.ranges()) != 6+1 || seen.cut != "" {
			t.Errorf("%q of %q", again, seen.ranges())
		}
	})
}

// A file replaced while it is read ends the reading where the old bytes end.
func TestReaderAheadOfAReplacedFile(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv), and the buffers are the process's
	inFar(t, 64<<20, func(t *testing.T, s *s3test.Store, _ *far, p []byte, open func() *s3.Reader) {
		r := open()
		readChunk(t, r, p, 0)
		other := bytes.Clone(p)
		for i := range other {
			other[i]++
		}
		s.Set("x", other)
		at := chunk
		for ; at < len(p); at += chunk {
			buf := make([]byte, chunk)
			if n, err := r.ReadAt(buf, int64(at)); !bytes.Equal(buf[:n], p[at:at+n]) {
				t.Fatalf("at %d: bytes of the other file", at)
			} else if err != nil {
				if !errors.Is(err, s3.ErrOther) {
					t.Errorf("at %d: %v", at, err)
				}
				break
			}
		}
		if at != 16<<20 { // the ranges that were on their way
			t.Errorf("the reading ended at %d", at)
		}
		must(t, r.Close())
	})
}

// BenchmarkReaderNearby reads from a store on this machine.
func BenchmarkReaderNearby(b *testing.B) {
	s, bk := bucket(b)
	p := make([]byte, 256<<20)
	s.Set("x", p)
	_, tag, err := bk.Stat(b.Context(), "x")
	must(b, err)
	buf := make([]byte, chunk)
	b.SetBytes(int64(len(p)))
	for b.Loop() {
		r := bk.Reader(b.Context(), "x", tag, int64(len(p)))
		for at := 0; at < len(p); at += chunk {
			if _, err := r.ReadAt(buf, int64(at)); err != nil {
				b.Fatal(err)
			}
		}
		must(b, r.Close())
	}
}
