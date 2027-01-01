// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"context"
	"slices"
	"sync"
	"time"
)

// A store far away takes a second or more to an answer's first byte, and gives
// each connection little. A transfer reads a file through several sessions,
// each a chunk here and a chunk there or a long run, so what one of them asks
// for next is seldom what follows. All readers of an object together do read it
// in order: they share a window, a few ranges that follow one another, each
// asked for before it is needed and held in a buffer until it was read. A read
// outside the window is a request of its own.
//
// The buffers are for the whole process: a small machine's memory bounds them.
const (
	piece     = 4 << 20         // a range of a window
	piecesMax = 4               // and how many, in the process
	idle      = 3 * time.Second // a window nobody read in for so long may move elsewhere
	behind    = time.Second     // and its first range may go, when the reads are past it
)

var (
	pieces  = make(chan struct{}, piecesMax)
	buffers = sync.Pool{New: func() any { return new([piece]byte) }} // given back: used again, not left for the collector
)

// object is what readers share.
type object struct {
	l         Location
	name, tag string
	size      int64
}

var (
	windowsMu sync.Mutex
	windows   = map[object]*window{}
)

type window struct {
	b    *Bucket
	o    object
	ctx  context.Context
	stop context.CancelFunc
	refs int // readers (windowsMu)

	mu    sync.Mutex
	held  []*early       // in the file's order
	free  []*[piece]byte // buffers that no range is in
	reads int            // since the window is where it is
	last  time.Time      // of a read
	moved chan struct{}  // closed when a range was read, and made anew
}

// share is the object's window, for a reader that leaves it.
func (b *Bucket) share(o object) *window {
	windowsMu.Lock()
	defer windowsMu.Unlock()
	w := windows[o]
	if w == nil {
		w = &window{b: b, o: o, moved: make(chan struct{})}
		w.ctx, w.stop = context.WithCancel(context.Background())
		windows[o] = w
	}
	w.refs++
	return w
}

// leave ends one reader; with the last one, all that is on its way.
func (w *window) leave() {
	windowsMu.Lock()
	defer windowsMu.Unlock()
	if w.refs--; w.refs > 0 {
		return
	}
	delete(windows, w.o)
	w.stop()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.clear()
	w.release()
}

// read reads from at what the window has of it, waiting for it to come; false:
// it is not in the window, and there is no room for it.
func (w *window) read(ctx context.Context, p []byte, at int64) (int, bool, error) {
	e, err := w.take(ctx, at)
	if e == nil {
		return 0, err != nil, err
	}
	n, ok, err := e.read(ctx, p, int(at-e.at))
	w.mu.Lock()
	defer w.mu.Unlock()
	e.readers--
	e.used += n
	w.last = time.Now()
	e.last = w.last
	if i := slices.Index(w.held, e); i >= 0 && e.readers == 0 && e.used >= len(e.buf) { // no chunk is read twice, but for a cut
		w.drop(i)
	}
	close(w.moved)
	w.moved = make(chan struct{})
	return n, ok, err
}

// take is the range that at is in, with one more reader; it asks for what
// follows. Whoever is at the window's end waits for those behind, and a window
// that nobody reads in moves. nil: at is elsewhere, or there is no buffer.
func (w *window) take(ctx context.Context, at int64) (*early, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	start := at - at%piece
	i := w.find(at)
	for ; i < 0; i = w.find(at) {
		if len(w.held) > 0 && start != w.end() {
			if time.Since(w.last) < idle || slices.ContainsFunc(w.held, func(e *early) bool { return e.readers > 0 }) {
				return nil, nil
			}
			w.clear()
		}
		if len(w.held) == 0 {
			w.reads = 0
		}
		if w.ask(start, start) {
			continue
		}
		if len(w.held) == 0 {
			return nil, nil
		}
		// Until a range is read; one that nobody reads in goes after behind.
		moved, late := w.moved, time.NewTimer(max(behind-time.Since(w.held[0].last), time.Millisecond))
		if w.held[0].readers > 0 {
			late.Stop()
		}
		w.mu.Unlock()
		select {
		case <-moved:
		case <-late.C:
		case <-ctx.Done():
		}
		late.Stop()
		w.mu.Lock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	e := w.held[i]
	e.readers++
	w.last = time.Now()
	e.last = w.last
	// One read may be all that anybody wants here, but at the file's start.
	if w.reads++; w.reads > 1 || at == 0 {
		for w.end() < w.o.size && w.ask(w.end(), e.at-piece) {
		}
	}
	if w.end() == w.o.size {
		w.release()
	}
	return e, nil
}

func (w *window) find(at int64) int {
	return slices.IndexFunc(w.held, func(e *early) bool { return e.at <= at && at < e.end })
}

func (w *window) end() int64 { return w.held[len(w.held)-1].end }

// ask asks for the range at at, the window's last. When there is no buffer for
// it, the window's first range gives up its own, if it ends by past and was not
// read in for a while: what is left there is not wanted, or is of a session that
// fell behind.
func (w *window) ask(at, past int64) bool {
	if len(w.free) == 0 {
		select {
		case pieces <- struct{}{}:
			w.free = append(w.free, buffers.Get().(*[piece]byte))
		default:
			if len(w.held) == 0 || w.held[0].end > past || w.held[0].readers > 0 || time.Since(w.held[0].last) < behind {
				return false
			}
			w.drop(0)
		}
	}
	k := len(w.free) - 1
	w.held = append(w.held, w.early(at, min(at+piece, w.o.size), w.free[k]))
	w.free = w.free[:k]
	return true
}

// drop ends range i, that nobody reads in.
func (w *window) drop(i int) {
	e := w.held[i]
	e.cancel()
	<-e.ended
	w.free = append(w.free, e.whole)
	w.held = slices.Delete(w.held, i, i+1)
}

func (w *window) clear() {
	for _, e := range w.held {
		e.cancel() // all at once, before the wait for each
	}
	for len(w.held) > 0 {
		w.drop(0)
	}
}

// release gives the buffers that no range is in to other windows.
func (w *window) release() {
	for _, b := range w.free {
		buffers.Put(b)
		<-pieces
	}
	w.free = nil
}

// early is a range on its way into buf; it is read while it comes.
type early struct {
	at, end int64
	whole   *[piece]byte
	buf     []byte // the part of it that the range fills
	cancel  context.CancelFunc
	ended   chan struct{} // closed: nothing writes to buf any more

	readers, used int       // window.mu
	last          time.Time // of a read, or since it is asked for (window.mu)

	mu   sync.Mutex
	n    int           // came
	err  error         // no more comes
	more chan struct{} // closed when something came, and made anew
}

func (w *window) early(at, end int64, whole *[piece]byte) *early {
	ctx, cancel := context.WithCancel(w.ctx)
	e := &early{at: at, end: end, whole: whole, buf: whole[:end-at], cancel: cancel, ended: make(chan struct{}), last: time.Now(), more: make(chan struct{})}
	go func() {
		defer close(e.ended)
		for n, fails := 0, 0; n < len(e.buf); {
			body, err := w.b.span(ctx, w.o, at+int64(n), end)
			if err != nil {
				e.came(0, err)
				return
			}
			for err == nil && n < len(e.buf) {
				var m int
				if m, err = body.Read(e.buf[n:]); m > 0 {
					n, fails = n+m, 0
					e.came(m, nil)
				}
			}
			_ = body.Close()
			if n == len(e.buf) {
				return
			}
			// cut: the rest of this range is asked for again, alone
			if fails++; fails == 5 || ctx.Err() != nil {
				e.came(0, err)
				return
			}
		}
	}()
	return e
}

func (e *early) came(m int, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.n += m
	e.err = err
	close(e.more)
	e.more = make(chan struct{})
}

// read waits for the bytes from off on, as many as p has room for or the range
// has. false: the range failed before anybody wanted them, perhaps long ago; it
// is worth another request.
func (e *early) read(ctx context.Context, p []byte, off int) (int, bool, error) {
	p = p[:min(len(p), len(e.buf)-off)]
	for waited := false; ; waited = true {
		e.mu.Lock()
		n, err, more := e.n, e.err, e.more
		e.mu.Unlock()
		if n >= off+len(p) {
			return copy(p, e.buf[off:n]), true, nil // what came is written no more
		}
		if err != nil {
			return 0, waited, err
		}
		select {
		case <-more:
		case <-ctx.Done():
			return 0, true, ctx.Err()
		}
	}
}
