// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// What the visitors of a shared service, its relay and its direct peers may
// make the agent hold. Each limit
// is charged where a request or a response enters the agent, to the visitor
// it came from and to all of them, and given back when that request ends.
// How many connections a visitor may open is the relay's to bound
// (security.conn_limit).
//
// The times are constants, so that no test changes them under another
// test's sessions (a test's write raced with the reads of a session an
// earlier test left); a test that wants a shorter header bound passes its
// own.
const (
	// e2eeHeaderTimeout bounds an E2EE session's TLS handshake and the
	// headers of each request read here, and e2eeIdleTimeout the wait
	// between requests: the relay's own HTTPS front uses the same bounds
	// (http.server.read_header_timeout, http.server.idle_timeout), and E2EE
	// moves that front to the agent. A session is idle only with no
	// response owed: a download, an event stream or a slow answer never is,
	// nor is a session that switched protocols (WebSocket).
	e2eeHeaderTimeout = 10 * time.Second
	e2eeIdleTimeout   = 120 * time.Second
	// bodyStallTimeout bounds the wait for the next bytes of a request's
	// body, not the whole upload. The relay cuts a stalled upload of a
	// share it reads after default.request.timeout (60 s).
	bodyStallTimeout = 5 * time.Minute
	// goneQuietTimeout is how long a backend may be quiet once its visitor
	// ended its side: a visitor that only half-closed still gets a response
	// that keeps coming, however long. A raw session's target has as long
	// to take the rest of what its client sent (finishTarget).
	goneQuietTimeout = 120 * time.Second
	// ackStallTimeout bounds the wait for the relay's next ack of a
	// response, the visitor's reading. The relay gives up a visitor that
	// takes nothing after default.request.timeout (60 s).
	ackStallTimeout = 15 * time.Minute

	// refusedRetryAfter is the Retry-After, in seconds, of a request refused
	// for its slot (requestSlots), and refusalLogEvery how often the agent
	// logs such refusals, however many come.
	refusedRetryAfter = "1"
	refusalLogEvery   = 10 * time.Second

	// maxFreshConns is how many sessions' own connections (openFresh) a
	// relay may have the agent hold at once: one for each session that
	// lost its direct path and is still open, and on a TCP link at most 16
	// for nf1 sessions beside another.
	maxFreshConns = 512

	// maxUnadmitted is how many sessions one relay tunnel holds whose client
	// has not proved yet who it is (sessionAdmission), three quarters of
	// them at most from one address, and maxUnadmittedBytes what those
	// sessions hold unread, shared alike. A client is admitted within a few
	// round trips; the relay, which writes the opens, may let each last its
	// e2eeHeaderTimeout.
	maxUnadmitted              = 1024
	maxUnadmittedBytes         = 64 << 20
	maxUnadmittedBytesOfSource = maxUnadmittedBytes * 3 / 4

	// maxRequestHead is the longest request line and headers, as net/http's
	// server takes. Past ownRequestHead a head is charged to requestHeads:
	// browsers and servers stop well below it.
	maxRequestHead          = http.DefaultMaxHeaderBytes
	ownRequestHead          = 64 << 10
	maxRequestHeads         = 32 << 20
	maxRequestHeadsOfSource = 8 << 20

	// maxRewriteBody caps the text body responseBody buffers to rewrite.
	// All those of one agent hold at most maxRewrites, one visitor's half
	// of it (or one body). Bodies up to smallRewriteBody, which web pages
	// are, have a budget of their own, so a few large ones never cost a
	// page its rewriting.
	maxRewriteBody           = 50 << 20
	maxRewrites              = maxRewriteBody
	maxRewritesOfSource      = maxRewrites / 2
	smallRewriteBody         = 1 << 20
	maxSmallRewrites         = 16 << 20
	maxSmallRewritesOfSource = 4 << 20
	// overBudgetChunk is the chunk size of a text body its budget refused:
	// a few of them, not of chunking.MaxPayload, are what it then holds.
	overBudgetChunk = 256 << 10
)

// errOverBudget: a body goes on unrewritten, as its budget is spent.
var errOverBudget = errors.New("over the rewrite budget")

// byteBudget is how many bytes all sources, and each of them, may hold.
type byteBudget struct {
	max, ofSource int64

	mu    sync.Mutex
	total int64
	held  map[string]int64
}

func newByteBudget(most, ofSource int64) *byteBudget {
	return &byteBudget{max: most, ofSource: ofSource, held: make(map[string]int64)}
}

// take charges n bytes to source, or refuses at once. A source that holds
// nothing may take more than its share in one piece.
func (b *byteBudget) take(source string, n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	has := b.held[source]
	if b.total+n > b.max || has > 0 && has+n > b.ofSource {
		return false
	}
	b.total += n
	b.held[source] = has + n
	return true
}

func (b *byteBudget) give(source string, n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total -= n
	if b.held[source] -= n; b.held[source] <= 0 {
		delete(b.held, source)
	}
}

// sourceKey names the visitor at addr in a budget: an IPv4 address or an
// IPv6 /64, as the relay counts sources; "" when the relay named none.
func sourceKey(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.String()
		}
	}
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}

// forwardedSource is sourceKey of the X-Forwarded-For the relay set.
func forwardedSource(forwardedFor string) string {
	first, _, _ := strings.Cut(forwardedFor, ",")
	addr, err := netip.ParseAddr(strings.TrimSpace(first))
	if err != nil {
		return ""
	}
	return sourceKey(addr)
}

// requestHeads is charged by every request head read here (headReader).
var requestHeads = newByteBudget(maxRequestHeads, maxRequestHeadsOfSource)

// rewriteBudget is what one agent's responses hold to be rewritten.
type rewriteBudget struct{ small, large *byteBudget }

func newRewriteBudget() *rewriteBudget {
	return &rewriteBudget{
		small: newByteBudget(maxSmallRewrites, maxSmallRewritesOfSource),
		large: newByteBudget(maxRewrites, maxRewritesOfSource),
	}
}

// read reads the text body r, length bytes long (-1: unknown), charged to
// source. whole is false when the body is over maxRewriteBody, or over a
// budget (errOverBudget): then b is what was read of it, and the rest is
// still in r. release gives the charge back.
func (rb *rewriteBudget) read(r io.Reader, length int64, source string) (b []byte, whole bool, release func(), err error) {
	pool := rb.small
	if length > smallRewriteBody {
		pool = rb.large
	}
	var small, large int64
	release = func() {
		rb.small.give(source, small)
		rb.large.give(source, large)
	}
	if length > maxRewriteBody {
		return nil, false, release, nil
	}
	if length >= 0 {
		if !pool.take(source, length) {
			return nil, false, release, errOverBudget
		}
		if pool == rb.small {
			small = length
		} else {
			large = length
		}
		b = make([]byte, length)
		n, err := io.ReadFull(r, b)
		if err == io.EOF { // a body shorter than its length is cut
			err = io.ErrUnexpectedEOF
		}
		if length == 0 {
			err = nil
		}
		return b[:n], err == nil, release, err
	}
	for { // no length: charged piece by piece
		if len(b) == 0 {
			if !rb.small.take(source, smallRewriteBody) {
				return b, false, release, errOverBudget
			}
			small = smallRewriteBody
		} else {
			if len(b) >= maxRewriteBody {
				return b, false, release, nil
			}
			if !rb.large.take(source, smallRewriteBody) {
				return b, false, release, errOverBudget
			}
			large += smallRewriteBody
		}
		piece, err := io.ReadAll(io.LimitReader(r, smallRewriteBody))
		b = append(b, piece...)
		if err != nil || len(piece) < smallRewriteBody {
			return b, err == nil, release, err
		}
	}
}
