// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/chunking"
)

// requestSlots admits the requests of one relay stream: limit run at once,
// of one visitor at most three quarters of them (ofSource), so its slow
// requests never take every slot. One more is refused at once, never queued.
type requestSlots struct {
	limit, ofSource int
	full, share     string // the refusals: over limit, over ofSource
	event           string // their log line
	logger          *slog.Logger

	mu       sync.Mutex
	running  int
	bySource map[string]int
	refused  int       // since the last log line
	logged   time.Time // when that was
}

func newRequestSlots(limit int, logger *slog.Logger) *requestSlots {
	ofSource := max(1, limit*3/4)
	return &requestSlots{
		limit: limit, ofSource: ofSource, logger: logger, bySource: make(map[string]int),
		event: "request refused with 429",
		full:  fmt.Sprintf("too many requests: the agent serves %d at once in all; try again, or raise CONCURRENCY (now %d) on the agent", limit, limit),
		share: fmt.Sprintf("too many requests from one address: the agent serves %d at once from each; try again, or raise CONCURRENCY (now %d) on the agent: an address gets three quarters of it", ofSource, limit),
	}
}

// admit takes a request of source, whose done gives its slot back, or
// refuses it: refusal is what its visitor is told, done is nil. A relay
// that names no visitor ("") is held to the limit of all alone.
func (r *requestSlots) admit(source string) (done func(), refusal string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.running >= r.limit:
		refusal = r.full
	case source != "" && r.bySource[source] >= r.ofSource:
		refusal = r.share
	default:
		r.running++
		r.bySource[source]++
		return func() { r.done(source) }, ""
	}
	r.logLocked(refusal, source)
	return nil, refusal
}

// logLocked logs a refusal, at most one line in refusalLogEvery with how
// many came since the last; r.mu held.
func (r *requestSlots) logLocked(refusal, source string) {
	r.refused++
	if now := time.Now(); r.logged.IsZero() || now.Sub(r.logged) >= refusalLogEvery {
		r.logger.Warn(r.event, "reason", refusal, "address", source, "refused", r.refused)
		r.refused, r.logged = 0, now
	}
}

func (r *requestSlots) done(source string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.running--
	if r.bySource[source]--; r.bySource[source] == 0 {
		delete(r.bySource, source)
	}
}

// refusedResponse answers msg, a request refused for its slot.
func refusedResponse(msg *pb.HTTPProxyRequest, refusal string) *pb.HTTPProxyResponse {
	resp := errorResponse(msg, http.StatusTooManyRequests, refusal)
	resp.Response.Headers["Retry-After"] = &pb.HeaderValueList{HeaderValues: []string{refusedRetryAfter}}
	return resp
}

// requestSource is the visitor the relay named in r (sourceKey).
func requestSource(r *pb.HTTPRequest) string {
	if vs := r.GetHeaders()["X-Forwarded-For"].GetHeaderValues(); len(vs) > 0 {
		return forwardedSource(vs[0])
	}
	return ""
}

// boundUpload is a streamed request body whose request is ended once a
// read waited bodyStallTimeout for its next chunk.
type boundUpload struct {
	*chunking.Upload
	timer   *time.Timer
	stalled atomic.Bool
}

func newBoundUpload(u *chunking.Upload, end func()) *boundUpload {
	b := &boundUpload{Upload: u}
	b.timer = time.AfterFunc(bodyStallTimeout, func() {
		b.stalled.Store(true)
		end()
	})
	b.timer.Stop() // runs only during a read
	return b
}

func (b *boundUpload) Read(p []byte) (int, error) {
	b.timer.Reset(bodyStallTimeout)
	defer b.timer.Stop()
	return b.Upload.Read(p)
}

// The answer to a request whose body stopped coming.
const (
	stalledMessage = "the request body stopped coming"
	stalledStatus  = http.StatusRequestTimeout
)
