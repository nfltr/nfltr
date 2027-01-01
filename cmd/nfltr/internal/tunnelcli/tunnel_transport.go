// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/capture"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/proxyauth"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

// recordBodyBytes is the most of a request body --record keeps (the
// capture file truncates it there).
const recordBodyBytes = 8192

// tunnelTransport is what nfltr http does with each tunnel request on its
// way to the backend (agent.WithBackendTransport): --allow-path,
// --basic-auth with its session cookie, the request log, --intercept and
// --record. It sees the requests of the ConnectHTTP stream and of link
// sessions alike.
type tunnelTransport struct {
	cfg      *Config
	served   atomic.Int64
	record   *capture.CaptureFile    // --record
	inflight sync.WaitGroup          // exchanges not yet recorded (their response body is still open)
	sessions *proxyauth.SessionStore // --basic-auth
	stop     context.CancelFunc
}

func newTunnelTransport(cfg *Config) (*tunnelTransport, error) {
	t := &tunnelTransport{cfg: cfg, stop: func() {}}
	if cfg.Record {
		cf, err := capture.NewCaptureFile(cfg.RecordFile, recordBodyBytes)
		if err != nil {
			return nil, err
		}
		t.record = cf
	}
	if cfg.BasicAuth != "" {
		t.sessions = proxyauth.NewSessionStore()
		ctx, cancel := context.WithCancel(context.Background())
		t.sessions.StartEviction(ctx, 5*time.Minute)
		t.stop = cancel
	}
	return t, nil
}

// recordGrace bounds how long close waits for responses still streaming.
const recordGrace = 5 * time.Second

func (t *tunnelTransport) close() {
	t.stop()
	if t.record != nil {
		// A response is recorded when its body is closed, which the agent
		// does after sending it: wait for those so a request served before
		// the stop is in the file.
		idle := make(chan struct{})
		go func() { t.inflight.Wait(); close(idle) }()
		select {
		case <-idle:
		case <-time.After(recordGrace):
			log.Printf("--record: closing with responses still open; their exchanges will be lost")
		}
		t.record.Close()
	}
}

// wrap puts the filters in front of an agent's backend transport
// (agent.WithBackendTransport). allow:wrapper — the SDK's hook signature.
func (t *tunnelTransport) wrap(next http.RoundTripper) http.RoundTripper {
	return filtered{t, next}
}

// filtered is one agent's backend transport behind the filters.
type filtered struct {
	t    *tunnelTransport
	next http.RoundTripper
}

func (f filtered) RoundTrip(r *http.Request) (*http.Response, error) {
	t, next := f.t, f.next
	start := time.Now()
	visit, _ := agent.RequestOf(r.Context())
	// --allow-path: a path outside the listed prefixes never reaches the local service.
	if !pathAllowed(t.cfg.AllowPaths, visit.URI) {
		t.served.Add(1)
		return answer(r, http.StatusNotFound, "not found", nil), nil
	}
	// --basic-auth: a valid session cookie, or valid credentials (which
	// get a session cookie so the browser stops prompting).
	// The service does not get the credentials: they are the tunnel's.
	var newSessionCookie string
	if t.cfg.BasicAuth != "" {
		given := proxyauth.CheckBasicAuth(r.Header, t.cfg.BasicAuth)
		if given {
			r.Header.Del("Authorization")
		}
		switch {
		case t.sessions.Valid(r.Header):
		case given:
			_, newSessionCookie = t.sessions.Issue()
		default:
			t.served.Add(1)
			return answer(r, http.StatusUnauthorized, "Unauthorized", http.Header{"Www-Authenticate": {`Basic realm="nfltr"`}}), nil
		}
		agentwire.DropBasicAuthCookie(r.Header)
	}
	var reqBody *countingBody
	if t.record != nil && r.Body != nil && r.Body != http.NoBody {
		reqBody = &countingBody{ReadCloser: r.Body, keep: recordBodyBytes + 1}
		r.Body = reqBody
	}
	if t.record != nil {
		t.inflight.Add(1) // done() releases it
	}
	ex := capture.CapturedExchange{
		ID: visit.TransactionID, Timestamp: start, Method: r.Method, URL: visit.URI,
		RequestHeaders: capture.FlattenHeaders(r.Header), Backend: backendOf(r),
	}
	resp, err := next.RoundTrip(r)
	if err != nil {
		log.Printf("Forward error for txn=%s: %v (sending 502)", visit.TransactionID, err)
		ex.StatusCode, ex.Error = http.StatusBadGateway, err.Error()
		t.done(ex, reqBody, start)
		return nil, err
	}
	if newSessionCookie != "" {
		resp.Header.Add("Set-Cookie", newSessionCookie)
	}
	ex.StatusCode, ex.ResponseHeaders = resp.StatusCode, capture.FlattenHeaders(resp.Header)
	if resp.StatusCode == http.StatusSwitchingProtocols {
		t.done(ex, reqBody, start) // its body is the upgraded connection
		return resp, nil
	}
	body := &countingBody{ReadCloser: resp.Body}
	body.onClose = func() {
		ex.ResponseBodyLen = body.n
		t.done(ex, reqBody, start)
	}
	resp.Body = body
	return resp, nil
}

// done logs, intercepts and records one exchange.
func (t *tunnelTransport) done(ex capture.CapturedExchange, reqBody *countingBody, start time.Time) {
	count := t.served.Add(1)
	ex.DurationMs = time.Since(start).Milliseconds()
	if ex.ID == "" {
		ex.ID = "req-" + strconv.FormatInt(count, 10) // a link session's request has no relay transaction
	}
	if ex.Error == "" {
		log.Printf("[%d] %s %s → %s → %d (%d bytes, txn=%s)", count, ex.Method, ex.URL, ex.Backend, ex.StatusCode, ex.ResponseBodyLen, ex.ID)
	}
	if t.cfg.Intercept {
		capture.InterceptLog(ex.Method, ex.URL, ex.StatusCode, ex.DurationMs, ex.ResponseBodyLen, ex.Backend)
	}
	if t.record != nil {
		if reqBody != nil {
			ex.RequestBody, ex.RequestBodySize = reqBody.kept.String(), reqBody.n
		}
		if err := t.record.Record(ex); err != nil {
			log.Printf("--record: %s %s (txn=%s) not recorded: %v", ex.Method, ex.URL, ex.ID, err)
		}
		t.inflight.Done()
	}
}

// backendOf is the backend URL a request goes to, without its query.
func backendOf(r *http.Request) string {
	u := *r.URL
	u.RawQuery, u.Fragment = "", ""
	return u.String()
}

// answer is a response nfltr http gives itself.
func answer(r *http.Request, code int, msg string, header http.Header) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	header.Set("Content-Type", "text/plain")
	return &http.Response{
		StatusCode: code, Status: strconv.Itoa(code) + " " + http.StatusText(code),
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: header, Body: io.NopCloser(strings.NewReader(msg)), ContentLength: int64(len(msg)), Request: r,
	}
}

// countingBody counts what is read through it, keeps the first keep
// bytes, and calls onClose once.
type countingBody struct {
	io.ReadCloser
	n       int
	keep    int
	kept    bytes.Buffer
	onClose func()
	closed  atomic.Bool
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n += n
	if room := b.keep - b.kept.Len(); room > 0 {
		b.kept.Write(p[:min(n, room)])
	}
	return n, err
}

func (b *countingBody) Close() error {
	err := b.ReadCloser.Close()
	if b.closed.CompareAndSwap(false, true) && b.onClose != nil {
		b.onClose()
	}
	return err
}
