// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/internal/bytequeue"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"golang.org/x/net/http/httpguts"
)

// serveE2EE handles a single E2EE TLS passthrough session.
//
// The gRPC byte stream carries raw TLS records from the client via the server's
// SNI router. The session is a net.Conn (sessionConn) over its queue and the
// stream, wrapped in a TLS server that terminates the client's TLS. Then:
//
//   - stream path (the default): an HTTP/1 session to an http:// backend gets
//     its own TCP connection to the backend. Requests are read only to set
//     Host to the backend's, as the reverse proxy does; responses go back as
//     bytes (serveE2EEStream). A session of one request takes a pooled
//     connection instead;
//   - HTTP path: a feature that must read every request (RequireBasicAuth,
//     RequireSharePolicy),
//     an https:// backend, or an h2 client gets net/http and a reverse proxy.
//
// The session ends from either side: the agent closing the TLS conn sends the
// relay a close, and a close from the relay ends the conn's reads.
func (t *tcpTunnel) serveE2EE(sessionID string, q *bytequeue.Queue, e2eeCfg *e2eeTLSConfig, defaultBackend string, client netip.Addr, wrap func(http.Handler) http.Handler) {
	tlsSide := newSessionConn(t, sessionID, q)

	backend, err := url.Parse(defaultBackend)
	if err != nil || defaultBackend == "" {
		t.logger.Warn("e2ee: no valid backend for reverse proxy",
			"session", sessionID, "backend", defaultBackend)
		_ = tlsSide.Close()
		return
	}
	serveE2EEConn(e2eeServerTLS(tlsSide, e2eeCfg.tlsConfig), backend, e2eeCfg.rewriteHost, client, wrap, t.logger, e2eeHeaderTimeout, nil)
}

// serveE2EEConn serves one E2EE session's TLS conn on the stream path or the
// HTTP path (serveE2EE). client is the visitor's address the relay named
// (zero: none), its requests' X-Forwarded-For; header bounds its handshake
// and each request's headers (e2eeHeaderTimeout but in tests). dial, when
// set, reaches the backend (tests: an in-memory one); nil dials it as a
// target and takes the shared pool, e2eeBackendTransport. conn is
// e2eeServerTLS's: a session cut in transit resets its backend's
// connection, never ends it cleanly (e2ee_cut.go).
func serveE2EEConn(conn *tls.Conn, backend *url.URL, rewriteHost bool, client netip.Addr, wrap func(http.Handler) http.Handler, logger *slog.Logger, header time.Duration, dial func(context.Context, string, string) (net.Conn, error)) {
	host := "" // the client's
	if rewriteHost {
		host = backend.Host
	}
	// The HTTP path's server sets its own deadlines from here on.
	_ = conn.SetReadDeadline(time.Now().Add(header))
	if wrap == nil && backend.Scheme == "http" {
		if err := conn.Handshake(); err != nil {
			_ = conn.Close()
			return
		}
		if p := conn.ConnectionState().NegotiatedProtocol; p == "" || p == "http/1.1" {
			serveE2EEStream(conn, backendAddr(backend), host, client, logger, header, dial)
			return
		}
	}
	serveE2EEHTTP(conn, backend, host, client, wrap, logger, header, dial)
}

// e2eeTransport is the E2EE sessions' transport to their backends: the
// shared pool, or one that dials with dial (tests).
func e2eeTransport(dial func(context.Context, string, string) (net.Conn, error)) http.RoundTripper {
	if dial == nil {
		return e2eeBackendTransport
	}
	tr := NewBackendTransport(nil, 0)
	tr.DialContext = backendDial(dial)
	return tr
}

// backendAddr is the backend URL's host:port.
func backendAddr(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "https" {
		return net.JoinHostPort(u.Hostname(), "443")
	}
	return net.JoinHostPort(u.Hostname(), "80")
}

// serveE2EEHTTP serves one TLS conn with net/http and a reverse proxy to
// backend, inside wrap when set.
func serveE2EEHTTP(conn *tls.Conn, backend *url.URL, host string, client netip.Addr, wrap func(http.Handler) http.Handler, logger *slog.Logger, header time.Duration, dial func(context.Context, string, string) (net.Conn, error)) {
	var handler http.Handler = &httputil.ReverseProxy{
		Transport:  e2eeTransport(dial),
		BufferPool: e2eeProxyBuffers,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = backend.Scheme
			pr.Out.URL.Host = backend.Host
			pr.Out.Host = backendHost(pr.In, host)
			setEdgeForwarded(pr.Out.Header, pr.In.Host, client)
		},
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
	}
	cut, proxy := cutOf(conn), handler
	handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cut.hold(proxy, w, r) })
	if wrap != nil {
		handler = wrap(handler)
	}

	serveHTTPConn(conn, handler, header)
}

// serveHTTPConn serves one connection with h until either side closes it.
// The listener closes once the server is done with the conn, so Serve
// returns instead of waiting on a second Accept. header is its
// ReadHeaderTimeout.
func serveHTTPConn(conn net.Conn, h http.Handler, header time.Duration) {
	ln := &singleConnListener{conn: conn, done: make(chan struct{})}
	server := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: header,
		IdleTimeout:       e2eeIdleTimeout,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				_ = ln.Close()
			}
		},
	}
	_ = server.Serve(ln)
}

// badGateway answers a request whose backend cannot be reached.
const badGateway = "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 12\r\nConnection: close\r\n\r\nBad Gateway\n"

// serveE2EEStream carries one E2EE session's HTTP/1 requests to the backend
// at addr. Requests are parsed only to set Host (host, or the client's when
// "") and the forwarded headers (setEdgeForwarded); their line, other headers
// and body framing go on as the client sent them, over a connection of the session's own. Responses are
// copied back as bytes. The client's end of input half-closes the backend
// connection, whose remaining responses still reach the client; a session
// ends when the backend closes. An input that ended short (a request body
// before its end, a switched stream cut in transit: cutOf) resets the
// backend connection instead: a half close would hand it a part as the
// whole. The backend's 101 to an upgrade (WebSocket) or
// 2xx to a CONNECT turns the rest of the session into a byte copy
// (switchWatch); after any other answer the next request is read as one.
//
// A session whose first request is also its last (Connection: close, no
// body) goes over the shared pool of backend connections instead
// (serveLastRequest): a connection dialed for one request costs a dial,
// an accept and a TIME_WAIT.
//
// Each request head is bounded in size (headReader) and every wait for the
// visitor in time (visitorPace); once the visitor ended its side, a quiet
// backend is too (goneReader).
func serveE2EEStream(client net.Conn, addr, host string, visitor netip.Addr, logger *slog.Logger, header time.Duration, dial func(context.Context, string, string) (net.Conn, error)) {
	defer func() { _ = client.Close() }()
	head := newHeadReader(client, visitor)
	defer head.done()
	br := bufio.NewReader(head)
	pace := &visitorPace{conn: client, header: header}
	pace.readHead()
	head.begin()
	req, err := http.ReadRequest(br)
	head.end()
	if err != nil {
		if errors.Is(err, errHeadTooLarge) {
			_, _ = io.WriteString(client, headTooLarge)
		}
		return
	}
	pace.passOn()
	if req.Close && req.ProtoAtLeast(1, 1) && req.Body == http.NoBody {
		serveLastRequest(client, br, req, addr, host, visitor, logger, dial)
		return
	}
	if dial == nil {
		dial = targetDialer().DialContext // bounded as every target dial
	}
	conn, err := dial(context.Background(), "tcp", addr)
	if err != nil {
		logger.Debug("e2ee: dial backend failed", "backend", addr, "error", err)
		_, _ = io.WriteString(client, badGateway)
		return
	}
	defer func() { _ = conn.Close() }()
	backend := &goneReader{Conn: conn}

	responses := make(chan struct{})
	sw := newSwitchWatch(pace.answered)
	go func() {
		defer close(responses)
		_ = copyPooled(watchedWriter{Writer: pacedWriter{client, pace}, w: sw}, backend)
		sw.end()
		// The backend is done: so is the session. Closing the client also
		// ends a request read still waiting on it.
		_ = client.Close()
	}()

	bw := bufio.NewWriter(conn)
	switched := false
	cut := cutOf(client)
	short := false // the visitor's input ended short of a request's or a switched stream's end
	for {
		boundBody(req, client)
		var ch chan bool
		if sw.full() { // the app owes many answers
			watchVisitor(client, br, backend, func() { ch = sw.expect(req) })
		} else {
			ch = sw.expect(req)
		}
		if err := writeStreamRequest(bw, req, host, visitor); err != nil {
			short = errors.Is(err, errBodyShort)
			break
		}
		head.done()
		// The body's bound ends with it.
		_ = client.SetReadDeadline(time.Time{})
		if ch != nil {
			watchVisitor(client, br, backend, func() { switched = sw.switched(ch) })
		}
		if switched { // the backend's 101 (or 2xx to CONNECT), not the client's ask
			in := &inputEnd{Reader: br}
			_, _ = io.Copy(conn, in)
			short = in.err != nil || cut.cut.Load() // not the visitor's own end of its stream
			break
		}
		pace.awaitRequest()
		if _, err := br.Peek(1); err != nil { // the client's end of input, or an idle one
			break
		}
		pace.readHead()
		head.begin()
		req, err = http.ReadRequest(br)
		head.end()
		if err != nil {
			break
		}
		pace.passOn()
	}
	sw.requestsEnd()
	if short {
		cutTarget(conn) // never a clean end after a part
	} else if hc, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = hc.CloseWrite()
	}
	if !switched { // another protocol's half close may be quiet for as long as it likes
		backend.visitorGone()
	}
	<-responses
}

// serveLastRequest answers req, a session's only request, through the
// pooled backend transport. The client's Connection: close ends its own
// connection, not the pooled one; the client gets Connection: close back.
// br is read to the visitor's end, after which a quiet backend's request is
// cancelled (lastRequestWatch).
func serveLastRequest(client net.Conn, br io.Reader, req *http.Request, addr, host string, visitor netip.Addr, logger *slog.Logger, dial func(context.Context, string, string) (net.Conn, error)) {
	req.RequestURI = ""
	setEdgeForwarded(req.Header, req.Host, visitor)
	req.URL.Scheme, req.URL.Host, req.Host = "http", addr, backendHost(req, host)
	req.Close = false
	req.Header.Del("Connection")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watch := &lastRequestWatch{cancel: cancel, waiting: true}
	defer watch.end()
	go func() { // ends with the session: serveE2EEStream closes client
		_, _ = io.Copy(io.Discard, br)
		watch.visitorGone()
	}()
	req = req.WithContext((&held{s: cutOf(client)}).taking(ctx, new(atomic.Pointer[backendConn])))
	resp, err := e2eeTransport(dial).RoundTrip(req)
	if err != nil {
		logger.Debug("e2ee: backend request failed", "backend", addr, "error", err)
		_, _ = io.WriteString(client, badGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	watch.wait(false)
	resp.Body = watchedBody{resp.Body, watch}
	resp.Header.Del("Connection")
	resp.Header.Del("Keep-Alive")
	resp.Close = true
	bw := bufio.NewWriter(client)
	if isStreamingResponse(resp) { // the head now, then each read as it comes (SSE, long poll)
		resp.Body = flushBeforeRead{ReadCloser: resp.Body, w: bw}
	}
	if resp.Write(bw) == nil {
		_ = bw.Flush()
	}
}

// flushBeforeRead flushes w before each read of a body that is written to
// w: what was written reaches the client before the read waits.
type flushBeforeRead struct {
	io.ReadCloser
	w *bufio.Writer
}

func (f flushBeforeRead) Read(p []byte) (int, error) {
	if err := f.w.Flush(); err != nil {
		return 0, err
	}
	return f.ReadCloser.Read(p)
}

// copyPooled copies src to dst through a pooled 32 KiB buffer. The wrappers
// hide net.TCPConn's WriteTo and ReadFrom (and bufio.Writer's ReadFrom),
// which would allocate a buffer of their own for every copy.
func copyPooled(dst io.Writer, src io.Reader) error {
	buf := e2eeProxyBuffers.Get()
	defer e2eeProxyBuffers.Put(buf)
	_, err := io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, buf)
	return err
}

// writeStreamRequest writes req to w as the client sent it, except Host
// (host, or the client's when "") and the forwarded headers. The head
// is flushed before the body is read, so a client waiting for
// "100 Continue" gets it from the backend.
func writeStreamRequest(w *bufio.Writer, req *http.Request, host string, visitor netip.Addr) error {
	chunked := len(req.TransferEncoding) > 0 // ReadRequest accepts only "chunked"
	setEdgeForwarded(req.Header, req.Host, visitor)
	_, _ = w.WriteString(req.Method + " " + req.RequestURI + " " + req.Proto + "\r\nHost: " + backendHost(req, host) + "\r\n")
	if chunked {
		_, _ = w.WriteString("Transfer-Encoding: chunked\r\n")
	}
	if len(req.Trailer) > 0 {
		names := make([]string, 0, len(req.Trailer))
		for k := range req.Trailer {
			names = append(names, k)
		}
		_, _ = w.WriteString("Trailer: " + strings.Join(names, ", ") + "\r\n")
	}
	// ReadRequest moved Host to req.Host and Transfer-Encoding/Trailer to
	// their fields; Content-Length stays in the header unless chunked.
	_ = req.Header.Write(w)
	_, _ = w.WriteString("\r\n")
	if err := w.Flush(); err != nil || req.Body == http.NoBody {
		return err
	}
	body := &inputEnd{Reader: req.Body}
	if !chunked {
		if err := copyPooled(w, body); err != nil {
			return body.short(err)
		}
		return w.Flush()
	}
	cw := httputil.NewChunkedWriter(w)
	if err := copyPooled(cw, body); err != nil {
		return body.short(err)
	}
	_ = cw.Close() // the last chunk; trailers and the final CRLF follow
	_ = req.Trailer.Write(w)
	_, _ = w.WriteString("\r\n")
	return w.Flush()
}

// errBodyShort is writeStreamRequest's failure when the request's body
// ended before its declared end (the visitor's read failed, not the
// backend's write): the backend holds a part of it.
var errBodyShort = errors.New("the request body ended short")

// inputEnd keeps its reader's failure (never io.EOF).
type inputEnd struct {
	io.Reader
	err error
}

func (r *inputEnd) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

// short is err, a copy's failure, as errBodyShort when the read failed.
func (r *inputEnd) short(err error) error {
	if r.err != nil {
		return fmt.Errorf("%w: %w", errBodyShort, r.err)
	}
	return err
}

// RequireBasicAuth makes every request through the E2EE sessions carry HTTP
// Basic Auth credentials creds ("user:password"); others get 401. The agent is
// the only hop that reads E2EE requests, so a credential check the tunnel
// promises (--basic-auth) must happen here. The backend does not get them.
// Call it before RunTCPTunnel.
func (s *E2EESetup) RequireBasicAuth(creds string) {
	s.cfg.addWrap(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, pass, ok := r.BasicAuth()
			if !ok || !hmac.Equal([]byte(user+":"+pass), []byte(creds)) {
				w.Header().Set("WWW-Authenticate", `Basic realm="nfltr"`)
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	// Last, as a share's policy may ask for the same credentials.
	s.cfg.lastHTTP = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if user, pass, ok := r.BasicAuth(); ok && hmac.Equal([]byte(user+":"+pass), []byte(creds)) {
				r.Header.Del("Authorization")
			}
			agentwire.DropBasicAuthCookie(r.Header) // the browser sends it on every path to the host
			next.ServeHTTP(w, r)
		})
	}
}

// singleConnListener is a net.Listener that serves exactly one connection;
// later Accept calls wait for Close and then return io.EOF.
type singleConnListener struct {
	conn      net.Conn
	done      chan struct{}
	once      sync.Once
	closeOnce sync.Once
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var accepted bool
	l.once.Do(func() { accepted = true })
	if accepted {
		return l.conn, nil
	}
	<-l.done
	return nil, io.EOF
}

// Close is safe to call concurrently: http.Server.Serve closes its
// listener on return while the ConnState hook may close it too.
func (l *singleConnListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

// backendHost is the Host a backend gets for the client's req: host when the
// agent rewrites it (E2EESetup.RewriteHost), else the host the client asked for.
func backendHost(req *http.Request, host string) string {
	if host != "" {
		return host
	}
	return req.Host
}

// edgeProxyHeaders are what proxies tell a backend about the client and the
// hop-by-hop headers. The agent is the E2EE session's first HTTP hop, so a
// client's own forwarded headers are claims it could make up (another host,
// another address) and go.
var edgeProxyHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip",
	"Keep-Alive", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate"}

// setEdgeForwarded sets h's forwarded headers as the HTTPS front that ends
// an E2EE session's TLS: the host the client asked for, https, and the
// client's address (X-Forwarded-For and X-Real-IP) as the relay accepted
// its connection (client; none when the relay named none, e.g. nfltr-relay
// before v0.33.0). It also drops the hop-by-hop headers a reverse proxy drops (RFC 9110 7.6.1), but
// Connection and Upgrade: the stream path keeps the client's connection
// semantics (close, a protocol upgrade) on its own backend connection.
func setEdgeForwarded(h http.Header, host string, client netip.Addr) {
	var connection []string // what stays of Connection: it names no header set below
	for _, f := range h["Connection"] {
		for sf := range strings.SplitSeq(f, ",") {
			switch sf = textproto.TrimString(sf); strings.ToLower(sf) {
			case "":
			case "close", "keep-alive", "upgrade":
				connection = append(connection, sf)
			default:
				h.Del(sf)
			}
		}
	}
	h.Del("Connection")
	if len(connection) > 0 {
		h.Set("Connection", strings.Join(connection, ", "))
	}
	for k := range h {
		// A CGI or WSGI service reads X_Real_IP and X-Real-IP as one.
		if strings.Contains(k, "_") && slices.Contains(edgeProxyHeaders, textproto.CanonicalMIMEHeaderKey(strings.ReplaceAll(k, "_", "-"))) {
			delete(h, k)
		}
	}
	if !httpguts.HeaderValuesContainsToken(h["Te"], "trailers") {
		h.Del("Te")
	}
	for _, k := range edgeProxyHeaders {
		h.Del(k)
	}
	h.Set("X-Forwarded-Host", host)
	h.Set("X-Forwarded-Proto", "https")
	if client.IsValid() {
		h.Set("X-Forwarded-For", client.String())
		h.Set("X-Real-Ip", client.String())
	}
}
