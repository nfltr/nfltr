// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package httpingress

import (
	"net/http"
	"net/textproto"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/platform/util"
	"golang.org/x/net/http/httpguts"
)

// WithoutHopByHop is the relay's edge: a visitor's hop-by-hop headers and
// its copies of the relay's own headers go here, before next sets any, so
// nothing the relay sets later is dropped or doubled by what the visitor
// sent. Every composition puts it in front of its routing (shares, sites,
// a key's own requests).
func WithoutHopByHop(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stripHopByHopHeaders(r.Header)
		r.Header.Del(agentservices.RequestHeader)
		for k := range r.Header {
			if strings.Contains(k, "_") && relaySets(strings.ReplaceAll(k, "_", "-")) {
				delete(r.Header, k)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// relaySets reports whether the relay or the agent sets the header name for
// a service. A CGI, FastCGI or WSGI service reads X_Real_IP and X-Real-IP as
// one variable, so a visitor's spelling with underscores is a copy too.
func relaySets(name string) bool {
	name = textproto.CanonicalMIMEHeaderKey(name)
	for _, prefix := range []string{"X-Forwarded-", "X-Nfltr-", "Nfltr-"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	switch name {
	case "X-Real-Ip", "X-Browse-Prefix", "X-Tunnel-Agent-Id", "X-Authenticated-Agent", "X-Auth-Method", "X-Fleet-Token-Id":
		return true
	}
	return false
}

// hopByHopHeaders are the headers httputil.ReverseProxy removes from a
// request it forwards (RFC 9110 7.6.1).
var hopByHopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// stripHopByHopHeaders rewrites h as httputil.ReverseProxy rewrites the
// request it forwards: the headers Connection names and the hop-by-hop
// headers go, a protocol upgrade and "Te: trailers" stay. A forwarding
// header that Connection names stays too: it tells the relay that a proxy
// on its own host sent the request (security.trust_loopback), and front
// replaces it before an agent sees it.
func stripHopByHopHeaders(h http.Header) {
	upgrade := ""
	if httpguts.HeaderValuesContainsToken(h["Connection"], "Upgrade") {
		upgrade = h.Get("Upgrade")
	}
	trailers := httpguts.HeaderValuesContainsToken(h["Te"], "trailers")
	for _, f := range h["Connection"] {
		for sf := range strings.SplitSeq(f, ",") {
			if sf = textproto.CanonicalMIMEHeaderKey(textproto.TrimString(sf)); sf != "" && !slices.Contains(clientProxyHeaders, sf) {
				h.Del(sf)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
	if trailers {
		h.Set("Te", "trailers")
	}
	if upgrade != "" {
		h.Set("Connection", "Upgrade")
		h.Set("Upgrade", upgrade)
	}
}

// addAgentHeaders adds an agent's response headers to the visitor's without
// their hop-by-hop ones: a Connection of the service names headers of its
// own connection, never one the relay adds for the visitor.
func addAgentHeaders(from map[string]*pb.HeaderValueList, to http.Header) {
	h := make(http.Header, len(from))
	util.CopyProtoHeadersToHTTPHeaders(from, h)
	stripHopByHopHeaders(h)
	for k, vs := range h {
		to[k] = append(to[k], vs...)
	}
}

// addAgentTrailers makes the trailers of an agent's response the visitor's,
// which follow the body: the ones HTTP lets be trailers (RFC 9110 6.5.1).
func addAgentTrailers(from map[string]*pb.HeaderValueList, to http.Header) {
	for k, vs := range from {
		if k = textproto.CanonicalMIMEHeaderKey(k); httpguts.ValidTrailerHeader(k) {
			to[http.TrailerPrefix+k] = vs.GetHeaderValues()
		}
	}
}
