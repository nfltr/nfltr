// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package localendpoint

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// OwnHost serves h, except to a web page that had its own name resolve to
// this machine (DNS rebinding) to read what h serves: a browser then sends
// that name with the port h listens on. A loopback name is served, and so is
// a Host without that port (the public host a proxy in front passes on). On
// a unix socket or a pipe, which no page reaches, every Host is served.
func OwnHost(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if at, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok {
			name, port, err := net.SplitHostPort(r.Host)
			if err != nil { // no port: http's
				name, port = strings.Trim(r.Host, "[]"), "80"
			}
			if port == fmt.Sprint(at.Port) && !loopbackName(name) {
				http.Error(w, "this address answers only as "+at.String()+" or localhost: ask for http://"+at.String(), http.StatusForbidden)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

func loopbackName(name string) bool {
	ip := net.ParseIP(name)
	name = strings.ToLower(name)
	return name == "localhost" || strings.HasSuffix(name, ".localhost") || ip != nil && ip.IsLoopback()
}
