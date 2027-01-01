// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type seen struct{ header http.Header }

func (s *seen) RoundTrip(r *http.Request) (*http.Response, error) {
	s.header = r.Header.Clone()
	return answer(r, http.StatusOK, "ok", nil), nil
}

// The --basic-auth password and the session cookie are the tunnel's: the
// service never gets them, and gets its own cookies as they came. A signed-in visitor's own
// Authorization (an API's token) does reach the service.
func TestBasicAuthPasswordStaysAtTheTunnel(t *testing.T) {
	t.Parallel()
	tt, err := newTunnelTransport(&Config{BasicAuth: "alice:secret"})
	if err != nil {
		t.Fatal(err)
	}
	defer tt.close()
	service := &seen{}
	send := func(cookie string, auth func(*http.Request)) *http.Response {
		service.header = nil
		r := httptest.NewRequest(http.MethodGet, "http://localhost/x", nil)
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		auth(r)
		resp, err := tt.wrap(service).RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}
	password := func(r *http.Request) { r.SetBasicAuth("alice", "secret") }
	resp := send("", password)
	if resp.StatusCode != http.StatusOK || service.header == nil || service.header.Get("Authorization") != "" {
		t.Fatalf("%d, the service got %q", resp.StatusCode, service.header)
	}
	cookie := resp.Cookies()[0]
	session := cookie.Name + "=" + cookie.Value
	if send(session, password); service.header == nil || service.header.Get("Authorization") != "" {
		t.Errorf("with the session cookie the service got %q", service.header)
	}
	if send(session, func(r *http.Request) { r.Header.Set("Authorization", "Bearer own") }); service.header.Get("Authorization") != "Bearer own" {
		t.Errorf("the visitor's own token did not reach the service: %q", service.header)
	}
	for _, auth := range []func(*http.Request){password, func(*http.Request) {}} {
		if send("app=1; "+session+"; theme=dark", auth); service.header == nil || service.header.Get("Cookie") != "app=1; theme=dark" {
			t.Errorf("the service got the cookies %q, want its own alone", service.header["Cookie"])
		}
	}
}
