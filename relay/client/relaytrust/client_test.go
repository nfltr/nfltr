// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaytrust

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// answers is a RoundTripper whose relay redirects with status to each
// request's next Location, and records what it was sent.
type answers struct {
	status int
	to     []string
	got    []string
}

func (a *answers) RoundTrip(r *http.Request) (*http.Response, error) {
	a.got = append(a.got, r.Method+" "+r.URL.String())
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}
	if n := len(a.got); n <= len(a.to) {
		resp.StatusCode = a.status
		resp.Header.Set("Location", a.to[n-1])
	}
	return resp, nil
}

// A relay's redirect is followed only to its own dashboard host, once, with
// the request unchanged; any other is an error that names the host and
// sends nothing there.
func TestClientFollowsOnlyTheRelaysDashboard(t *testing.T) {
	t.Parallel()
	const call = "https://relay.test:8443/api/v1/dashboard/machines?all=1"
	const own = "https://dashboard.relay.test:8443/api/v1/dashboard/machines?all=1"
	for name, tc := range map[string]struct {
		status int
		to     []string
		sent   int // requests that left
	}{
		"no redirect":          {0, nil, 1},
		"its dashboard":        {http.StatusTemporaryRedirect, []string{own}, 2},
		"under its shares":     {http.StatusTemporaryRedirect, []string{"https://dashboard.shares.test:8443/api/v1/dashboard/machines?all=1"}, 2},
		"twice":                {http.StatusTemporaryRedirect, []string{own, "https://dashboard.dashboard.relay.test:8443/api/v1/dashboard/machines?all=1"}, 2},
		"another host":         {http.StatusTemporaryRedirect, []string{"https://evil.test:8443/api/v1/dashboard/machines?all=1"}, 1},
		"loopback":             {http.StatusPermanentRedirect, []string{"http://127.0.0.1/admin"}, 1},
		"plain http":           {http.StatusTemporaryRedirect, []string{"http://dashboard.relay.test:8443/api/v1/dashboard/machines?all=1"}, 1},
		"another port":         {http.StatusTemporaryRedirect, []string{"https://dashboard.relay.test/api/v1/dashboard/machines?all=1"}, 1},
		"another path":         {http.StatusTemporaryRedirect, []string{"https://dashboard.relay.test:8443/admin"}, 1},
		"a user in its place":  {http.StatusTemporaryRedirect, []string{"https://u:p@dashboard.relay.test:8443/api/v1/dashboard/machines?all=1"}, 1},
		"the same host":        {http.StatusTemporaryRedirect, []string{"/elsewhere"}, 1},
		"a GET of what it was": {http.StatusFound, []string{own}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rt := &answers{status: tc.status, to: tc.to}
			resp, err := Client(&http.Client{Transport: rt}).Post(call, "application/json", strings.NewReader("{}"))
			if err == nil {
				_ = resp.Body.Close()
			}
			ok := tc.sent == len(tc.to)+1
			if len(rt.got) != tc.sent || (err == nil) != ok {
				t.Fatalf("sent %q, err %v; want %d requests, an error: %v", rt.got, err, tc.sent, !ok)
			}
			if err != nil && !strings.Contains(err.Error(), "nothing was sent there") {
				t.Errorf("the error does not say so: %v", err)
			}
		})
	}
}

// A client's own redirect rule stays, and the caller's client is not changed.
func TestClientKeepsACallersOwnRule(t *testing.T) {
	t.Parallel()
	rt := &answers{status: http.StatusFound, to: []string{"https://evil.test/"}}
	hc := &http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := Client(hc).Get("https://relay.test/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || len(rt.got) != 1 {
		t.Fatalf("HTTP %d after %q, want the caller's rule: 302 itself", resp.StatusCode, rt.got)
	}
	plain := &http.Client{}
	if Client(plain); plain.CheckRedirect != nil {
		t.Fatal("Client changed the caller's client")
	}
}
