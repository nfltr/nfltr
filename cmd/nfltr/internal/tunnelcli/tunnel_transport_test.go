// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A response is recorded when its body is closed, which happens after the
// response is sent: closing the transport meanwhile must not lose it.
func TestRecordSurvivesCloseBeforeBodyClosed(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rec.json")
	tr, err := newTunnelTransport(&Config{Record: true, RecordFile: file})
	if err != nil {
		t.Fatal(err)
	}
	next := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("x"))}, nil
	})
	req := httptest.NewRequest("GET", "/ok", nil)
	resp, err := tr.wrap(next).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { tr.close(); close(closed) }()
	time.Sleep(50 * time.Millisecond)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	<-closed
	raw, _ := os.ReadFile(file)
	if !strings.Contains(string(raw), `"id": "req-1"`) {
		t.Fatalf("exchange lost: %s", raw)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
