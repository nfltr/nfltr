// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package capture

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestHumanBytes(t *testing.T) {
	cases := []struct {
		n    int
		want string
	}{
		{0, "0B"},
		{512, "512B"},
		{2048, "2.0KB"},
		{5 << 20, "5.0MB"},
	}
	for _, c := range cases {
		if got := HumanBytes(c.n); got != c.want {
			t.Errorf("HumanBytes(%d) = %q, want %q", c.n, got, c.want)
		}
	}
}

func TestFlattenHeaders(t *testing.T) {
	h := http.Header{
		"X-One": []string{"a", "b"},
		"X-Two": []string{},
	}
	got := FlattenHeaders(h)
	if got["X-One"] != "a" {
		t.Errorf("FlattenHeaders X-One = %q, want %q", got["X-One"], "a")
	}
	if _, ok := got["X-Two"]; ok {
		t.Errorf("FlattenHeaders should drop headers with no values, got %v", got)
	}
}

func TestNewCaptureFileRecordAndClose(t *testing.T) {
	f := filepath.Join(t.TempDir(), "capture.json")
	cf, err := NewCaptureFile(f, 0)
	if err != nil {
		t.Fatalf("NewCaptureFile: %v", err)
	}

	cf.Record(CapturedExchange{ID: "1", Method: "GET", URL: "/ping", StatusCode: 200})
	cf.Record(CapturedExchange{ID: "2", Method: "POST", URL: "/pong", StatusCode: 201})
	cf.Close()

	data, err := os.ReadFile(f)
	if err != nil {
		t.Fatalf("read capture file: %v", err)
	}

	var exchanges []CapturedExchange
	if err := json.Unmarshal(data, &exchanges); err != nil {
		t.Fatalf("capture file is not valid JSON: %v", err)
	}
	if len(exchanges) != 2 {
		t.Fatalf("got %d exchanges, want 2", len(exchanges))
	}
	if exchanges[0].ID != "1" || exchanges[1].ID != "2" {
		t.Errorf("unexpected exchange order/content: %+v", exchanges)
	}
}
