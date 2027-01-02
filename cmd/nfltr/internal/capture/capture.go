// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package capture records and replays HTTP traffic exchanges observed by
// the nfltr agent's local capture/intercept feature.
package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// CapturedExchange represents a single HTTP request/response pair.
type CapturedExchange struct {
	ID              string            `json:"id"`
	Timestamp       time.Time         `json:"timestamp"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	RequestHeaders  map[string]string `json:"request_headers,omitempty"`
	RequestBody     string            `json:"request_body,omitempty"`
	RequestBodySize int               `json:"request_body_bytes"`
	StatusCode      int               `json:"status_code"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	ResponseBody    string            `json:"response_body,omitempty"`
	ResponseBodyLen int               `json:"response_body_bytes"`
	DurationMs      int64             `json:"duration_ms"`
	Backend         string            `json:"backend,omitempty"`
	Error           string            `json:"error,omitempty"`
}

// CaptureFile manages writing captured traffic to a JSON file.
type CaptureFile struct {
	mu       sync.Mutex
	file     *os.File
	encoder  *json.Encoder
	count    int
	closed   bool
	maxBody  int
	filename string
}

// NewCaptureFile creates a new capture file writer.
// If filename is empty, generates nfltr-capture-<timestamp>.json.
func NewCaptureFile(filename string, maxBodyBytes int) (*CaptureFile, error) {
	if filename == "" {
		filename = fmt.Sprintf("nfltr-capture-%s.json", time.Now().Format("20060102-150405"))
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = 8192
	}

	f, err := os.Create(filename)
	if err != nil {
		return nil, fmt.Errorf("create capture file: %w", err)
	}

	// Write opening bracket for JSON array.
	if _, err := f.WriteString("[\n"); err != nil {
		_ = f.Close()
		return nil, err
	}

	return &CaptureFile{
		file:     f,
		encoder:  json.NewEncoder(f),
		maxBody:  maxBodyBytes,
		filename: filename,
	}, nil
}

// ErrClosed is what Record returns once the file is closed.
var ErrClosed = errors.New("capture file closed")

// Record writes a captured exchange to the file. After Close it writes
// nothing and returns ErrClosed.
func (c *CaptureFile) Record(ex CapturedExchange) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}

	// Truncate bodies.
	if len(ex.RequestBody) > c.maxBody {
		ex.RequestBody = ex.RequestBody[:c.maxBody] + "...[truncated]"
	}
	if len(ex.ResponseBody) > c.maxBody {
		ex.ResponseBody = ex.ResponseBody[:c.maxBody] + "...[truncated]"
	}

	// Write comma separator between entries.
	if c.count > 0 {
		_, _ = c.file.WriteString(",\n")
	}

	c.encoder.SetIndent("", "  ")
	_ = c.encoder.Encode(ex)
	c.count++
	return nil
}

// Close finalizes the JSON array and closes the file.
func (c *CaptureFile) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true

	_, _ = c.file.WriteString("]\n")
	_ = c.file.Close()
	log.Printf("Captured %d requests → %s", c.count, c.filename)
}

// InterceptLog prints a one-line request/response summary to stderr.
func InterceptLog(method, url string, statusCode int, durationMs int64, bodySize int, backend string) {
	fmt.Fprintf(os.Stderr, "  %s %s → %s (%dms, %s) → %s\n",
		cliutil.Cyan(fmt.Sprintf("%-4s", method)),
		url,
		cliutil.StatusColor(statusCode),
		durationMs,
		HumanBytes(bodySize),
		backend,
	)
}

// HumanBytes formats byte counts for display.
func HumanBytes(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fMB", float64(n)/float64(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fKB", float64(n)/float64(1<<10))
	default:
		return fmt.Sprintf("%dB", n)
	}
}

// FlattenHeaders converts http.Header to a simple map (first value only).
func FlattenHeaders(h http.Header) map[string]string {
	m := make(map[string]string, len(h))
	for k, vs := range h {
		if len(vs) > 0 {
			m[k] = vs[0]
		}
	}
	return m
}
