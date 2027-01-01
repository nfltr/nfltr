// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/send/xfer"
)

// syncBuf is a bytes.Buffer the receive writes while the test reads.
type syncBuf struct {
	mu chan struct{}
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	return s.b.Write(p)
}
func (s *syncBuf) events(t *testing.T) []connectcli.Event {
	t.Helper()
	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	var out []connectcli.Event
	for _, l := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		if l == "" {
			continue
		}
		var e connectcli.Event
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("not a JSON event: %q", l)
		}
		out = append(out, e)
	}
	return out
}

// waitEvent waits for an event named name on b.
func waitEvent(t *testing.T, b *syncBuf, name string) []connectcli.Event {
	t.Helper()
	for deadline := stalltest.NewDeadline(5 * time.Second); !deadline.Passed(); time.Sleep(5 * time.Millisecond) {
		evs := b.events(t)
		for _, e := range evs {
			if e.Event == name {
				return evs
			}
		}
	}
	t.Fatalf("no %s event: %+v", name, b.events(t))
	return nil
}

// A receive says what arrives as it arrives (the Android app's inbox
// bar): a receiving event with the transfer's total before the first
// byte lands, then received once committed, both naming the transfer.
func TestRecvEventsSayProgressAndTheEnd(t *testing.T) {
	src, a, b := twoFiles(t)
	s, err := xfer.NewSource([]string{filepath.Join(src, "a.bin"), filepath.Join(src, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	out := &syncBuf{mu: make(chan struct{}, 1)}
	serve := recvSession(t.TempDir(), nil, &connectcli.Events{W: out, Format: connectcli.FormatJSON}, nil)
	tr := transferOf(t, s, 1)
	serveAll(s, recvOver(t, serve, tr))
	evs := waitEvent(t, out, "received")
	total := int64(len(a) + len(b))
	first, last := evs[0], evs[len(evs)-1]
	if first.Event != "receiving" || first.Total == nil || *first.Total != total || first.BytesIn == nil || *first.BytesIn != 0 {
		t.Fatalf("first event %+v, want receiving 0 of %d", first, total)
	}
	if last.Event != "received" || last.BytesIn == nil || *last.BytesIn != total || last.Transfer != first.Transfer || first.Transfer == "" {
		t.Fatalf("last event %+v, want received %d of transfer %q", last, total, first.Transfer)
	}
}

// A refused transfer ends in receive_failed with the refusal: the app
// never shows it as landed.
func TestRecvEventsSayTheRefusal(t *testing.T) {
	src, _, _ := twoFiles(t)
	s, err := xfer.NewSource([]string{filepath.Join(src, "a.bin")})
	if err != nil {
		t.Fatal(err)
	}
	inbox := t.TempDir()
	if err := os.WriteFile(filepath.Join(inbox, "a.bin"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := &syncBuf{mu: make(chan struct{}, 1)}
	serve := recvSession(inbox, nil, &connectcli.Events{W: out, Format: connectcli.FormatJSON}, nil)
	serveAll(s, recvOver(t, serve, transferOf(t, s, 1)))
	evs := waitEvent(t, out, "receive_failed")
	if e := evs[len(evs)-1]; e.Message == "" || e.Transfer == "" {
		t.Fatalf("receive_failed %+v, want the refusal and the transfer", e)
	}
}
