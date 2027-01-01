// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package rtc

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func loopback(ip net.IP) bool { return ip.IsLoopback() }

// pair is two connections on loopback with one data channel open between
// them, as Streams (offerer's, answerer's).
func pair(t *testing.T) (*Stream, *Stream) {
	t.Helper()
	cfg := Config{IPFilter: loopback, Loopback: true}
	a, err := NewPeerConnection(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewPeerConnection(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	got := make(chan *Stream, 2)
	open := func(d *webrtc.DataChannel) {
		d.OnOpen(func() {
			s, err := NewStream(d)
			if err != nil {
				t.Error(err)
			}
			got <- s
		})
	}
	b.OnDataChannel(open)
	d, err := a.CreateDataChannel("s1", nil)
	if err != nil {
		t.Fatal(err)
	}
	open(d)
	o, err := a.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	od, err := SetLocal(a, o, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.SetRemoteDescription(*od); err != nil {
		t.Fatal(err)
	}
	an, err := b.CreateAnswer(nil)
	if err != nil {
		t.Fatal(err)
	}
	ad, err := SetLocal(b, an, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetRemoteDescription(*ad); err != nil {
		t.Fatal(err)
	}
	var s [2]*Stream
	for i := range s {
		select {
		case s[i] = <-got:
		case <-stalltest.After(20 * time.Second):
			t.Fatal("no data channel open")
		}
	}
	if s[0].d == d {
		return s[0], s[1]
	}
	return s[1], s[0]
}

// TestStreamHalfClose: bytes larger than a chunk and than High arrive
// whole and in order, then io.EOF at the writer's CloseWrite; the other
// way still carries bytes after it (a half close).
func TestStreamHalfClose(t *testing.T) {
	x, y := pair(t)
	data := make([]byte, 6<<20+123)
	_, _ = rand.Read(data)
	werr := make(chan error, 1)
	go func() {
		_, err := x.Write(data)
		if err == nil {
			err = x.CloseWrite()
		}
		werr <- err
	}()
	got, err := io.ReadAll(y)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read %d bytes, %v; want %d intact", len(got), err, len(data))
	}
	if err := <-werr; err != nil {
		t.Fatal(err)
	}
	if _, err := y.Write([]byte("back")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(x, b); err != nil || string(b) != "back" {
		t.Fatalf("after CloseWrite the other way: %q, %v", b, err)
	}
}

// TestStreamResetEndsPeer: Reset ends the peer's Read with an error (not
// io.EOF: what was in flight is lost, the end was not sent).
func TestStreamResetEndsPeer(t *testing.T) {
	x, y := pair(t)
	if err := x.Reset(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := y.Read(make([]byte, 1)); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Read after the peer's Reset: no error")
		}
	case <-stalltest.After(10 * time.Second):
		t.Fatal("Read after the peer's Reset hangs")
	}
}

// TestStreamRefusesOtherText: a text message other than the end is not
// the stream's.
func TestStreamRefusesOtherText(t *testing.T) {
	x, y := pair(t)
	if _, err := x.rwc.WriteDataChannel([]byte("hello"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := y.Read(make([]byte, 8)); err != ErrMessage {
		t.Fatalf("Read of a foreign text message: %v, want ErrMessage", err)
	}
}

// TestStreamCoalescesSmallWrites: with coalesce, a run of small writes (a
// receiver's acknowledgements) reaches the peer as one message, in order
// with a large write after it, and CloseWrite sends what is held before the
// end; without (native: Coalesce 0) each small write is its own message.
func TestStreamCoalescesSmallWrites(t *testing.T) {
	x, y := pair(t)
	x.coalesce = 50 * time.Millisecond
	for i := range 10 {
		if _, err := x.Write([]byte{'a' + byte(i), 1, 2, 3, 4}); err != nil {
			t.Fatal(err)
		}
	}
	big := bytes.Repeat([]byte{7}, Small+1)
	if _, err := x.Write(big); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1<<10)
	if n, err := y.Read(b); err != nil || n != 50 || b[0] != 'a' || b[45] != 'j' {
		t.Fatalf("first read: %d bytes %q, %v; want the 10 small writes as one 50-byte message", n, b[:min(n, 8)], err)
	}
	if _, err := io.ReadFull(y, b[:len(big)]); err != nil || !bytes.Equal(b[:len(big)], big) {
		t.Fatalf("the large write after them: %v", err)
	}
	if _, err := x.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	if err := x.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(y); err != nil || string(got) != "tail" {
		t.Fatalf("after CloseWrite: %q, %v; want the held tail, then the end", got, err)
	}

	x, y = pair(t) // Coalesce 0 here (native)
	for range 2 {
		if _, err := x.Write([]byte("ack!!")); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := y.Read(b); err != nil || n != 5 {
		t.Fatalf("native read: %d bytes, %v; want each small write its own 5-byte message", n, err)
	}
}
