// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The shares of make e2e-set: nfltr send and nfltr
// receive, real processes, through real relays, with no docker and no root.
// The relays listen on [::1] and the parties reach them on 127.0.0.1, where
// a lossyFront of the test loses their packets. The engine's own tests run
// the same faults on in-memory networks, seed by seed (sharelab,
// TestShareFaults); these say that the shipped processes do it too.

const (
	e2eLoss = 0.03
	e2eSize = 20 << 20
	e2eLost = 100              // packets one hop of e2eSize loses at least; about 450 are lost
	e2eWait = 60 * time.Second // against a hang only
)

func e2eSet(t *testing.T) {
	t.Helper()
	if os.Getenv("NFLTR_E2E") != "1" {
		t.Skip("the end-to-end set runs with NFLTR_E2E=1 (make e2e-set)")
	}
}

// TestE2EShareUnderLoss: a file arrives whole on every path while each hop
// loses packets, and went the way the row says.
func TestE2EShareUnderLoss(t *testing.T) {
	t.Parallel()
	e2eSet(t)
	for _, path := range []string{"direct", "relay", "chained"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			relays, rate := 1, int64(0)
			switch path {
			case "chained":
				relays = 2
			case "direct": // a quick machine moves the whole file by the relay (0.2 s) before the direct path is up
				rate = 1 << 20
			}
			n := newShareNet(t, relays, e2eLoss, rate)
			s := n.share(t, e2eSize)
			var lost string
			if path == "direct" {
				lost = filepath.Join(t.TempDir(), "lost")
				n.env = append(n.env, "NFLTR_TEST_UDP_LOSS="+strconv.Itoa(e2eLoss*100), "NFLTR_TEST_UDP_LOST="+lost)
			} else {
				n.flags = []string{"--relay-only"}
			}
			from := n.moved()
			send, recv := s.start(t)
			s.whole(t, send, recv)
			relayed := n.moved() - from
			if path == "direct" {
				fi, err := os.Stat(lost)
				if !strings.Contains(recv.output(), "Direct connection") || relayed > e2eSize/2 {
					t.Errorf("the relay carried %d bytes of a direct share:\n%s", relayed, recv.output())
				}
				if err != nil || fi.Size() < e2eLost {
					t.Errorf("the direct path lost too few packets to say anything: %v, %v", fi, err)
				}
				return
			}
			if relayed < 2*e2eSize { // to the relay, and from it
				t.Errorf("the relay carried %d bytes, want both legs of %d", relayed, e2eSize)
			}
			if lost := n.lost(); lost < 2*e2eLost {
				t.Errorf("the relay's hops lost %d packets, too few to say anything", lost)
			}
			if path == "chained" && n.chained(t) == 0 {
				t.Error("no byte crossed from relay to relay")
			}
		})
	}
}

// TestE2EShareCutAndResumed: one side is killed while the file moves. No
// name of the share appears at the receiver, and the same file shared again
// goes on from the bytes kept and arrives whole.
func TestE2EShareCutAndResumed(t *testing.T) {
	t.Parallel()
	e2eSet(t)
	for _, killed := range []string{"sender", "receiver"} {
		t.Run(killed+" killed", func(t *testing.T) {
			t.Parallel()
			n := newShareNet(t, 1, 0, 10<<20)
			n.flags = []string{"--relay-only"}
			s := n.share(t, e2eSize)
			send, recv := s.start(t)
			recv.waitFor(t, e2eWait, func(string) bool { return s.got(recv) >= e2eSize/4 })
			if killed == "sender" {
				send.kill()
				if code := recv.exitCode(t, e2eWait); code == 0 {
					t.Errorf("a receive cut part way exits 0:\n%s", recv.output())
				}
				if out := recv.output(); !strings.Contains(out, "kept") {
					t.Errorf("the receiver is not told that what came is kept:\n%s", out)
				}
			} else {
				recv.kill()
				if code := send.exitCode(t, e2eWait); code == 0 {
					t.Errorf("the send of a file nobody has exits 0:\n%s", send.output())
				}
			}
			kept := s.got(recv)
			s.nothing(t)
			n.setRate(0)
			send, recv = s.start(t)
			s.whole(t, send, recv)
			// What is kept is whole chunks: up to one per session short of
			// the last count.
			if first := s.first(recv); first < kept-4<<20 || first == 0 {
				t.Errorf("shared again it starts at %d bytes, want about the %d kept:\n%s", first, kept, recv.output())
			}
		})
	}
}

// TestE2EShareDiskFull: the receiver's disk has no room, from the start or
// once another program took it while the file was written. Both sides name
// the space, nothing carries the file's name, and the same file shared again
// once there is room arrives whole. NFLTR_E2E_SMALLFS is an empty directory
// on a file system of about 32 MiB (make e2e-set makes it).
func TestE2EShareDiskFull(t *testing.T) {
	t.Parallel()
	e2eSet(t)
	small := os.Getenv("NFLTR_E2E_SMALLFS")
	if small == "" {
		t.Fatal("NFLTR_E2E_SMALLFS names no small file system (make e2e-set makes one)")
	}
	for _, when := range []string{"from the start", "part way"} { // one after the other: they share the disk
		t.Run(when, func(t *testing.T) {
			n := newShareNet(t, 1, 0, 0)
			n.flags = []string{"--relay-only"}
			s := n.share(t, e2eSize)
			s.to = filepath.Join(small, "to")
			filler := filepath.Join(small, "filler")
			must(t, os.Mkdir(s.to, 0o700))
			defer func() { must(t, errors.Join(os.RemoveAll(s.to), os.RemoveAll(filler))) }()
			if when == "from the start" {
				fill(t, filler)
			} else {
				n.setRate(10 << 20)
			}
			send, recv := s.start(t)
			if when == "part way" {
				recv.waitFor(t, e2eWait, func(string) bool { return s.got(recv) >= e2eSize/4 })
				fill(t, filler)
			}
			if code := recv.exitCode(t, e2eWait); code == 0 || !strings.Contains(recv.output(), "not enough space on this device") {
				t.Errorf("the receiver without room: exit %d\n%s", code, recv.output())
			}
			if code := send.exitCode(t, e2eWait); code == 0 || !strings.Contains(send.output(), "space") {
				t.Errorf("its sender: exit %d, want it to name the space\n%s", code, send.output())
			}
			s.nothing(t)
			must(t, os.Remove(filler))
			n.setRate(0)
			send, recv = s.start(t)
			s.whole(t, send, recv)
		})
	}
}

// fill takes every byte left on name's file system.
func fill(t *testing.T, name string) {
	t.Helper()
	f, err := os.Create(name) // #nosec G304 -- the test's own small file system
	must(t, err)
	defer f.Close() //nolint:errcheck
	for size := 1 << 20; size > 0; {
		if _, err := f.Write(make([]byte, size)); errors.Is(err, syscall.ENOSPC) {
			size /= 2
		} else {
			must(t, err)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// e2eShare is one file and the directory it is received into.
type e2eShare struct {
	n        *shareNet
	src, to  string
	sum      [sha256.Size]byte
	size     int64
	progress *regexp.Regexp
}

func (n *shareNet) share(t *testing.T, size int64) *e2eShare {
	t.Helper()
	s := &e2eShare{n: n, src: filepath.Join(t.TempDir(), "file.bin"), to: t.TempDir(), size: size,
		progress: regexp.MustCompile(`received ([0-9.]+) ([KMG]?B|bytes) of`)}
	b := make([]byte, size)
	_, _ = rand.Read(b)
	s.sum = sha256.Sum256(b)
	must(t, os.WriteFile(s.src, b, 0o600))
	return s
}

// start shares the file by code and receives it. Until the receiver ends, a
// file under the share's name must be the whole one.
func (s *e2eShare) start(t *testing.T) (send, recv *proc) {
	t.Helper()
	send = startProc(t, "send", s.n.nfltr(t, append([]string{"send", "--relay", s.n.relays[0].addr}, append(s.n.flags, s.src)...)...))
	var code string
	send.waitFor(t, e2eWait, func(out string) bool {
		_, after, ok := strings.Cut(out, "\nCode: ")
		code, _, _ = strings.Cut(after, "\n")
		return ok && strings.Contains(after, "\n")
	})
	entry := s.n.relays[len(s.n.relays)-1].addr // chained: another relay than the code's
	recv = startProc(t, "receive", s.n.nfltr(t, append([]string{"receive", "--yes", "--relay", entry, "--to", s.to}, append(s.n.flags, code)...)...))
	watched := make(chan struct{})
	t.Cleanup(func() { <-watched })
	go func() {
		defer close(watched)
		for tick := time.NewTicker(5 * time.Millisecond); ; <-tick.C { //realclock: real nfltr processes
			if fi, err := os.Stat(filepath.Join(s.to, filepath.Base(s.src))); err == nil && fi.Size() != s.size {
				t.Errorf("a partial file is shown under the share's name: %d of %d bytes", fi.Size(), s.size)
				return
			}
			select {
			case <-recv.done:
				tick.Stop()
				return
			default:
			}
		}
	}()
	return send, recv
}

// whole: both sides say done and the file is the sender's.
func (s *e2eShare) whole(t *testing.T, send, recv *proc) {
	t.Helper()
	rc, sc := recv.exitCode(t, e2eWait), send.exitCode(t, e2eWait)
	b, err := os.ReadFile(filepath.Join(s.to, filepath.Base(s.src)))
	if rc != 0 || sc != 0 || err != nil || sha256.Sum256(b) != s.sum {
		t.Fatalf("receiver exit %d, sender exit %d, %v; %d bytes, the sender's: %v\nreceiver: %s\nsender: %s",
			rc, sc, err, len(b), sha256.Sum256(b) == s.sum, tail(recv.output(), 10), tail(send.output(), 10))
	}
}

// nothing: no file carries a name of the share.
func (s *e2eShare) nothing(t *testing.T) {
	t.Helper()
	es, err := os.ReadDir(s.to)
	must(t, err)
	for _, e := range es {
		if !strings.HasPrefix(e.Name(), ".") {
			t.Errorf("a share that did not arrive left %s", e.Name())
		}
	}
}

// counts are the byte counts of the receiver's progress lines.
func (s *e2eShare) counts(recv *proc) (ns []int64) {
	for _, m := range s.progress.FindAllStringSubmatch(recv.output(), -1) {
		f, _ := strconv.ParseFloat(m[1], 64)
		ns = append(ns, int64(f*map[string]float64{"KB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30}[m[2]]))
	}
	return ns
}

func (s *e2eShare) got(recv *proc) int64 {
	if ns := s.counts(recv); len(ns) > 0 {
		return ns[len(ns)-1]
	}
	return 0
}

func (s *e2eShare) first(recv *proc) int64 {
	if ns := s.counts(recv); len(ns) > 0 {
		return ns[0]
	}
	return 0
}
