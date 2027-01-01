// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"bytes"
	"errors"
	"io"
	"math"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
)

// peerBytes is a session whose peer sent in, then ended it.
func peerBytes(in []byte) io.ReadWriter {
	return struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(in), io.Discard}
}

// An offer's check takes time in proportion to its entries, also when each
// is a top-level name of its own: comparing each with every one before it
// kept a receiver busy for an hour at the default limit's 1,048,576.
func TestOfferOfManyTopNamesIsCheckedAtOnce(t *testing.T) {
	t.Parallel()
	m := Manifest{Version: Version, Entries: make([]Entry, maxEntries)}
	for i := range m.Entries {
		m.Entries[i] = Entry{Path: "d" + strconv.Itoa(i), Dir: true}
	}
	m.Entries = append(m.Entries, Entry{Path: "d0/x", Dir: true})
	tops, err := checkManifest(m)
	if err != nil || len(tops) != maxEntries || tops[1] != "d1" {
		t.Fatalf("%d top-level names, %v", len(tops), err)
	}
}

// allocated is the bytes f allocates.
func allocated(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// An offer over the entries' limit is refused while it is read, not once
// every entry is held: two bytes of a manifest can be an entry of 72, so
// the default 256 MiB of frames would take many GiB.
func TestOfferOverTheEntryLimitIsNotHeld(t *testing.T) {
	//serial: reads the process's allocation count
	for name, el := range map[string]string{"empty": "{}", "null": "null", "of another type": "1"} {
		for _, split := range []bool{false, true} {
			list := `"entries":[` + strings.Repeat(el+",", 1<<18) + el + `]}`
			in := frame(frameManifest, []byte(`{"version":8,`+list))
			if split {
				in = append(frame(frameManifest, []byte(`{"version":8,"more":true}`)), frame(frameEntries, []byte("{"+list))...)
			}
			var a Answer
			var err error
			got := allocated(func() {
				a, err = ReceiveFrom(t.Context(), one{peerBytes(in)}, Receiving{Dir: t.TempDir(), MaxEntries: 1000})
			})
			if err == nil || a.OK {
				t.Fatalf("%s, split %v: %+v, %v: want no transfer", name, split, a, err)
			}
			if el != "1" && (!errors.Is(err, ErrRefused) || !strings.Contains(a.Message, "entries")) {
				t.Errorf("%s, split %v: %+v, %v: want refused naming the entries", name, split, a, err)
			}
			if limit := uint64(8 * len(in)); got > limit {
				t.Errorf("%s, split %v: %d bytes allocated for %d received, want at most %d", name, split, got, len(in), limit)
			}
		}
	}
}

// endless is a peer that sends head, then frame again and again; past
// limit bytes it fails the read (errEndless).
type endless struct {
	head, frame []byte
	r           bytes.Reader
	n, limit    int
}

var errEndless = errors.New("the peer was read past the test's limit")

func (e *endless) Read(p []byte) (int, error) {
	if e.r.Len() == 0 {
		next := e.frame
		if e.n == 0 {
			next = e.head
		}
		e.r.Reset(next)
	}
	if e.n > e.limit {
		return 0, errEndless
	}
	n, err := e.r.Read(p)
	e.n += n
	return n, err
}

func (e *endless) Write(p []byte) (int, error) { return len(p), nil }

// A want is bounded by the offer: a receiver whose want never ends, or
// names more parts or runs than the offer has files or chunks, is refused
// instead of held in the sender's memory for as long as it sends.
func TestSenderBoundsTheWant(t *testing.T) {
	t.Parallel()
	s := memSource(t, 3)
	for name, w := range map[string]string{
		"parts":    `{"version":8,"more":true,"parts":[{"i":0,"have":[]}]}`,
		"no parts": `{"version":8,"more":true}`,
		"runs":     `{"version":8,"parts":[{"i":0,"have":[` + strings.Repeat("[0,1],", 100) + `[0,1]]}]}`,
	} {
		f := frame(frameWant, []byte(w))
		_, sent, err := s.Serve(&endless{head: f, frame: f, limit: 1 << 20})
		if !errors.Is(err, ErrProtocol) || sent != 0 {
			t.Errorf("%s: sent %d, %v: want ErrProtocol", name, sent, err)
		}
	}
}

// A want over the offer's parts or runs is refused while it is read, not once
// it is held: three bytes of a frame can be a run of 16 in memory, or a part
// of 32, so one frame of 16 MiB would take hundreds of MiB, from each session.
func TestWantOverTheOfferIsNotHeld(t *testing.T) {
	//serial: reads the process's allocation count
	s := memSource(t, 3)
	for name, w := range map[string]string{
		"parts": `{"version":8,"parts":[` + strings.Repeat("{},", 1<<18) + `{}]}`,
		"nulls": `{"version":8,"parts":[` + strings.Repeat("null,", 1<<18) + `null]}`,
		"runs":  `{"version":8,"parts":[{"i":0,"have":[` + strings.Repeat("[],", 1<<18) + `[]]}]}`,
	} {
		in := frame(frameWant, []byte(w))
		var sent int64
		var err error
		got := allocated(func() { _, sent, err = s.Serve(peerBytes(in)) })
		if !errors.Is(err, ErrProtocol) || sent != 0 {
			t.Errorf("%s: sent %d, %v: want ErrProtocol", name, sent, err)
		}
		if limit := uint64(8 * len(in)); got > limit {
			t.Errorf("%s: %d bytes allocated for %d received, want at most %d", name, got, len(in), limit)
		}
	}
}

// A want whose list is not of the offer's pieces (reversed, overlapping,
// empty or past-the-end runs, a file named twice or not in the offer) is
// refused before a byte is sent, and a transfer of the same source beside it
// lands.
func TestWantOfWrongPiecesIsRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := memSource(t, 3)
		dst := t.TempDir()
		var beside sync.WaitGroup
		defer beside.Wait()
		x, y := net.Pipe()
		beside.Go(func() { _, _, _ = s.Serve(x) })
		beside.Go(func() {
			if a, err := ReceiveFrom(t.Context(), one{y}, Receiving{Dir: dst}); err != nil || !a.OK {
				t.Errorf("the transfer beside: %+v, %v", a, err)
			}
		})
		for name, parts := range map[string]string{
			"reversed":     `{"i":0,"have":[[2,3],[0,1]]}`,
			"end first":    `{"i":0,"have":[[2,1]]}`,
			"overlapping":  `{"i":0,"have":[[0,2],[1,3]]}`,
			"empty":        `{"i":0,"have":[[1,1]]}`,
			"past the end": `{"i":0,"have":[[0,4]]}`,
			"negative":     `{"i":0,"have":[[-1,1]]}`,
			"huge":         `{"i":0,"have":[[0,9223372036854775807]]}`,
			"twice":        `{"i":0,"have":[[0,1]]},{"i":0,"have":[[1,2]]}`,
			"no such file": `{"i":3,"have":[]}`,
			"before all":   `{"i":-1,"have":[]}`,
		} {
			_, sent, err := s.Serve(peerBytes(frame(frameWant, []byte(`{"version":8,"parts":[`+parts+`]}`))))
			if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "want") || sent != 0 {
				t.Errorf("%s: sent %d, %v: want ErrProtocol", name, sent, err)
			}
		}
	})
}

// An offer that never ends is refused at a bound: past the manifest's limit it
// is read on for a sender that hears a refusal only once it sent it all, but
// not for ever; and frames that name nothing count for what they take here.
func TestOfferWithoutEndIsRefused(t *testing.T) {
	t.Parallel()
	head := frame(frameManifest, []byte(`{"version":8,"more":true}`))
	const limit = 1 << 20
	for name, f := range map[string]string{
		"entries": `{"entries":[{"path":"` + strings.Repeat("a", 1000) + `","dir":true}],"more":true}`,
		"nothing": `{"more":true}`,
	} {
		in := &endless{head: head, frame: frame(frameEntries, []byte(f)), limit: 64 * limit}
		a, err := ReceiveFrom(t.Context(), one{in}, Receiving{Dir: t.TempDir(), MaxManifest: limit})
		if !errors.Is(err, ErrRefused) || !strings.Contains(a.Message, "manifest") {
			t.Errorf("%s: %+v, %v after %d bytes: want refused naming the manifest", name, a, err, in.n)
		}
		if name == "nothing" && in.n > 2*limit { // 18 bytes each on the wire, and some 80 held
			t.Errorf("%s: %d bytes of frames are read, want at most %d", name, in.n, 2*limit)
		}
	}
}

// memSource is a directory, a file of n chunks (the last short) and an
// empty one, in memory.
func memSource(tb testing.TB, n int) *Source {
	tb.Helper()
	b := make([]byte, n*maxData-1)
	for i := range b {
		b[i] = byte(i >> 9)
	}
	s, err := NewSourceFiles([]Item{{Path: "f", File: &memFile{id: "f", b: b}}, {Path: "d"}, {Path: "d/empty", File: &memFile{id: "empty"}}}, "")
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

// FuzzServe feeds a sender any receiver's bytes (the go, the want, the
// counts, the answer), the manifest in one frame or in many: no panic, no
// hang; it sends at most the offer; the counts it reports only grow, to
// the offer's bytes at most.
func FuzzServe(f *testing.F) {
	have := func(n byte) []byte { return frame(frameHave, []byte{0, 0, 0, 0, 0, 0, 0, n}) }
	ok := frame(frameAnswer, []byte(`{"ok":true,"files":2,"bytes":1}`))
	cat := func(bs ...[]byte) []byte { return bytes.Join(bs, nil) }
	w := func(s string) []byte { return frame(frameWant, []byte(s)) }
	for _, in := range [][]byte{
		cat(w(`{"version":8}`), have(9), ok),
		cat(w(`{"version":8,"held":70000,"parts":[{"i":0,"have":[[0,1]]}]}`), have(200), ok),
		cat(w(`{"version":8,"more":true,"parts":[{"i":0,"have":[[1,2]]}]}`), w(`{"parts":[{"i":2,"have":[]}]}`), ok),
		cat(w(`{"version":8,"parts":[{"i":-1,"have":[[5,1],[-3,9223372036854775807]]}]}`), ok),
		cat(w(`{"version":8,"held":-9}`), frame(frameHave, bytes.Repeat([]byte{0xff}, 8))),
		cat(w(`{"version":7}`)),
		cat(frame(frameGo, nil), w(`{"version":8}`), frame(frameAnswer, []byte(`{"ok":true,"part":true}`))),
		cat(frame(frameGo, nil), frame(frameGo, nil)),
		ok,
		{frameWant, 0xff, 0xff, 0xff, 0xff},
	} {
		f.Add(in, false)
		f.Add(in, true)
	}
	s := memSource(f, 2)
	_, total := s.Files()
	f.Fuzz(func(t *testing.T, in []byte, many bool) {
		if many { // each entry in a frame of its own
			frameBudget = 1
			defer func() { frameBudget = maxControl }()
		}
		last := int64(math.MinInt64)
		_, sent, _ := s.ServeWith(peerBytes(in), Serving{Delivered: func(n int64) {
			if n < last || n > total {
				t.Errorf("reported %d after %d of %d bytes", n, last, total)
			}
			last = n
		}})
		if sent < 0 || sent > total {
			t.Fatalf("sent %d of %d bytes", sent, total)
		}
	})
}

// FuzzOffer feeds any sender's bytes to the offer's parser alone (no
// files, so many more inputs than FuzzReceive): no panic; an offer it
// takes holds at most the limits, only names inside the directory, and is
// read the same again from its frames, under the same digest.
func FuzzOffer(f *testing.F) {
	const root = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
	head := frame(frameManifest, []byte(`{"version":8,"more":true}`))
	for _, in := range [][]byte{
		manifestFrame(Entry{Path: "a", Mode: 0o644, BLAKE3: root}, Entry{Path: "d", Dir: true}),
		append(head, frame(frameEntries, []byte(`{"entries":[{"path":"a","dir":true}],"more":true}`))...),
		append(append(head, frame(frameEntries, []byte(`{"entries":[{"path":"a","dir":true}],"more":true}`))...), frame(frameEntries, []byte(`{"entries":[{"path":"b","dir":true}]}`))...),
		frame(frameManifest, []byte(`{"version":8,"entries":[{},{},{},{},{},{}]}`)),
		frame(frameManifest, []byte(`{"version":8,"entries":[1],"entries":null}`)),
		frame(frameManifest, []byte(`{"version":7}`)),
		frame(frameAnswer, []byte(`{"message":"busy"}`)),
	} {
		f.Add(in)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		const limit, max = 1 << 10, 4
		read := func(in []byte) (Manifest, [][]byte, string, error) {
			frames, sum, err := manifest(newConn(peerBytes(in)), limit)
			if err != nil {
				return Manifest{}, nil, "", err
			}
			m, err := parseOffer(frames, max)
			return m, frames, sum, err
		}
		m, frames, sum, err := read(in)
		if err != nil {
			return
		}
		n := 0
		var again []byte
		for i, p := range frames {
			n += len(p)
			again = append(again, frame(map[bool]byte{true: frameManifest, false: frameEntries}[i == 0], p)...)
		}
		if n > limit || len(m.Entries) > max {
			t.Fatalf("took %d bytes, %d entries", n, len(m.Entries))
		}
		if !bytes.HasPrefix(in, again) {
			t.Fatalf("frames %q are not the start of %q", again, in)
		}
		if _, _, s, err := read(again); err != nil || s != sum {
			t.Fatalf("read again: digest %s, %v; want %s", s, err, sum)
		}
		if _, err := checkManifest(m); err != nil {
			return
		}
		for _, e := range m.Entries {
			if e.Path == "" || e.Path[0] == '/' || e.Path == ".." || strings.HasPrefix(e.Path, "../") || strings.Contains(e.Path, "/../") {
				t.Fatalf("took the name %q", e.Path)
			}
		}
	})
}
