// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/send/xfer"
)

// notOnline is the relay's word on a machine that left it, as an open that
// waited its bound returns it.
var notOnline = &nfnet.Error{Code: nfnet.CodeNotFound, Reason: relayv1.ErrorReason_ERROR_REASON_AGENT_OFFLINE.String(), Message: "agent web is not connected"}

// endSource is one file of n random bytes.
func endSource(t *testing.T, n int) (*xfer.Source, []byte) {
	t.Helper()
	b := make([]byte, n)
	_, _ = rand.Read(b)
	path := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := xfer.NewSource([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	return src, b
}

// cutPipe is a session cut after left bytes.
type cutPipe struct {
	cpPipe
	left int
}

func (p *cutPipe) Write(b []byte) (int, error) {
	if p.left -= len(b); p.left < 0 {
		_ = p.Close()
		return 0, io.ErrClosedPipe
	}
	return p.cpPipe.Write(b)
}

// landing receives into dir each session it is given; one after another, as
// serve --recv's cp sessions after a cut are.
func landing(t *testing.T, dir string, left int) *cutPipe {
	a, b := net.Pipe()
	go func() { _, _ = xfer.ReceiveFrom(t.Context(), cpPipe{b}, xfer.Receiving{Dir: dir, K: 1}) }()
	return &cutPipe{cpPipe{a}, left}
}

const whole = 1 << 40

// A cp whose machine left the relay in the middle ends once an open waited
// its bound for it: before, it asked Tries times, 10 s each, and said
// nothing meanwhile (mutant cp-waits-for-each-try).
func TestCpEndsOnceTheMachineIsNotOnline(t *testing.T) {
	t.Parallel()
	src, _ := endSource(t, 3<<20)
	synctest.Test(t, func(t *testing.T) {
		opens := 0
		open := func() (*cutPipe, error) {
			opens++
			time.Sleep(10 * time.Second) // --open-timeout
			return nil, notOnline
		}
		var said Said
		began := time.Now()
		final, _, last := Stripe(t.Context(), src, 1, landing(t, t.TempDir(), 1<<20), open, func(*cutPipe, bool) {}, &said, new(atomic.Int64), nil, func() {})
		if final != nil || !Offline(last) || opens != 1 || time.Since(began) != 10*time.Second {
			t.Fatalf("final %+v, last %v after %d opens and %v: want the relay's word after one", final, last, opens, time.Since(began))
		}
		if said.MayHaveLanded(false) {
			t.Fatal("cut in the middle, the files may have landed: want not")
		}
	})
}

// lockedFile is a file whose place does not give it once it is offered.
type lockedFile struct {
	b    []byte
	lock bool
}

func (f *lockedFile) ID() string                  { return "locked" }
func (f *lockedFile) Stat() (int64, int64, error) { return int64(len(f.b)), 1, nil }
func (f *lockedFile) Open() (xfer.FileReader, error) {
	if f.lock {
		return nil, fmt.Errorf("%w: the shelf is locked", xfer.ErrUnread)
	}
	return struct {
		*bytes.Reader
		io.Closer
	}{bytes.NewReader(f.b), io.NopCloser(nil)}, nil
}

// Files that this end cannot read now end a cp at once, with the reason: no
// other session could send them either.
func TestCpEndsWhenItsFilesCannotBeRead(t *testing.T) {
	t.Parallel()
	f := &lockedFile{b: make([]byte, xfer1)}
	src, err := xfer.NewSourceFiles([]xfer.Item{{Path: "f.bin", File: f}}, "")
	if err != nil {
		t.Fatal(err)
	}
	f.lock = true
	synctest.Test(t, func(t *testing.T) {
		dir, opens := t.TempDir(), 0
		open := func() (*cutPipe, error) { opens++; return landing(t, dir, whole), nil }
		final, _, _ := Stripe(t.Context(), src, 1, landing(t, dir, whole), open, func(s *cutPipe, _ bool) { _ = s.Close() }, new(Said), new(atomic.Int64), nil, func() {})
		if final == nil || !errors.Is(final.Err, xfer.ErrUnread) || !strings.Contains(final.Err.Error(), "the shelf is locked") || opens != 0 {
			t.Fatalf("final %+v after %d more sessions, want the reason at once", final, opens)
		}
		_ = final.S.Close()
	})
}

// Cuts that each move the transfer on do not add up; cuts that do not, do
// (mutants cp-cuts-add-up, cp-cuts-for-ever).
func TestCpGoesOnAfterCutsThatMoved(t *testing.T) {
	t.Parallel()
	src, want := endSource(t, 20*xfer1)
	for name, step := range map[string]int{"moved": xfer1 + xfer1/2, "none": 100} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				dir, opens := t.TempDir(), 0
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				open := func() (*cutPipe, error) {
					if opens++; opens > 100 {
						stop()
					}
					time.Sleep(100 * time.Millisecond) // the cut one's receive ended
					return landing(t, dir, step), nil
				}
				final, _, last := Stripe(ctx, src, 1, landing(t, dir, step), open, func(s *cutPipe, _ bool) { _ = s.Close() }, new(Said), new(atomic.Int64), nil, func() {})
				if final != nil {
					_ = final.S.Close()
				}
				synctest.Wait()
				got, _ := os.ReadFile(filepath.Join(dir, "f.bin"))
				if name == "none" {
					if final != nil || last == nil || opens != Tries {
						t.Fatalf("final %+v, last %v after %d opens: want the end after %d", final, last, opens, Tries)
					}
					return
				}
				if final == nil || !final.Answer.OK || opens <= Tries || !bytes.Equal(got, want) {
					t.Fatalf("final %+v, last %v after %d opens: want the commit after more than %d cuts", final, last, opens, Tries)
				}
			})
		})
	}
}

// xfer1 is a chunk of xfer's.
const xfer1 = 256 << 10

// A session cut after the word that all had gone may have landed the files:
// no later refusal ("exists") may say they are not there, and one cut before
// it may not have (mutant cp-lost-unsaid).
func TestCpKnowsWhenItsFilesMayHaveLanded(t *testing.T) {
	t.Parallel()
	src, _ := endSource(t, 3<<20)
	for name, c := range map[string]struct {
		left int64
		lost bool
	}{"before the end": {2 << 20, false}, "waiting for the answer": {whole, true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a, b := net.Pipe()
				go func() { // takes all of it, and goes without an answer
					f := frames{b}
					f.want("")
					for f.next() != 'Z' {
					}
					_ = b.Close()
				}()
				open := func() (*cutPipe, error) {
					a, b := net.Pipe()
					go func() { _, _ = io.Copy(io.Discard, b) }()
					go func() { _ = xfer.Refuse(b, "f.bin exists") }()
					return &cutPipe{cpPipe{a}, whole}, nil
				}
				var said Said
				final, _, _ := Stripe(t.Context(), src, 1, &cutPipe{cpPipe{a}, int(c.left)}, open, func(*cutPipe, bool) {}, &said, new(atomic.Int64), nil, func() {})
				if final == nil || final.Answer.OK || final.Answer.Message != "f.bin exists" {
					t.Fatalf("final %+v, want the refusal", final)
				}
				_ = final.S.Close()
				_ = b.Close()
				if got := said.MayHaveLanded(true); got != c.lost {
					t.Fatalf("may have landed: %v, want %v", got, c.lost)
				}
			})
		})
	}
}

// frames is a receiver by hand.
type frames struct{ net.Conn }

// next reads one frame and returns its type, 0 at the end.
func (f frames) next() byte {
	var h [5]byte
	if _, err := io.ReadFull(f, h[:]); err != nil {
		return 'Z'
	}
	_, _ = io.CopyN(io.Discard, f, int64(binary.BigEndian.Uint32(h[1:])))
	return h[0]
}

func (f frames) write(t byte, json string) {
	h := [5]byte{t}
	binary.BigEndian.PutUint32(h[1:], uint32(len(json))) // #nosec G115 -- a test's
	_, _ = f.Write(append(h[:], json...))
}

// want takes the manifest and asks for all but parts.
func (f frames) want(parts string) {
	f.next()
	f.write('W', fmt.Sprintf(`{"version":%d,"parts":[%s]}`, xfer.Version, parts))
}

// The last session has nothing to send and is answered Part: one that was cut
// since had it all, and the receive has yet to say how it ended. cp asks
// again, and hears it (before: "every session ended before the service's
// answer", of files that were there; mutant cp-part-is-the-end).
func TestCpAsksAgainAfterAPartOfNothing(t *testing.T) {
	t.Parallel()
	src, _ := endSource(t, 1000)
	synctest.Test(t, func(t *testing.T) {
		answer := func(json string) *cutPipe {
			a, b := net.Pipe()
			go func() {
				f := frames{b}
				f.want(`{"i":0,"have":[[0,1]]}`) // held already
				for f.next() != 'Z' {
				}
				f.write('A', json)
				_, _ = io.Copy(io.Discard, b)
			}()
			return &cutPipe{cpPipe{a}, whole}
		}
		opens := 0
		open := func() (*cutPipe, error) { opens++; return answer(`{"ok":true,"files":1,"bytes":1000}`), nil }
		final, sent, last := Stripe(t.Context(), src, 1, answer(`{"ok":false,"part":true}`), open, func(s *cutPipe, _ bool) { _ = s.Close() }, new(Said), new(atomic.Int64), nil, func() {})
		if final == nil || !final.Answer.OK || opens != 1 || sent != 0 {
			t.Fatalf("final %+v, last %v after %d more opens, %d sent: want the commit's answer on the second", final, last, opens, sent)
		}
		_ = final.S.Close()
	})
}

// A service that asks for all of it again and again, each time answered as a
// part of the transfer, is sent the files a bounded number of times: each Part
// opens a session for the slot it freed, and no cut spends a try (mutant
// cp-part-without-end).
func TestCpEndsAPartWithoutEnd(t *testing.T) {
	t.Parallel()
	src, _ := endSource(t, 1000)
	synctest.Test(t, func(t *testing.T) {
		again := func() *cutPipe {
			a, b := net.Pipe()
			go func() {
				f := frames{b}
				f.want("")
				for c := f.next(); c != 'Z' && c != 'D'; {
					c = f.next()
				}
				f.write('A', `{"ok":false,"part":true}`)
				_, _ = io.Copy(io.Discard, b)
			}()
			return &cutPipe{cpPipe{a}, whole}
		}
		const most = 1000
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		opens := 0
		open := func() (*cutPipe, error) {
			if opens++; opens == most {
				cancel()
			}
			return again(), nil
		}
		final, sent, last := Stripe(ctx, src, 1, again(), open, func(s *cutPipe, _ bool) { _ = s.Close() }, new(Said), new(atomic.Int64), nil, func() {})
		if final == nil || !errors.Is(final.Err, xfer.ErrProtocol) || opens > 10 {
			t.Errorf("final %+v, last %v after %d more opens, %d bytes sent of 1000: want ErrProtocol", final, last, opens, sent)
		}
		if final != nil {
			_ = final.S.Close()
		}
	})
}

// A cp that ends does not leave a goroutine with a result nobody takes.
func TestCpStoppedLeavesNothingBehind(t *testing.T) {
	t.Parallel()
	src, _ := endSource(t, 3<<20)
	synctest.Test(t, func(t *testing.T) { // the bubble fails on a goroutine left
		ctx, cancel := context.WithCancel(t.Context())
		a, b := net.Pipe()
		time.AfterFunc(time.Second, cancel)
		final, _, _ := Stripe(ctx, src, 1, &cutPipe{cpPipe{a}, whole}, func() (*cutPipe, error) { return nil, errors.New("none") }, func(*cutPipe, bool) {}, new(Said), new(atomic.Int64), nil, func() {})
		if final != nil {
			t.Fatalf("final %+v", final)
		}
		_ = b.Close()
	})
}

// What a refusal settles: of one receive those that wait, not once a session
// was cut.
func TestSaidOfARefusal(t *testing.T) {
	t.Parallel()
	// refused: of one receive, it settles those that wait; not once a
	// session was cut
	var c Said
	c.waiting.Store(1)
	if !c.MayHaveLanded(false) || c.MayHaveLanded(true) {
		t.Fatal("a session waits: want may be without a word, and not with a refusal")
	}
	if c.cut.Store(true); !c.MayHaveLanded(true) {
		t.Fatal("a session waits and another was cut: want may be")
	}
}
