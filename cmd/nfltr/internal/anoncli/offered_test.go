// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/send/xfer"
)

// What a person accepts is the OFFER word (names, files, bytes); what the
// transfer carries is xfer's manifest, which the offer names only by its
// digest. A sender's nfltr that words one and serves another gets no
// further than the offer the person accepted.

// lyingShare opens a share of paths and words its OFFER as lie changes it,
// as a sender's changed nfltr would; the transfer it serves is unchanged.
func lyingShare(t *testing.T, l *nf1Lab, paths []string, lie func(*Offer)) *sendRun {
	t.Helper()
	o, err := Share(l.ctx, "", paths)
	must(t, err)
	lie(&o.Offer)
	r := &sendRun{o: o, done: make(chan error, 1)}
	go func() {
		res, err := o.Run(l.ctx, nil, nil)
		r.res = res
		r.done <- err
	}()
	return r
}

// TestOfferedNamesArePlain: a receiver joins the offered names to its
// directories, so Claim refuses one that is a path, a parent, a stage of
// the transfer's, or given twice, and says what to do; the sender's Run
// ends too. Odd names that are plain are taken.
func TestOfferedNamesArePlain(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("n", 2000) + "/x"
	for _, names := range [][]string{{"../relay-only"}, {"/etc/passwd"}, {"a/b"}, {`a\b`}, {".."}, {"."}, {""}, {"a\x00"}, {xfer.StagePrefix + "x"}, {"photos", "photos"}, {long}} {
		synctest.Test(t, func(t *testing.T) {
			l := newNF1Lab(t)
			s := lyingShare(t, l, []string{tree(t)}, func(o *Offer) { o.Names = names })
			tg, err := ParseTarget("", s.o.Code)
			must(t, err)
			_, err = Claim(l.ctx, tg)
			var bad ErrBadOffer
			if !errors.As(err, &bad) || !strings.Contains(err.Error(), "ask the sender to") || len(err.Error()) > 1000 {
				t.Errorf("an offer of %.40q: Claim says %.300v, want it refused with the next step", names, err)
			}
			if err := <-s.done; err == nil {
				t.Errorf("an offer of %.40q was refused; its sender says it was sent", names)
			}
		})
	}
	if err := (offer{Names: []string{"new\nline", "-rf", "dot.", " lead", "..a", "a..", ".hidden", "caf\u00e9"}}).checkNames(); err != nil {
		t.Errorf("plain names are refused: %v", err)
	}
}

// TestPeerCannotSendMoreThanItOffered: the person accepts "12 bytes"; the
// receive must not write the 300 KB the sender then serves (on a phone:
// up to the free space, whatever was accepted).
func TestPeerCannotSendMoreThanItOffered(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		const offered = 12
		s := lyingShare(t, l, []string{tree(t)}, func(o *Offer) { o.Bytes = offered })
		in := l.claim(t, s.o.Code)
		if in.Offer.Bytes != offered {
			t.Fatalf("the offer shown is %d bytes, want the sender's lie of %d", in.Offer.Bytes, offered)
		}
		var most atomic.Int64
		dir := t.TempDir()
		_, err := in.Accept(l.ctx, dir, func(n int64) {
			if n > most.Load() {
				most.Store(n)
			}
		})
		<-s.done
		if err == nil {
			t.Fatalf("a transfer of %d bytes was received as the offer of %d bytes", most.Load(), offered)
		}
		if got := most.Load(); got > offered {
			t.Fatalf("the person accepted %d bytes; the receive verified and wrote %d bytes before it failed (%v): the offer's size bounds nothing, only the free space does", offered, got, err)
		}
	})
}

// TestPeerCannotLeaveFilesItDidNotOffer: the person accepts "photos"; the
// sender serves photos and extra.txt. The receive fails (ErrNotOffered),
// and must leave nothing: the name that was never offered once stayed
// in the receiving directory.
func TestPeerCannotLeaveFilesItDidNotOffer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		photos := tree(t)
		extra := filepath.Join(t.TempDir(), "extra.txt")
		must(t, os.WriteFile(extra, []byte("never offered"), 0o644))
		s := lyingShare(t, l, []string{photos, extra}, func(o *Offer) {
			o.Names, o.Files, o.Bytes = []string{"photos"}, o.Files-1, o.Bytes-int64(len("never offered"))
		})
		in := l.claim(t, s.o.Code)
		if len(in.Offer.Names) != 1 || in.Offer.Names[0] != "photos" {
			t.Fatalf("the offer shown is %v, want only photos", in.Offer.Names)
		}
		dir := t.TempDir()
		_, err := in.Accept(l.ctx, dir, nil)
		<-s.done
		if err == nil {
			t.Fatal("a transfer with a name that was not offered was received")
		}
		es, rerr := os.ReadDir(dir)
		must(t, rerr)
		var left []string
		for _, e := range es {
			left = append(left, e.Name())
		}
		if len(left) > 0 {
			t.Fatalf("the receive failed (%v) and left %v in the receiving directory: a name the person was never shown", err, left)
		}
	})
}

// TestSenderHearsARefusalBeforeTheFiles: a receive refused before a byte
// is sent (another transfer than the offered one, no room for it) is told
// to the sender as that, also when it is slow to take the answer in and the
// box's CLOSE could end its share first.
func TestSenderHearsARefusalBeforeTheFiles(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		tenv(t).answerHook = func() { time.Sleep(time.Second) } // the box's words pass it here
		s := lyingShare(t, l, []string{tree(t)}, func(o *Offer) { o.Bytes = 12 })
		_, rerr := l.claim(t, s.o.Code).Accept(l.ctx, t.TempDir(), nil)
		serr := <-s.done
		if !errors.Is(rerr, ErrNotOffered) || !errors.As(serr, new(ErrRefused)) {
			t.Fatalf("the receiver is told %v, the sender %v; want both to hear that it is not what was offered", rerr, serr)
		}
	})
}

// TestOfferIsTheManifest: a transfer is the offered one only when its
// names, counts and bytes are, a name only its entries' paths hold too.
func TestOfferIsTheManifest(t *testing.T) {
	t.Parallel()
	m := xfer.Manifest{Entries: []xfer.Entry{{Path: "d", Dir: true}, {Path: "d/a", Size: 3}, {Path: "b", Size: 4}}}
	if !summarize(m).of(m) {
		t.Error("a sender's own offer is not its manifest's")
	}
	for what, lie := range map[string]func(*offer){
		"a name less": func(o *offer) { o.Names = o.Names[:1] },
		"a name":      func(o *offer) { o.Names = []string{"d", "c"} },
		"files":       func(o *offer) { o.Files++ },
		"directories": func(o *offer) { o.Dirs = 0 },
		"bytes":       func(o *offer) { o.Bytes-- },
		"hidden":      func(o *offer) { o.Marks.Hidden++ },
		"programs":    func(o *offer) { o.Marks.Runs++ },
	} {
		o := summarize(m)
		if lie(&o); o.of(m) {
			t.Errorf("an offer that differs in %s passes", what)
		}
	}
	hidden := xfer.Manifest{Entries: append(slices.Clone(m.Entries), xfer.Entry{Path: "never/said", Size: 0})}
	if summarize(hidden).of(hidden) {
		t.Error("a file under a name the offer does not say passes")
	}
}
