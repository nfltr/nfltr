// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/send/xfer"
)

// away makes every read of b's bucket fail once it answered n reads of files.
func (b *memBucket) away(n int32) {
	var gets atomic.Int32
	b.fails(func(_ context.Context, request, _ string) (refuse, lose error) {
		if request == "Get" && gets.Add(1) > n || request == "List" && n == 0 {
			return &s3.Error{Status: 503, Code: "SlowDown"}, nil
		}
		return nil, nil
	})
}

// problem is what nfltr inbox says of b's link, and its state.
func (b *linkLab) problem() (string, string) {
	e := inboxEntry{ID: b.id}
	e.became(b.s, time.Now())
	return e.Link.State, e.Link.Problem
}

func wantUnread(t *testing.T, a xfer.Answer, err error) {
	t.Helper()
	if a.OK || xfer.RefusedWord(err) != xfer.RefusedUnread || !strings.Contains(err.Error(), "try again") {
		t.Fatalf("%+v %v, want to be told to try again", a, err)
	}
	for _, s := range []string{"bucket", "s3", "store", "files/in"} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("whoever has the link hears of a bucket: %v", err)
		}
	}
}

// A store that does not answer while nfltr up starts ends no link: its holder
// is told to come again, its owner why, and it gives its files once the store
// answers, with nothing started again.
func TestLinkOutlivesAStoreThatIsAway(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newLinkLab(t, true)
		defer func() { b.stop() }()
		b.stop()
		b.bucket.away(0)
		b.stop = b.r.serving(b.s)
		time.Sleep(2 * linksPoll)
		for range 3 {
			a, err := b.r.download(t, b.link.Address, t.TempDir())
			wantUnread(t, a, err)
			time.Sleep(linkReread)
		}
		synctest.Wait()
		if s, why := b.problem(); s != linkLive || !strings.Contains(why, "busy or has a fault") || !strings.Contains(why, "try again in some minutes") {
			t.Fatalf("the link is %s, its owner reads %q", s, why)
		}
		said := 0
		for _, n := range b.s.notes(b.id) {
			if n.Error != "" {
				said++
			}
		}
		if said != 1 {
			t.Fatalf("noted %d times, want once", said)
		}
		b.bucket.fails(nil)
		time.Sleep(linkReread + time.Second)
		got := t.TempDir()
		if a, err := b.r.download(t, b.link.Address, got); err != nil || !a.OK {
			t.Fatalf("the store is back: %+v %v", a, err)
		}
		sameItem(t, b.dir, got)
		synctest.Wait()
		if s, why := b.problem(); s != linkLive || why != "" {
			t.Fatalf("the link is %s, its owner still reads %q", s, why)
		}
	})
}

// A store that stops answering in the middle of a download: what came is kept
// and only the rest is sent later, to the same device alone for a link that is
// for one.
func TestLinkGoesOnAfterItsStoreFailed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newOnceLabOf(t, true, 8<<20)
		defer func() { b.stop() }()
		b.bucket.away(16) // of 32 reads
		got := t.TempDir()
		a, err := b.r.downloadAs(t, b.link.Address, got, "first")
		wantUnread(t, a, err)
		if _, err := os.Stat(filepath.Join(got, "a.bin")); err == nil {
			t.Fatal("a part of the offer shows")
		}
		synctest.Wait()
		if _, why := b.problem(); !strings.Contains(why, "a.bin") {
			t.Fatalf("the owner reads %q", why)
		}
		b.bucket.fails(nil)
		if a, err := b.r.downloadAs(t, b.link.Address, t.TempDir(), "second"); a.OK || xfer.RefusedWord(err) != "claimed" {
			t.Fatalf("another device: %+v %v", a, err)
		}
		c, err := b.r.dial(b.link.Address)
		if err != nil {
			t.Fatal(err)
		}
		var held int64
		a, err = xfer.ReceiveFrom(t.Context(), memSession{c}, xfer.Receiving{Dir: got, K: 1, Claim: claimOf("first"), Start: func(_, h int64) { held = h }})
		if err != nil || !a.OK || held < 2<<20 {
			t.Fatalf("the first again, with %d bytes held: %+v %v", held, a, err)
		}
		sameItem(t, b.dir, got)
		synctest.Wait()
		if s, had := b.state(t); s != linkUsedUp || had != 1 {
			t.Fatalf("the link is %s with %d downloads, want used up with 1", s, had)
		}
	})
}

// What the bucket did not take is told to its owner until something lands
// there again, whoever sent it: a stranger's tries are in no list.
func TestBucketInboxTellsWhatItCouldNotSave(t *testing.T) {
	t.Parallel()
	b := newBucketInbox(t)
	dir, _, _ := twoFiles(t)
	src, err := xfer.NewSource([]string{filepath.Join(dir, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string]struct {
		refuse s3.Error
		next   string
	}{
		"it is full":           {s3.Error{Status: 507, Code: "XMinioStorageFull"}, "no room left"},
		"the key may not":      {s3.Error{Status: 403, Code: "AccessDenied"}, "s3:PutObject"},
		"it always has faults": {s3.Error{Status: 500, Code: "InternalError"}, "try again in some minutes"},
	} {
		b.fails(func(_ context.Context, request, _ string) (refuse, lose error) {
			if request == "Part" {
				return &c.refuse, nil
			}
			return nil, nil
		})
		r, _ := b.failed(t, src)
		if !strings.Contains(r.a.Message, "run the same command again later") {
			t.Errorf("%s: the sender hears %+v", what, r)
		}
		if why := bucketAt(b.setting, b.beside()).fails(); !strings.Contains(why, "could not be saved") || !strings.Contains(why, c.next) {
			t.Errorf("%s: the owner reads %q", what, why)
		}
	}
	b.fails(nil)
	if r := b.send(t, src); !r.a.OK {
		t.Fatalf("again: %+v", r)
	}
	if why := bucketAt(b.setting, b.beside()).fails(); why != "" {
		t.Fatalf("after it landed the owner still reads %q", why)
	}
}
