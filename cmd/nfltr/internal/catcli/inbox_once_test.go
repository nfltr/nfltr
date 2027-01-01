// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/send/xfer"
)

// newOnceLab is newLinkLab with a link for one device.
func newOnceLab(t *testing.T, bucket bool) *linkLab { t.Helper(); return newOnceLabOf(t, bucket, 0) }

func newOnceLabOf(t *testing.T, bucket bool, size int) *linkLab {
	t.Helper()
	b := newLinkLabOf(t, bucket, size)
	if err := b.s.end(b.id); err != nil {
		t.Fatal(err)
	}
	time.Sleep(linksPoll) //realclock: the bubble's clock; a link is told from the one before it by when it was made
	x := b.s.give(b.id, hereRelay, true)
	if x.Error != "" || !x.Once || x.Downloads != 1 {
		b.stop()
		t.Fatalf("link %+v", x)
	}
	b.link, _, _ = b.s.link(b.id, time.Now())
	return b
}

// again is nfltr up started again.
func (b *linkLab) again() {
	b.stop()
	b.stop = b.r.serving(b.s)
	time.Sleep(2 * linksPoll) //realclock: the bubble's clock
}

// lostSession is a session that is lost once n bytes were read from it.
type lostSession struct {
	net.Conn
	n int
}

func (c *lostSession) Read(p []byte) (int, error) {
	if c.n <= 0 {
		_ = c.Close()
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Read(p[:min(len(p), c.n)])
	c.n -= n
	return n, err
}
func (c *lostSession) Reset() error { return c.Close() }

// Opening a link for one device, or a messenger's look at it, claims nothing.
// The first that accepts has it: after a cut in the middle and a restart of
// the machine it goes on, and nobody else gets a byte. Its finished download
// ends the link (InboxLink.tla OneDevice, WinnerGoesOn, LookIsFree).
func TestLinkForOneDevice(t *testing.T) {
	t.Parallel()
	for place, bucket := range eachPlace {
		t.Run(place, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newOnceLab(t, bucket)
				defer func() { b.stop() }()
				for range 3 {
					c, err := b.r.dial(b.link.Address)
					if err != nil {
						t.Fatal(err)
					}
					m, _, err := xfer.Look(c)
					_ = c.Close()
					if err != nil || !m.Once || m.From != machineName() || len(m.Entries) != 3 {
						t.Fatalf("the offer: %+v %v", m, err)
					}
				}
				if a, err := b.r.download(t, b.link.Address, t.TempDir()); a.OK || err == nil || !strings.Contains(err.Error(), "too old to open it") {
					t.Fatalf("a receiver from before: %+v %v", a, err)
				}
				if _, used := b.s.claimed(b.id, b.link); used {
					t.Fatal("a look, or an older receiver, claimed the link")
				}
				// The first is lost after it accepted: everything was asked for, and the
				// answer has not come whole.
				c, err := b.r.dial(b.link.Address)
				if err != nil {
					t.Fatal(err)
				}
				mine := t.TempDir()
				var claimedAt int
				cc := &lostSession{Conn: c, n: 1 << 20}
				if a, err := xfer.ReceiveFrom(t.Context(), cc, xfer.Receiving{Dir: mine, K: 1, Claim: claimOf("first"), Start: func(int64, int64) {
					claimedAt, cc.n = cc.n, 20
				}}); a.OK || err == nil || claimedAt == 0 {
					t.Fatalf("the cut one: %+v %v", a, err)
				}
				synctest.Wait()
				for _, when := range []string{"at once", "after a restart"} {
					if a, err := b.r.downloadAs(t, b.link.Address, t.TempDir(), "second"); a.OK || xfer.RefusedWord(err) != "claimed" || !strings.Contains(err.Error(), "already used") {
						t.Fatalf("%s, another device: %+v %v", when, a, err)
					}
					b.again()
				}
				if a, err := b.r.downloadAs(t, b.link.Address, mine, "first"); err != nil || !a.OK {
					t.Fatalf("the first goes on: %+v %v", a, err)
				}
				sameItem(t, b.dir, mine)
				synctest.Wait()
				if s, had := b.state(t); s != linkUsedUp || had != 1 {
					t.Fatalf("the link is %s with %d downloads, want used up with 1", s, had)
				}
				for _, claim := range []string{"first", "second", ""} {
					if a, err := b.r.downloadAs(t, b.link.Address, t.TempDir(), claim); a.OK || xfer.RefusedWord(err) != "claimed" {
						t.Fatalf("after it, %q: %+v %v", claim, a, err)
					}
				}
			})
		})
	}
}

// Of devices that accept at the same moment exactly one gets the files.
func TestLinkForOneDeviceTakesOneOfMany(t *testing.T) {
	t.Parallel()
	for i := range 20 {
		synctest.Test(t, func(t *testing.T) {
			b := newOnceLab(t, i%2 == 0)
			defer func() { b.stop() }()
			const devices = 8
			oks := make([]bool, devices)
			var ready, wg sync.WaitGroup
			ready.Add(devices)
			for i := range devices {
				wg.Go(func() {
					c, err := b.r.dial(b.link.Address)
					if err != nil {
						t.Error(err)
						ready.Done()
						return
					}
					a, err := xfer.ReceiveFrom(t.Context(), memSession{c}, xfer.Receiving{Dir: t.TempDir(), K: 1, Claim: claimOf(strconv.Itoa(i)), Manifest: func(xfer.Manifest) {
						ready.Done()
						ready.Wait() // each has the offer and none has accepted
					}})
					if oks[i] = a.OK; !a.OK && xfer.RefusedWord(err) != "claimed" {
						t.Errorf("device %d: %+v %v", i, a, err)
					}
				})
			}
			wg.Wait()
			if n := len(slices.DeleteFunc(oks, func(ok bool) bool { return !ok })); n != 1 {
				t.Fatalf("%d devices got the files, want 1", n)
			}
		})
	}
}

// A claim that cannot be read or kept lets nobody in: whose link it is must
// be known.
func TestLinkClaimThatCannotBeKept(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newOnceLab(t, false)
		defer func() { b.stop() }()
		if err := os.WriteFile(b.s.path(b.id, ".claim"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if a, err := b.r.downloadAs(t, b.link.Address, t.TempDir(), "first"); a.OK || err == nil || !strings.Contains(err.Error(), "could not note who uses this link") {
			t.Fatalf("%+v %v", a, err)
		}
		if err := os.Remove(b.s.path(b.id, ".claim")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(b.s.path(b.id, ".claim"), 0o700); err != nil { // no file can take its place
			t.Fatal(err)
		}
		if a, err := b.r.downloadAs(t, b.link.Address, t.TempDir(), "first"); a.OK || err == nil || !strings.Contains(err.Error(), "could not note who uses this link") {
			t.Fatalf("%+v %v", a, err)
		}
	})
}

// nfltr inbox send <item> --once: the same link until it is used, never one of
// the other kind; the list says when it was used, and by its finished download
// that it was. The claim itself is nowhere on the disk.
func TestInboxLinkForOneDeviceByHand(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, true)
	old := linkHost
	linkHost = hereRelay
	t.Cleanup(func() { linkHost = old })
	_, id := arrivedItem(t, inboxLogPath())
	n := strconv.Itoa(id)
	release, err := agenthold.Hold(inboxRelay(), linksHold, false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	r, s := newRelayOfLinks(), itemsBeside(inboxLogPath())
	defer r.serving(s)()
	code, link, stderr := inboxRun("send", n, "--once")
	if code != 0 || !strings.Contains(stderr, "for one device") || !strings.Contains(stderr, "nfltr inbox says when it was used") {
		t.Fatalf("exit %d, %q", code, stderr)
	}
	if code, again, _ := inboxRun("send", n, "--once"); code != 0 || again != link {
		t.Fatal("asked again before it was used: another link")
	}
	refused := func(want string, args ...string) {
		t.Helper()
		if code, out, stderr := inboxRun(args...); code != 1 || out != "" || !strings.Contains(stderr, want) {
			t.Fatalf("%v: exit %d, %q, want %q", args, code, stderr, want)
		}
	}
	refused("for one device (--once prints it again); end it first: nfltr inbox revoke "+n, "send", n)
	refused("--once is for a link, with no machine", "send", n, "--once", "laptop")
	shows := func(want string) {
		t.Helper()
		if _, list, _ := inboxRun(); !strings.Contains(list, want) {
			t.Fatalf("the list lacks %q:\n%s", want, list)
		}
	}
	shows("one-device link live until ")
	_, a, err := capaddr.ParseLink(strings.TrimSpace(link))
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := capaddr.Format(a)
	l, _, _ := s.link(id, time.Now())
	if why := s.claim(id, l, "a stranger's claim", time.Now()); why != nil {
		t.Fatal(why)
	}
	shows(", not downloaded yet")
	refused("was used at ", "send", n, "--once")
	if a, err := r.downloadAs(t, addr, t.TempDir(), "a stranger's claim"); err != nil || !a.OK {
		t.Fatalf("%+v %v", a, err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) { //realclock: the command's own process state; the count is noted after the answer
		if _, state, _ := s.link(id, time.Now()); state == linkUsedUp || time.Now().After(deadline) {
			break
		}
	}
	shows(", downloaded")
	if _, out, _ := inboxRun("--json"); !strings.Contains(out, `"once": true`) || !strings.Contains(out, `"used": "`) {
		t.Fatalf("--json:\n%s", out)
	}
	if raw, err := os.ReadFile(s.path(id, ".claim")); err != nil || bytes.Contains(raw, []byte("stranger")) {
		t.Fatalf("the claim's file: %v, or it holds the claim", err)
	}
	if code, next, _ := inboxRun("send", n); code != 0 || next == link {
		t.Fatalf("a new link once it was used: exit %d", code)
	}
	refused("item "+n+" has a link already, for 20 downloads; end it first", "send", n, "--once")
}
