// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// grantLab is an inbox with grants behind a relay in memory.
type grantLab struct {
	bucket *memBucket // nil: the inbox is the directory inbox
	t      *testing.T
	relay  *relayOfLinks
	s      inboxd.Grants
	log    string
	inbox  string
	every  time.Duration
	off    atomic.Bool // nfltr inbox off
	direct atomic.Bool // sessions are on a direct path from their start
	srv    *inboxd.GrantServer
	stop   func()
}

// newGrantLab is a lab whose inbox is a directory, or a bucket.
func newGrantLab(t *testing.T, bucket bool) *grantLab {
	d := t.TempDir()
	b := &grantLab{t: t, relay: newRelayOfLinks(), s: grantsBeside(filepath.Join(d, "inbox.log")), log: filepath.Join(d, "inbox.log"), inbox: filepath.Join(d, "files"), every: linksPoll}
	if bucket {
		b.bucket = newMemBucket(t)
		b.inbox = b.bucket.setting
	}
	return b
}

// onPath is an accepted session as nfnet's says its path.
type onPath struct {
	net.Conn
	path string
}

func (c onPath) Info() nfnet.Info { return nfnet.Info{Path: c.path} }

type pathListener struct {
	inboxd.LinkListener
	direct *atomic.Bool
}

func (l pathListener) Accept() (net.Conn, error) {
	c, err := l.LinkListener.Accept()
	if err != nil {
		return nil, err
	}
	if l.direct.Load() {
		return onPath{c, "direct"}, nil
	}
	return onPath{c, inboxd.RelayPath}, nil
}

// up starts nfltr up's part; down ends it, as a restart does.
func (b *grantLab) up() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	b.srv = &inboxd.GrantServer{S: b.s, Log: &inboxLog{path: b.log}, Inbox: func() string {
		if b.off.Load() {
			return ""
		}
		return b.inbox
	}, Every: b.every,
		Listen: func(ctx context.Context, l *nf1.Listener, c int64) (inboxd.LinkListener, error) {
			ln, err := b.relay.listen(ctx, l, c)
			if err != nil {
				return nil, err
			}
			return pathListener{ln, &b.direct}, nil
		}}
	go func() { defer close(done); b.srv.Run(ctx) }()
	b.stop = func() { cancel(); <-done }
	synctest.Wait()
}

// later is d from now, nfltr up off meanwhile (its poll each second would make
// a long test of a month).
func (b *grantLab) later(d time.Duration) {
	b.stop()
	time.Sleep(d) //realclock: the bubble's clock
	b.up()
	time.Sleep(2 * b.every) //realclock: the bubble's clock
}

func (b *grantLab) link(change func(*inboxd.Grant)) (inboxd.Grant, push.Grant) {
	b.t.Helper()
	d, err := inboxd.NewDoor("relay.test")
	if err != nil {
		b.t.Fatal(err)
	}
	g := inboxd.Grant{Holder: inboxd.HolderLink, Name: "Support", Address: d.Address, Key: d.Key, Transfer: inboxd.MaxTransfer, Space: inboxd.MaxSpace, Senders: inboxd.MaxSenders, RelayDay: inboxd.MaxRelayDay, Expires: time.Now().Add(inboxd.GrantLinkLife).Unix()}
	return b.make(g, change)
}

func (b *grantLab) device(key ed25519.PublicKey, change func(*inboxd.Grant)) (inboxd.Grant, push.Grant) {
	return b.make(inboxd.Grant{Holder: inboxd.HolderDevice, Name: "Anna's phone", Device: key, Transfer: inboxd.MaxTransfer, Space: inboxd.MaxSpace, Senders: inboxd.MaxSenders, RelayDay: inboxd.MaxRelayDay, Expires: time.Now().Add(inboxd.GrantDevLife).Unix()}, change)
}

func (b *grantLab) make(g inboxd.Grant, change func(*inboxd.Grant)) (inboxd.Grant, push.Grant) {
	b.t.Helper()
	if change != nil {
		change(&g)
	}
	g, err := b.s.Make(g, time.Now())
	if err != nil {
		b.t.Fatal(err)
	}
	addr := g.Address
	if g.Holder == inboxd.HolderDevice {
		d, err := b.s.Devices("relay.test")
		if err != nil {
			b.t.Fatal(err)
		}
		addr = d.Address
	}
	a, err := capaddr.Parse(addr)
	if err != nil {
		b.t.Fatal(err)
	}
	return g, push.Grant{Address: a, Secret: []byte("this sender's own")}
}

// outsider is one run of nfltr-send send to an inbox.
type outsider struct {
	to  push.Grant
	k   int
	mod func(net.Conn) net.Conn // what happens to a session's bytes, nil: nothing
}

func (b *grantLab) open(s outsider, tr push.Transfer) (memSession, error) {
	c, err := b.relay.dial(s.to.Address.String())
	if err != nil {
		return memSession{}, err
	}
	if s.mod != nil {
		c = s.mod(c)
	}
	if err := s.to.Begin(c, tr); err != nil {
		_ = c.Close()
		return memSession{}, err
	}
	return memSession{c}, nil
}

// send sends src and returns the inbox's answer.
func (b *grantLab) send(s outsider, src *xfer.Source) (xfer.Answer, error) {
	b.t.Helper()
	k := max(s.k, 1)
	var run [8]byte
	_, _ = rand.Read(run[:])
	tr, err := s.to.Transfer(src.Manifest, run, k)
	if err != nil {
		b.t.Fatal(err)
	}
	first, err := b.open(s, tr)
	if err != nil {
		return xfer.Answer{}, err
	}
	fin, _, last := push.Stripe(b.t.Context(), src, k, first, func() (memSession, error) { return b.open(s, tr) },
		func(c memSession, _ bool) { _ = c.Close() }, new(push.Said), new(atomic.Int64), nil, func() {})
	if fin == nil {
		return xfer.Answer{}, errors.Join(errors.New("no answer"), last)
	}
	_ = fin.S.Close()
	return fin.Answer, fin.Err
}

func (b *grantLab) sent(s outsider, src *xfer.Source) xfer.Receipt {
	b.t.Helper()
	a, err := b.send(s, src)
	if err != nil || !a.OK {
		b.t.Fatalf("send: %+v, %v", a, err)
	}
	r, err := push.CheckReceipt(a, src.Manifest)
	if err != nil {
		b.t.Fatal(err)
	}
	return r
}

func (b *grantLab) refused(s outsider, src *xfer.Source, word string) xfer.Answer {
	b.t.Helper()
	a, err := b.send(s, src)
	if err != nil || a.OK || a.Refused != word || a.Message == "" {
		b.t.Fatalf("send: %+v, %v; want a refusal %q", a, err, word)
	}
	for _, secret := range []string{b.inbox, "Support", "Anna", "bucket", "s3"} {
		if strings.Contains(a.Message, secret) {
			b.t.Errorf("the sender reads %q", a.Message)
		}
	}
	return a
}

func fileOf(t *testing.T, name string, n int) *xfer.Source {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	b := make([]byte, n)
	_, _ = rand.Read(b)
	if err := os.WriteFile(p, b, 0o755); err != nil { // #nosec G306 -- a program, to land as none
		t.Fatal(err)
	}
	s, err := xfer.NewSource([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// inInbox are the files below the inbox, by their path; a directory's name
// ends in a slash when it is empty.
func (b *grantLab) inInbox() (out []string) {
	if b.bucket != nil {
		out = b.bucket.in() // and what is under way here
		stages, _ := filepath.Glob(filepath.Join(b.s.Dir, "store", "*", "*", "*", xfer.StagePrefix+"journal"))
		for _, p := range stages {
			if j, _ := os.ReadFile(p); !strings.Contains(string(j), `"place":true`) {
				out = append(out, p)
			}
		}
		return out
	}
	_ = filepath.WalkDir(b.inbox, func(p string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			rel, _ := filepath.Rel(b.inbox, p)
			out = append(out, rel)
		}
		return nil
	})
	return out
}

// during runs f in each receive of g, as its bytes are written (placing false),
// and as its files are put in place.
func (b *grantLab) during(g inboxd.Grant, f func(placing bool) error) {
	if b.bucket != nil {
		b.bucket.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
			switch request {
			case "Part":
				return f(false), nil
			case "Complete":
				return f(true), nil
			}
			return nil, nil
		}
		return
	}
	b.srv.Gate(g, b.inbox).Recv.Writing = func(_ string, n int) error { return f(n == 0) }
}

// takeOut removes what g's holder sent, as the owner does.
func (b *grantLab) takeOut(g inboxd.Grant) {
	b.t.Helper()
	if b.bucket != nil {
		b.bucket.Remove()
	} else if err := os.RemoveAll(filepath.Join(b.inbox, g.Folder())); err != nil {
		b.t.Fatal(err)
	}
}

// grantTest runs f with an inbox in a directory and with one in a bucket: what
// a grant is does not depend on where the files go.
func grantTest(t *testing.T, f func(t *testing.T, b *grantLab)) {
	t.Helper()
	for name, bucket := range map[string]bool{"directory": false, "bucket": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newGrantLab(t, bucket)
				f(t, b)
				if b.stop != nil {
					b.stop()
				}
			})
		})
	}
}

func TestLinkTakesFilesAndGivesAReceipt(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		g, to := b.link(nil)
		b.up()
		src := fileOf(t, "logs.tar", 3<<20)
		r := b.sent(outsider{to: to, k: 3}, src)
		in := b.inInbox()
		if len(in) != 1 || !strings.HasPrefix(in[0], "g1 Support/") || filepath.Base(in[0]) != "logs.tar" ||
			!strings.HasSuffix(filepath.Dir(in[0]), " "+strings.TrimPrefix(r.ID, "g1-")) {
			t.Fatalf("the inbox has %q, the receipt is %q", in, r.ID)
		}
		for p := filepath.Join(b.inbox, in[0]); b.bucket == nil && p != b.inbox; p = filepath.Dir(p) {
			fi, err := os.Stat(p)
			if err != nil || fi.Mode().Perm()&0o077 != 0 || !fi.IsDir() && fi.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v, %v", p, fi.Mode(), err)
			}
		}
		es, err := readInboxLog(b.log)
		if err != nil || len(es) != 1 || es[0].Sender != g.Label() || es[0].Name != "logs.tar" || es[0].Status != "done" {
			t.Fatalf("the list: %+v, %v", es, err)
		}
		if err := itemsBeside(b.log).check(es[0].ID); err != nil {
			t.Errorf("the item cannot be sent on: %v", err)
		}
		// The same files again: the same receipt, and nothing twice.
		if again := b.sent(outsider{to: to}, src); again != r || len(b.inInbox()) != 1 {
			t.Errorf("sent again: %+v, the inbox has %q", again, b.inInbox())
		}
		// Another sender with the same files learns nothing of the first.
		other := to
		other.Secret = []byte("another sender's")
		if o := b.sent(outsider{to: other}, src); o.ID == r.ID || len(b.inInbox()) != 2 {
			t.Errorf("another sender got %+v, the inbox has %q", o, b.inInbox())
		}
	})
}

func (s items) check(id int) error {
	var it item
	if err := s.read(id, ".json", &it); err != nil {
		return err
	}
	return it.check()
}

func TestOnlyThePairedDeviceSends(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		pub, key, _ := ed25519.GenerateKey(nil)
		_, thief, _ := ed25519.GenerateKey(nil)
		_, to := b.device(pub, nil)
		b.up()
		src := fileOf(t, "a.jpg", 1000)
		stolen := to
		stolen.Device = thief
		b.refused(outsider{to: stolen}, src, inboxd.RefusedNotPaired)
		if _, err := b.send(outsider{to: to}, src); err == nil { // the address with no key: a copied grant
			t.Error("a session with no proof was served")
		}
		if in := b.inInbox(); len(in) != 0 {
			t.Fatalf("the inbox has %q", in)
		}
		to.Device = key
		b.sent(outsider{to: to}, src)
	})
}

// A device paired again after its grant was revoked is good; the old grant is
// not.
func TestDevicePairedAgain(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		pub, key, _ := ed25519.GenerateKey(nil)
		old, to := b.device(pub, nil)
		to.Device = key
		b.up()
		src := fileOf(t, "a.jpg", 1000)
		if _, _, err := b.s.Revoke(old.ID, time.Now()); err != nil {
			t.Fatal(err)
		}
		b.refused(outsider{to: to}, src, inboxd.RefusedRevoked)
		g, _ := b.device(pub, nil)
		if r := b.sent(outsider{to: to}, src); !strings.HasPrefix(r.ID, g.ID+"-") {
			t.Errorf("landed under %s, want %s", r.ID, g.ID)
		}
	})
}

// slowConn sends each write after a pause: a transfer that takes a while.
type slowConn struct {
	net.Conn
	d time.Duration
}

func (c slowConn) Write(p []byte) (int, error) { time.Sleep(c.d); return c.Conn.Write(p) } //realclock: the bubble's clock

func slowly(d time.Duration) func(net.Conn) net.Conn {
	return func(c net.Conn) net.Conn { return slowConn{c, d} }
}

func TestRevokeEndsATransferUnderWay(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		g, to := b.link(nil)
		b.up()
		src := fileOf(t, "big.bin", 8<<20)
		var wg sync.WaitGroup
		wg.Go(func() {
			time.Sleep(3 * time.Second) //realclock: the bubble's clock
			if len(b.inInbox()) == 0 {
				t.Error("nothing is under way: the test shows nothing")
			}
			if _, was, err := b.s.Revoke(g.ID, time.Now()); err != nil || was {
				t.Error(was, err)
			}
		})
		began := time.Now()
		b.refused(outsider{to: to, mod: slowly(time.Second)}, src, inboxd.RefusedRevoked)
		if d := time.Since(began); d > 10*time.Second {
			t.Errorf("it ended after %v", d)
		}
		wg.Wait()
		time.Sleep(3 * time.Second) //realclock: the bubble's clock
		if in := b.inInbox(); len(in) != 0 {
			t.Errorf("its part is still there: %q", in)
		}
		b.refused(outsider{to: to}, src, inboxd.RefusedRevoked) // and after it, for as long as the grant would have been good
		b.stop()
		b.up()
		b.refused(outsider{to: to}, src, inboxd.RefusedRevoked)
		b.later(inboxd.GrantLinkLife)
		if _, err := b.send(outsider{to: to}, src); !errors.Is(err, errNothingServes) {
			t.Errorf("a grant that ended long ago is still served: %v", err)
		}
	})
}

// Once revoke returned, no file is put in place (InboxGrant.tla land-unread,
// revoke-unlocked).
func TestRevokeAndLandingDoNotCross(t *testing.T) {
	t.Parallel()
	t.Run("revoked before the files are in place", func(t *testing.T) {
		t.Parallel()
		grantTest(t, func(t *testing.T, b *grantLab) {
			b.every = time.Hour // only Landing can notice
			g, to := b.link(nil)
			b.up()
			b.during(g, func(placing bool) error {
				if !placing {
					_, _, err := b.s.Revoke(g.ID, time.Now())
					return err
				}
				return nil
			})
			b.refused(outsider{to: to}, fileOf(t, "a.bin", 1000), inboxd.RefusedRevoked)
			for _, p := range b.inInbox() {
				if !strings.Contains(p, xfer.StagePrefix) {
					t.Errorf("%s was put in place", p)
				}
			}
		})
	})
	t.Run("revoked while they are put in place", func(t *testing.T) {
		t.Parallel()
		grantTest(t, func(t *testing.T, b *grantLab) {
			g, to := b.link(nil)
			b.up()
			var returned atomic.Bool
			var wg sync.WaitGroup
			b.during(g, func(placing bool) error {
				if placing { // the commit began
					wg.Go(func() {
						_, _, err := b.s.Revoke(g.ID, time.Now())
						if err != nil {
							t.Error(err)
						}
						if in := b.inInbox(); len(in) != 1 || filepath.Base(in[0]) != "a.bin" {
							t.Errorf("revoke returned with %q in the inbox", in)
						}
						returned.Store(true)
					})
					for range 1000 { // time for a revoke that does not wait
						if returned.Load() {
							t.Error("revoke returned under a commit")
							break
						}
						runtime.Gosched()
					}
				}
				return nil
			})
			b.sent(outsider{to: to}, fileOf(t, "a.bin", 1000))
			wg.Wait()
		})
	})
	t.Run("a revoke waits for the lock of a commit", func(t *testing.T) {
		t.Parallel()
		b := newGrantLab(t, false)
		g, _ := b.link(nil)
		srv := &inboxd.GrantServer{S: b.s, Log: &inboxLog{path: b.log}, Gates: map[string]*inboxd.GrantGate{}}
		done, err := srv.Gate(g, b.inbox).Landing()
		if err != nil {
			t.Fatal(err)
		}
		returned := make(chan error, 1)
		go func() { _, _, err := b.s.Revoke(g.ID, time.Now()); returned <- err }()
		select {
		case <-returned:
			t.Error("revoke returned under a commit")
			done()
			return
		case <-time.After(2 * time.Second): //realclock: a file lock is outside a bubble
		}
		done()
		if err := <-returned; err != nil {
			t.Error(err)
		}
	})
}

func TestGrantLimits(t *testing.T) {
	t.Parallel()
	t.Run("one transfer's size", func(t *testing.T) {
		t.Parallel()
		grantTest(t, func(t *testing.T, b *grantLab) {
			_, to := b.link(func(g *inboxd.Grant) { g.Transfer = 1000 })
			b.up()
			b.refused(outsider{to: to}, fileOf(t, "a", 1001), inboxd.RefusedTooBig)
			if in := b.inInbox(); len(in) != 0 {
				t.Errorf("a refused transfer left %v", in)
			}
			time.Sleep(time.Minute)                         //realclock: the bubble's clock: its receive's end
			if es, _ := readInboxLog(b.log); len(es) != 0 { // else a stranger pushes the owner's items out of the list
				t.Errorf("a refused transfer is listed: %+v", es)
			}
			b.sent(outsider{to: to}, fileOf(t, "a", 1000))
		})
	})
	t.Run("the space, given back when the owner takes the files out", func(t *testing.T) {
		t.Parallel()
		grantTest(t, func(t *testing.T, b *grantLab) {
			g, to := b.link(func(g *inboxd.Grant) { g.Space = 1 << 20 })
			b.up()
			b.sent(outsider{to: to}, fileOf(t, "a", 700<<10))
			b.refused(outsider{to: to}, fileOf(t, "b", 400<<10), inboxd.RefusedFull)
			b.takeOut(g)
			b.sent(outsider{to: to}, fileOf(t, "b", 400<<10))
		})
	})
	t.Run("the space of a cut transfer, also after a restart, until it is given up", func(t *testing.T) {
		t.Parallel()
		grantTest(t, func(t *testing.T, b *grantLab) {
			_, to := b.link(func(g *inboxd.Grant) { g.Space = 1 << 20 })
			b.up()
			cut := fileOf(t, "a", 700<<10)
			if a, err := b.send(outsider{to: to, mod: cutAfter(300 << 10)}, cut); err == nil {
				t.Fatalf("not cut: %+v", a)
			}
			small := fileOf(t, "b", 400<<10)
			b.refused(outsider{to: to}, small, inboxd.RefusedFull)
			b.stop()
			b.up()
			b.refused(outsider{to: to}, small, inboxd.RefusedFull)
			b.later(inboxd.GrantPart + time.Hour)
			if in := b.inInbox(); len(in) != 0 {
				t.Errorf("a part of long ago is there: %q", in)
			}
			b.sent(outsider{to: to}, small)
		})
	})
	t.Run("transfers at once", func(t *testing.T) {
		t.Parallel()
		grantTest(t, func(t *testing.T, b *grantLab) {
			_, to := b.link(nil)
			b.up()
			var wg sync.WaitGroup
			for _, n := range []string{"a", "b"} {
				src := fileOf(t, n, 4<<20)
				wg.Go(func() { b.sent(outsider{to: to, mod: slowly(time.Second)}, src) })
			}
			time.Sleep(2500 * time.Millisecond) //realclock: the bubble's clock
			began := time.Now()
			b.sent(outsider{to: to}, fileOf(t, "c", 1000))
			if d := time.Since(began); d < time.Second || d > inboxd.RecvTurn/2 {
				t.Errorf("a third had its place after %v, want when one of the two ended", d)
			}
			wg.Wait()
		})
	})
	t.Run("the end", func(t *testing.T) {
		t.Parallel()
		grantTest(t, func(t *testing.T, b *grantLab) {
			_, to := b.link(nil)
			b.up()
			b.later(inboxd.GrantLinkLife - time.Minute)
			b.sent(outsider{to: to}, fileOf(t, "a", 1000))
			time.Sleep(2 * time.Minute) //realclock: the bubble's clock
			b.refused(outsider{to: to}, fileOf(t, "b", 1000), inboxd.RefusedExpired)
		})
	})
	t.Run("empty files", func(t *testing.T) {
		t.Parallel()
		grantTest(t, func(t *testing.T, b *grantLab) {
			_, to := b.link(func(g *inboxd.Grant) { g.Space = 100 * inboxd.Block })
			b.up()
			d := filepath.Join(t.TempDir(), "many")
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
			for i := range 100 {
				if err := os.WriteFile(filepath.Join(d, string(rune('a'+i/26))+string(rune('a'+i%26))), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			src, err := xfer.NewSource([]string{d})
			if err != nil {
				t.Fatal(err)
			}
			b.refused(outsider{to: to}, src, inboxd.RefusedFull)
		})
	})
}

// cutAfter cuts every session after n bytes from its outsider, and no session
// opens again.
func cutAfter(n int64) func(net.Conn) net.Conn {
	var left atomic.Int64
	left.Store(n)
	return func(c net.Conn) net.Conn { return &cutConn{c, &left} }
}

type cutConn struct {
	net.Conn
	left *atomic.Int64
}

func (c *cutConn) Write(p []byte) (int, error) {
	if c.left.Add(-int64(len(p))) < 0 {
		_ = c.Close()
		return 0, io.ErrClosedPipe
	}
	return c.Conn.Write(p)
}

// countConn counts what its sender sends.
type countConn struct {
	net.Conn
	n *atomic.Int64
}

func (c countConn) Write(p []byte) (int, error) { c.n.Add(int64(len(p))); return c.Conn.Write(p) }

func TestCutTransferGoesOnAfterARestart(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		_, to := b.link(nil)
		b.up()
		src := fileOf(t, "a", 8<<20)
		if a, err := b.send(outsider{to: to, mod: cutAfter(6 << 20)}, src); err == nil {
			t.Fatalf("not cut: %+v", a)
		}
		b.stop()
		b.up()
		var n atomic.Int64
		b.sent(outsider{to: to, mod: func(c net.Conn) net.Conn { return countConn{c, &n} }}, src)
		if n.Load() > 5<<20 {
			t.Errorf("%d bytes went again", n.Load())
		}
		if in := b.inInbox(); len(in) != 1 {
			t.Errorf("the inbox has %q", in)
		}
	})
}

// The process ended after the files were in place and before that was noted:
// the sender reads the receipt it missed, and nothing is stored twice.
// Files that the owner moved or deleted since come again when they are sent
// again: "done" means they are here. One of two gone is enough.
func TestSentAgainAfterTheOwnerTookIt(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		_, to := b.link(nil)
		b.up()
		dir := t.TempDir()
		for name, n := range map[string]int{"a": 1000, "b": 2000} {
			if err := os.WriteFile(filepath.Join(dir, name), make([]byte, n), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		src, err := xfer.NewSource([]string{filepath.Join(dir, "a"), filepath.Join(dir, "b")})
		if err != nil {
			t.Fatal(err)
		}
		r := b.sent(outsider{to: to}, src)
		in := b.inInbox()
		if len(in) != 2 {
			t.Fatalf("the inbox has %q", in)
		}
		want := 3
		if b.bucket != nil {
			b.bucket.Remove() // all of it
			want = 2
		} else if err := os.Remove(filepath.Join(b.inbox, in[0])); err != nil {
			t.Fatal(err)
		}
		if again := b.sent(outsider{to: to}, src); again == r || len(b.inInbox()) != want {
			t.Errorf("sent again: %+v after %+v; the inbox has %q, want both again beside what stayed", again, r, b.inInbox())
		}
		if again := b.sent(outsider{to: to}, src); again == r || len(b.inInbox()) != want {
			t.Errorf("a third time: %+v; the inbox has %q, want nothing twice", again, b.inInbox())
		}
	})
}

func TestReceiptAfterALostNote(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		g, to := b.link(nil)
		b.up()
		src := fileOf(t, "a", 1000)
		r := b.sent(outsider{to: to}, src)
		b.stop()
		st, err := b.s.State(g.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range st.Transfers {
			x.Landed = false
		}
		if err := b.s.Write(b.s.Path(g.ID, ".state"), st); err != nil {
			t.Fatal(err)
		}
		b.up()
		if again := b.sent(outsider{to: to}, src); again != r || len(b.inInbox()) != 1 {
			t.Errorf("%+v, want %+v; the inbox has %q", again, r, b.inInbox())
		}
		// What is in place stays when the grant ends, noted or not.
		if err := b.s.Write(b.s.Path(g.ID, ".state"), st); err != nil {
			t.Fatal(err)
		}
		if _, _, err := b.s.Revoke(g.ID, time.Now()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Second) //realclock: the bubble's clock
		if len(b.inInbox()) != 1 {
			t.Error("a file that had landed is gone")
		}
	})
}

func TestRelayedBytesOfADay(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		const day = 4 << 20
		g, to := b.link(func(g *inboxd.Grant) { g.RelayDay = day })
		b.up()
		src := fileOf(t, "a", 6<<20)
		var n atomic.Int64
		count := func(c net.Conn) net.Conn { return countConn{c, &n} }
		b.refused(outsider{to: to, mod: count}, src, inboxd.RefusedRelay)
		if n.Load() > day+(1<<20) || n.Load() < day/2 {
			t.Errorf("%d bytes came through the relay, the day has %d", n.Load(), day)
		}
		// Not by asking again, nor by a restart.
		for range 2 {
			n.Store(0)
			b.refused(outsider{to: to, mod: count}, src, inboxd.RefusedRelay)
			if n.Load() > 64<<10 {
				t.Errorf("%d bytes more after the day was used up", n.Load())
			}
			b.stop()
			b.up()
		}
		// A direct path costs the owner nothing.
		b.direct.Store(true)
		b.sent(outsider{to: to}, fileOf(t, "b", 5<<20))
		b.direct.Store(false)
		// The next day goes on where it stopped.
		b.later(24 * time.Hour)
		n.Store(0)
		b.sent(outsider{to: to, mod: count}, src)
		if n.Load() > 4<<20 {
			t.Errorf("%d bytes went again", n.Load())
		}
		st, err := b.s.State(g.ID)
		if err != nil || st.Relayed < n.Load()-(64<<10) || st.Relayed > day {
			t.Errorf("written down: %d of %d that came, %v", st.Relayed, n.Load(), err)
		}
	})
}

func TestNothingThroughTheRelay(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		_, to := b.link(func(g *inboxd.Grant) { g.RelayDay = 0 })
		b.up()
		if a := b.refused(outsider{to: to}, fileOf(t, "a", 1000), inboxd.RefusedRelay); strings.Contains(a.Message, "tomorrow") {
			t.Errorf("the sender is told to wait for a day that brings nothing: %s", a.Message)
		}
		b.direct.Store(true)
		b.sent(outsider{to: to}, fileOf(t, "b", 1000))
	})
}

// What is written down is never less than what was taken: a restart forgets
// nothing (InboxGrant.tla count-late).
func TestRelayedBytesAreWrittenAhead(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		g, _ := b.link(func(g *inboxd.Grant) { g.RelayDay = 100 << 20 })
		gate := (&inboxd.GrantServer{S: b.s, Log: &inboxLog{path: b.log}, Gates: map[string]*inboxd.GrantGate{}}).Gate(g, b.inbox)
		var took int64
		for range 200 {
			n, err := gate.Take(1 << 20)
			if err != nil {
				break
			}
			took += n
			if st, err := b.s.State(g.ID); err != nil || st.Relayed < took {
				t.Fatalf("%d taken, %d written down, %v", took, st.Relayed, err)
			}
		}
		if took != 100<<20 {
			t.Errorf("%d taken of a day of %d", took, 100<<20)
		}
	})
}

func TestGrantOfAnotherTypeGrantsNothing(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		g, to := b.link(nil)
		for name, change := range map[string]func(*inboxd.Grant){
			"a later type":     func(g *inboxd.Grant) { g.Type = "fetch" },
			"a later holder":   func(g *inboxd.Grant) { g.Holder = "group" },
			"another's file":   func(g *inboxd.Grant) { g.ID = "g7" },
			"no limit written": func(g *inboxd.Grant) { g.Senders = 0 },
		} {
			x := g
			change(&x)
			if err := b.s.Write(b.s.Path(g.ID, ".grant"), x); err != nil {
				t.Fatal(err)
			}
			if _, err := b.s.Read(g.ID); err == nil || len(b.s.All()) != 0 {
				t.Errorf("%s was read as a grant", name)
			}
		}
		b.up()
		if _, err := b.send(outsider{to: to}, fileOf(t, "a", 10)); !errors.Is(err, errNothingServes) {
			t.Errorf("it is served: %v", err)
		}
		if _, err := b.s.Read("g1/../g1"); !errors.Is(err, inboxd.ErrNoGrant) {
			t.Errorf("a path as an id: %v", err)
		}
	})
}

func TestGrantFilesAreTheOwnersAlone(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		_, to := b.link(nil)
		pub, _, _ := ed25519.GenerateKey(nil)
		b.device(pub, nil)
		b.up()
		b.sent(outsider{to: to}, fileOf(t, "a", 1000))
		synctest.Wait() // the inbox still writes when the sender is done: a file listed now would be renamed away
		es, err := os.ReadDir(b.s.Dir)
		if err != nil || len(es) < 6 {
			t.Fatal(es, err)
		}
		for _, e := range es {
			fi, err := e.Info()
			if err != nil || fi.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s: %v, %v", e.Name(), fi.Mode(), err)
			}
		}
		if again, _ := b.link(nil); again.ID != "g3" {
			t.Errorf("the third grant is %s", again.ID)
		}
	})
}

// A session that proves nothing holds no place for long, and the sessions of
// one grant take none of another's.
func TestSilentSessionsHoldNoPlace(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		pub, key, _ := ed25519.GenerateKey(nil)
		_, to := b.device(pub, nil)
		to.Device = key
		b.up()
		for range inboxd.GrantSessions {
			if _, err := b.relay.dial(to.Address.String()); err != nil {
				t.Fatal(err)
			}
		}
		src := fileOf(t, "a", 1000)
		if _, err := b.send(outsider{to: to}, src); err == nil {
			t.Error("more sessions than the door takes")
		}
		time.Sleep(inboxd.RecvTransferWait + time.Second) //realclock: the bubble's clock
		b.sent(outsider{to: to}, src)
	})
}

func TestInboxOffTakesNothing(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		_, to := b.link(nil)
		b.up()
		b.sent(outsider{to: to}, fileOf(t, "a", 1000))
		b.off.Store(true)
		time.Sleep(2 * linksPoll) //realclock: the bubble's clock
		if _, err := b.send(outsider{to: to}, fileOf(t, "b", 1000)); !errors.Is(err, errNothingServes) {
			t.Errorf("with the inbox off: %v", err)
		}
		b.off.Store(false)
		time.Sleep(2 * linksPoll) //realclock: the bubble's clock
		b.sent(outsider{to: to}, fileOf(t, "b", 1000))
	})
}
