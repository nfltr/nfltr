// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package lan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/share/lan/lantest"
)

// wifi is the in-memory local network, every device at an address of its own.
type wifi struct{ *lantest.Wifi }

func newWifi(f simnet.DatagramFaults) wifi { return wifi{lantest.New(1, f)} }

func (w wifi) at(addrs ...string) Net { return Net{Addrs: lantest.Addrs(addrs...), Listen: w.Listen} }

const (
	senderAt   = "192.168.1.37/24"
	receiverAt = "192.168.1.5/24"
	strangerAt = "192.168.1.66/24"
)

var words, wrong = []byte("memory-toast-beyond"), []byte("abandon-ability-able")

func secret(sid [16]byte, pw []byte) anonshare.Secret {
	return anonshare.Secret{Kind: anonshare.KindShare, SID: sid, Password: pw, Form: anonshare.FormWords}
}

// offered is the sender's pairing under way on l.
type offered struct {
	s   *anonshare.Session
	err error
}

func offer(t *testing.T, l *Listener) <-chan offered {
	out := make(chan offered, 1)
	sd := anonshare.NewSender(secret(l.SID(), words), time.Now(), nil)
	go func() {
		s, err := share.Offer(t.Context(), sd, l.Mailbox(), l.Address())
		out <- offered{s, err}
	}()
	return out
}

func claim(ctx context.Context, d *Dialed, pw []byte) (capaddr.Address, error) {
	_, target, err := share.Claim(ctx, d.Mailbox(), secret(d.SID(), pw), Host)
	return target.Address, err
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func end(l *Listener, ds ...*Dialed) {
	for _, d := range ds {
		if d != nil {
			d.drop()
		}
	}
	_ = l.Mailbox().Close()
	_ = l.Close()
}

// quiet: nothing listens any more.
func (w wifi) quiet(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute) // the bubble's
	defer cancel()
	<-ctx.Done()
	if n := w.Open(); n != 0 {
		t.Errorf("%d sockets are open after the end", n)
	}
}

// echo exchanges a word on a session of the share.
func echo(t *testing.T, l *Listener, d *Dialed, a capaddr.Address) {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- err.Error()
			return
		}
		b, _ := io.ReadAll(c)
		_, _ = c.Write([]byte("back"))
		_ = c.Close()
		got <- string(b)
	}()
	c, err := d.Open(t.Context(), a, []byte("first"))
	ok(t, err)
	_, err = c.Write([]byte(" more"))
	ok(t, err)
	ok(t, c.CloseWrite())
	b, err := io.ReadAll(c)
	if g := <-got; g != "first more" || string(b) != "back" || err != nil {
		t.Fatalf("the sender read %q, the receiver %q, %v", g, b, err)
	}
	_ = c.Close()
}

// TestPairAndSession: the code's number finds the sender, the pairing and
// the address go through, a session of the address runs, and nothing
// listens after the end.
func TestPairAndSession(t *testing.T) {
	t.Parallel()
	for _, f := range []simnet.DatagramFaults{{}, {Loss: .1, Jitter: 5 * time.Millisecond, Dup: .05}} {
		synctest.Test(t, func(t *testing.T) {
			w := newWifi(f)
			l, err := Listen(t.Context(), w.at(senderAt))
			ok(t, err)
			if l.Number() != "370" {
				t.Errorf("number %s, want 370", l.Number())
			}
			off := offer(t, l)
			d, err := Dial(t.Context(), w.at("10.1.2.3/16", receiverAt), l.Number())
			ok(t, err)
			a, err := claim(t.Context(), d, words)
			ok(t, err)
			ok(t, (<-off).err)
			if a.Relay != Host {
				t.Errorf("the address is at %q, want %s", a.Relay, Host)
			}
			echo(t, l, d, a)
			end(l, d)
			w.quiet(t)
		})
	}
}

// TestOneClaim: of receivers and strangers that come at once one is
// answered; the others hear that the code is used (LocalClaim.tla OneClaim).
func TestOneClaim(t *testing.T) {
	t.Parallel()
	for _, n := range []int{2, maxWaiting} {
		synctest.Test(t, func(t *testing.T) {
			w := newWifi(simnet.DatagramFaults{Jitter: 3 * time.Millisecond})
			l, err := Listen(t.Context(), w.at(senderAt))
			ok(t, err)
			off := offer(t, l)
			ds, errs := make([]*Dialed, n), make([]error, n)
			var wg, up sync.WaitGroup
			up.Add(n)
			for i := range n {
				wg.Go(func() {
					var err error
					ds[i], err = Dial(t.Context(), w.at(netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, 1, byte(100 + i)}), 24).String()), l.Number())
					up.Done()
					up.Wait() // every one was answered before any claims
					if err == nil {
						_, err = claim(t.Context(), ds[i], words)
					}
					errs[i] = err
				})
			}
			wg.Wait()
			ok(t, (<-off).err)
			won := 0
			for _, err := range errs {
				if err == nil {
					won++
				} else if !errors.Is(err, anonshare.ErrUsedOrWrong) {
					t.Errorf("a loser reads %v, want ErrUsedOrWrong", err)
				}
			}
			if won != 1 {
				t.Errorf("%d of %d claims were answered, want 1", won, n)
			}
			// and one that comes later
			if _, err := Dial(t.Context(), w.at(strangerAt), l.Number()); !errors.Is(err, anonshare.ErrUsedOrWrong) {
				t.Errorf("a later dial: %v, want ErrUsedOrWrong", err)
			}
			end(l, ds...)
			w.quiet(t)
		})
	}
}

// TestWrongGuessBurns: a wrong guess spends the code, the sender hears it,
// and the right words are refused after it (OneClaim, BurntAfter).
func TestWrongGuessBurns(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{})
		l, err := Listen(t.Context(), w.at(senderAt))
		ok(t, err)
		off := offer(t, l)
		x, err := Dial(t.Context(), w.at(strangerAt), l.Number())
		ok(t, err)
		if _, err := claim(t.Context(), x, wrong); err == nil {
			t.Error("a wrong guess got the address")
		}
		if o := <-off; !errors.Is(o.err, anonshare.ErrWrongGuess) {
			t.Errorf("the sender reads %v, want ErrWrongGuess", o.err)
		}
		if _, err := Dial(t.Context(), w.at(receiverAt), l.Number()); !errors.Is(err, anonshare.ErrUsedOrWrong) {
			t.Errorf("after a wrong guess: %v, want ErrUsedOrWrong", err)
		}
		end(l, x)
		w.quiet(t)
		if _, err := Dial(t.Context(), w.at(receiverAt), l.Number()); !errors.Is(err, ErrNotFound) {
			t.Errorf("after the end: %v, want ErrNotFound", err)
		}
	})
}

// TestSilenceSpendsNothing: connections that say nothing, or no PAKE, leave
// the code to the receiver, though they come in any number (JunkSpendsNothing).
func TestSilenceSpendsNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{})
		l, err := Listen(t.Context(), w.at(senderAt))
		ok(t, err)
		off := offer(t, l)
		var xs []*Dialed
		for i := range maxWaiting + 4 {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			x, err := Dial(ctx, w.at(strangerAt), l.Number())
			cancel()
			if i < maxWaiting != (err == nil) {
				t.Errorf("silent connection %d: %v; %d may wait", i, err, maxWaiting)
			}
			if x == nil {
				continue
			}
			if i%2 == 0 { // junk: a word before any pairing
				_ = x.Mailbox().Send(t.Context(), anonshare.Frame{Kind: anonshare.FrameWord, Body: []byte("junk")})
			}
			xs = append(xs, x)
		}
		d, err := Dial(t.Context(), w.at(receiverAt), l.Number()) // waits until one of them is thrown out
		ok(t, err)
		_, err = claim(t.Context(), d, words)
		ok(t, err)
		ok(t, (<-off).err)
		end(l, append(xs, d)...)
		w.quiet(t)
	})
}

// TestOneDial: two hosts answer the code's number; the receiver's PAKE goes
// to one of them (OneDial), and the other's connection ends.
func TestOneDial(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{Jitter: time.Millisecond})
		var ls []*Listener
		for _, at := range []string{senderAt, "10.0.0.37/24"} {
			l, err := Listen(t.Context(), w.at(at))
			ok(t, err)
			ls = append(ls, l)
		}
		if ls[0].Number() != ls[1].Number() {
			t.Fatal("the two hosts have one number")
		}
		d, err := Dial(t.Context(), w.at(receiverAt, "10.0.0.5/24"), ls[0].Number())
		ok(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		_, _ = claim(ctx, d, words) // no sender answers it
		cancel()
		claims := 0
		for _, l := range ls {
			l.mu.Lock()
			if l.claimer != "" {
				claims++
			}
			l.mu.Unlock()
		}
		if claims != 1 {
			t.Errorf("the receiver's PAKE reached %d hosts, want 1", claims)
		}
		end(ls[0], d)
		end(ls[1])
		w.quiet(t)
	})
}

// TestOnlyTheClaimerIsServed: another connection is refused a session even
// with the share's address, and the claimer without the right one.
func TestOnlyTheClaimerIsServed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{})
		l, err := Listen(t.Context(), w.at(senderAt))
		ok(t, err)
		served := make(chan struct{}, 8)
		go func() {
			for {
				if _, err := l.Accept(); err != nil {
					return
				}
				served <- struct{}{}
			}
		}()
		x, err := Dial(t.Context(), w.at(strangerAt), l.Number())
		ok(t, err)
		off := offer(t, l)
		d, err := Dial(t.Context(), w.at(receiverAt), l.Number())
		ok(t, err)
		a, err := claim(t.Context(), d, words)
		ok(t, err)
		ok(t, (<-off).err)
		if _, err := x.Open(t.Context(), a, []byte("x")); err == nil {
			t.Error("another connection was served")
		}
		other, _, err := nf1.Mint(Host)
		ok(t, err)
		if _, err := d.Open(t.Context(), other.Address(), []byte("x")); !errors.Is(err, capaddr.ErrPin) {
			t.Errorf("another address: %v, want ErrPin", err)
		}
		bad := a // the sender's key with another secret
		bad.Secret[0] ^= 1
		spki, err := x509.MarshalPKIXPublicKey(l.addr.Certificate().PrivateKey.(ed25519.PrivateKey).Public())
		ok(t, err)
		bad.Pin = capaddr.Pin(bad.Secret, spki)
		if _, err := d.Open(t.Context(), bad, []byte("x")); !errors.Is(err, capaddr.ErrProof) {
			t.Errorf("a wrong secret: %v, want ErrProof", err)
		}
		time.Sleep(time.Second)
		if len(served) != 0 {
			t.Errorf("%d sessions were served", len(served))
		}
		end(l, d, x)
		w.quiet(t)
	})
}

// TestUnclaimedEnds: a code nobody claimed ends by itself, its socket too.
func TestUnclaimedEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{})
		l, err := Listen(t.Context(), w.at(senderAt))
		ok(t, err)
		time.Sleep(anonshare.Unclaimed - time.Second)
		if w.Open() != 1 {
			t.Error("the code ended early")
		}
		time.Sleep(2 * time.Second)
		if w.Open() != 0 {
			t.Error("the socket is open past the code's life")
		}
		if _, err := l.Accept(); err == nil {
			t.Error("a session after the end")
		}
		if _, err := l.Mailbox().Recv(t.Context()); !errors.Is(err, anonshare.ErrExpired) {
			t.Errorf("the mailbox reads %v, want ErrExpired", err)
		}
	})
}

// TestBusyPort: a taken port is passed over, and the code says so; with
// none free nothing opens.
func TestBusyPort(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{})
		var ls []*Listener
		for i := range ports {
			l, err := Listen(t.Context(), w.at(senderAt))
			ok(t, err)
			if want := itoa(uint64(370 + i)); l.Number() != want {
				t.Errorf("share %d has number %s, want %s", i, l.Number(), want)
			}
			ls = append(ls, l)
		}
		if _, err := Listen(t.Context(), w.at(senderAt)); err == nil {
			t.Error("an eleventh share opened")
		}
		if _, err := Listen(t.Context(), w.at("8.8.8.8/24")); !errors.Is(err, ErrNoNetwork) {
			t.Errorf("on a public address: %v, want ErrNoNetwork", err)
		}
		for _, l := range ls {
			end(l)
		}
		w.quiet(t)
	})
}

// TestDeadPeer: a peer that vanishes ends the mailbox and the sessions on
// both sides within the connection's bound; a gap below it ends nothing.
func TestDeadPeer(t *testing.T) {
	t.Parallel()
	for _, gap := range []time.Duration{12 * time.Second, time.Hour} {
		synctest.Test(t, func(t *testing.T) {
			w := newWifi(simnet.DatagramFaults{})
			l, err := Listen(t.Context(), w.at(senderAt))
			ok(t, err)
			off := offer(t, l)
			d, err := Dial(t.Context(), w.at(receiverAt), l.Number())
			ok(t, err)
			a, err := claim(t.Context(), d, words)
			ok(t, err)
			ok(t, (<-off).err)
			w.SetDown(true)
			ctx, cancel := context.WithTimeout(t.Context(), min(gap, 30*time.Second))
			_, errS := l.Mailbox().Recv(ctx)
			_, errR := d.Mailbox().Recv(ctx)
			cancel()
			w.SetDown(false)
			if gap < 20*time.Second {
				if !errors.Is(errS, context.DeadlineExceeded) || !errors.Is(errR, context.DeadlineExceeded) {
					t.Errorf("a gap of %v ended the share: %v, %v", gap, errS, errR)
				}
				echo(t, l, d, a)
			} else if !errors.Is(errS, ErrGone) || !errors.Is(errR, ErrGone) {
				t.Errorf("a dead network: %v, %v, want ErrGone", errS, errR)
			}
			if gap > time.Minute {
				if _, err := d.Open(t.Context(), a, nil); err == nil {
					t.Error("a session opened on a dead connection")
				}
			}
			end(l, d)
			w.quiet(t)
		})
	}
}

// TestAddressElsewhereIsRefused: a sender that names its address at another
// host than Host has nothing dialled there (StaysLocal).
func TestAddressElsewhereIsRefused(t *testing.T) {
	t.Parallel()
	for _, host := range []string{"relay.example", "127.0.0.1", "192.168.1.1", "8.8.8.8"} {
		synctest.Test(t, func(t *testing.T) {
			w := newWifi(simnet.DatagramFaults{})
			l, err := Listen(t.Context(), w.at(senderAt))
			ok(t, err)
			l.addr, _, err = nf1.Mint(host)
			ok(t, err)
			offer(t, l)
			d, err := Dial(t.Context(), w.at(receiverAt), l.Number())
			ok(t, err)
			before := w.Opened()
			if _, err := claim(t.Context(), d, words); !errors.Is(err, share.ErrForeignRelay) {
				t.Errorf("an address at %s: %v, want ErrForeignRelay", host, err)
			}
			if w.Opened() != before {
				t.Error("something was dialled")
			}
			end(l, d)
			w.quiet(t)
		})
	}
}

// TestCloseBesideAWrite: a Close cuts a Write that waits for a peer that
// reads nothing, at once, and the peer reads no clean end.
func TestCloseBesideAWrite(t *testing.T) {
	t.Parallel()
	// On the real clock: a Close that waits for the Write waits on a lock, which stops the bubble's.
	stuck := time.AfterFunc(30*time.Second, func() { panic("Close still waits for the Write") })
	defer stuck.Stop()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{})
		l, err := Listen(t.Context(), w.at(senderAt))
		ok(t, err)
		off := offer(t, l)
		d, err := Dial(t.Context(), w.at(receiverAt), l.Number())
		ok(t, err)
		a, err := claim(t.Context(), d, words)
		ok(t, err)
		ok(t, (<-off).err)
		c, err := d.Open(t.Context(), a, []byte("x"))
		ok(t, err)
		s, err := l.Accept()
		ok(t, err)
		wrote := make(chan error, 1)
		go func() {
			_, err := s.Write(make([]byte, 64<<20))
			wrote <- err
		}()
		time.Sleep(10 * time.Second) // the window is full
		at := time.Now()
		_ = s.Close()
		if err := <-wrote; err == nil || time.Since(at) > time.Second {
			t.Errorf("the Write returned %v after %v, want an error at once", err, time.Since(at))
		}
		if _, err := io.Copy(io.Discard, c); err == nil {
			t.Error("the peer read a clean end")
		}
		_ = c.Close()
		end(l, d)
		w.quiet(t)
	})
}

// TestOneBoxAConnection: a connection's second stream for the mailbox is
// refused while its first waits, so what a stranger can make the sender
// hold is bounded by its connections.
func TestOneBoxAConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWifi(simnet.DatagramFaults{})
		l, err := Listen(t.Context(), w.at(senderAt))
		ok(t, err)
		x, err := Dial(t.Context(), w.at(strangerAt), l.Number())
		ok(t, err)
		s, err := x.node.Open(t.Context(), x.peer.String(), []byte(BoxProto))
		ok(t, err)
		if f, err := anonshare.ReadFrame(s); err == nil {
			t.Errorf("the second stream reads %v", f.Kind)
		}
		_ = s.Close()
		off := offer(t, l)
		_, err = claim(t.Context(), x, words) // the first still claims
		ok(t, err)
		ok(t, (<-off).err)
		end(l, x)
		w.quiet(t)
	})
}

// wrote is a stream that keeps what is written to it and brings nothing.
type wrote struct {
	peerlink.Session
	got bytes.Buffer
}

func (*wrote) Read([]byte) (int, error)         { return 0, io.EOF }
func (w *wrote) Write(p []byte) (int, error)    { return w.got.Write(p) }
func (*wrote) Close() error                     { return nil }
func (*wrote) SetWriteDeadline(time.Time) error { return nil }

// TestFirstAnswerIsSent: the answer to the claimer's first frame goes out
// however soon it comes. Dropped, both sides waited a minute, then said that
// the right code was wrong.
func TestFirstAnswerIsSent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m, s := newMailbox(&halves{}), &wrote{}
		m.frames = make(chan anonshare.Frame) // start waits at the first frame until it is read
		go m.start(s, &anonshare.Frame{Kind: anonshare.FramePAKE})
		synctest.Wait()
		select {
		case <-m.up:
		default:
			t.Error("the first frame can be read before its answer can be sent")
		}
		_, err := m.Recv(t.Context())
		ok(t, err)
		ok(t, m.Send(t.Context(), anonshare.Frame{Kind: anonshare.FramePAKE, Body: []byte("answer")}))
		if !strings.HasSuffix(s.got.String(), "answer") {
			t.Errorf("sent %q", s.got.String())
		}
	})
}
