// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/phonebuffer"
	"github.com/nfltr/nfltr/send/push"
)

// asker is a sender that keeps what it left on a disk, and asks for it later.
type asker struct {
	*sender
	s     Grants
	mu    sync.Mutex
	asked int // questions that went out
	pass  leavePass
	wrap  func(*bufLab, push.Conn) (push.Conn, error)                         // of a session to leave files by
	open  func(*bufLab, phonebuffer.Deposit, []byte) (push.Conn, error, bool) // a computer of the test's own (false: the lab's)
}

func (l *bufLab) asker(name string) *asker {
	l.t.Helper()
	return &asker{sender: l.sender(name), s: Grants{l.t.TempDir()}}
}

// put leaves files as the transfer key.
func (a *asker) put(key string, files map[string]string) (Left, error) {
	a.l.t.Helper()
	l := a.leaving(sourceOf(a.l.t, files))
	l.What, l.Pass = whatOf(l.Src, "phone"), a.pass
	l.Kept = func(copied bool) *LeftItem { return a.s.LeftItem(left(key, copied)) }
	l.Keep = func(copied bool, i *LeftItem) error { return a.s.KeepLeft(left(key, copied), i) }
	if open := l.Open; a.wrap != nil {
		l.Open = func(ctx context.Context, d phonebuffer.Deposit, signed []byte, n int64) (push.Conn, error) {
			c, err := open(ctx, d, signed, n)
			if err != nil {
				return nil, err
			}
			return a.wrap(a.at(d.Address), c)
		}
	}
	return l.Run(a.l.t.Context())
}

func (a *asker) must(key string, files map[string]string) {
	a.l.t.Helper()
	if got, err := a.put(key, files); err != nil || got.Ends == 0 {
		a.l.t.Fatalf("%+v, %v", got, err)
	}
}

func (a *asker) at(address string) *bufLab {
	for _, l := range a.more {
		if l.computer.door.Address == address {
			return l
		}
	}
	return a.l
}

// ask asks the computers, as an app does that was opened, and is what became of
// the files key.
func (a *asker) ask(key string) LeftFiles {
	a.l.t.Helper()
	q := AskLeft{S: a.s, From: []ed25519.PrivateKey{a.key}, Open: func(_ context.Context, d phonebuffer.Deposit, signed []byte, _ ed25519.PrivateKey) (push.Conn, func(), error) {
		a.mu.Lock()
		a.asked++
		a.mu.Unlock()
		if a.open != nil {
			if c, err, own := a.open(a.at(d.Address), d, signed); own {
				return c, func() {}, err
			}
		}
		c, err := a.at(d.Address).computer.open(true, 0)
		return c, func() {}, err
	}}
	if err := q.Run(a.l.t.Context()); err != nil {
		a.l.t.Fatal(err)
	}
	fs := a.s.Left()
	i := slices.IndexFunc(fs, func(f LeftFiles) bool { return f.Key == key })
	if i < 0 {
		return LeftFiles{}
	}
	return fs[i]
}

func (f LeftFiles) waits() bool { return f.Done == 0 && !f.Over && f.Until != 0 }

// raw asks l's computer for items by the key and the authorisation given, and is
// all that it says, and how long it took.
func (l *bufLab) raw(from ed25519.PrivateKey, signed []byte, ids ...phonebuffer.ID) (said []byte, took time.Duration) {
	l.t.Helper()
	began := time.Now()
	c, err := l.computer.open(true, 0)
	if err != nil {
		l.t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	if err := (push.Grant{Address: l.computer.at.Address, Device: from}).OpenBuffer(c, push.BufferAsk); err != nil {
		l.t.Fatal(err)
	}
	q := phonebuffer.Asked{V: 1}
	for _, id := range ids {
		q.Items = append(q.Items, id[:])
	}
	b, err := phonebuffer.Encode(q)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := errors.Join(push.WriteBuffer(c, signed), push.WriteBuffer(c, b)); err != nil {
		l.t.Fatal(err)
	}
	said, _ = io.ReadAll(c)
	return said, time.Since(began)
}

func (a *asker) id(key string) phonebuffer.ID {
	a.l.t.Helper()
	_, id, err := phonebuffer.OpenItem(a.s.LeftItem(key).Envelope)
	if err != nil {
		a.l.t.Fatal(err)
	}
	return id
}

// word is the refusal in what raw read.
func word(t *testing.T, said []byte) string {
	t.Helper()
	w, _ := push.ReadBufferWord(bytes.NewReader(said))
	return w.No
}

// TestASenderLearnsThatThePhoneHasTheFiles: it asks when its app is opened, at
// most once an hour, also after the item went and the computer started again.
func TestASenderLearnsThatThePhoneHasTheFiles(t *testing.T) {
	t.Parallel()
	for _, keep := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			l := newBufLab(t, ForPhones{On: true, Keep: keep})
			a := l.asker("ana")
			key := left("trip", keep)
			a.must("trip", someFiles)
			until := time.Now().Add(PhoneDays * 24 * time.Hour).Unix()
			if f := a.ask("trip"); !f.waits() || f.Until != until || f.What == nil || f.What.To != "phone" {
				t.Fatalf("while it waits: %+v", f)
			}
			if err := l.collect(); err != nil {
				t.Fatal(err)
			}
			signed := time.Now().Unix()
			l.computer.start()
			if f := a.ask("trip"); !f.waits() || a.asked != 1 {
				t.Errorf("asked twice in an hour: %+v, %d questions", f, a.asked)
			}
			time.Sleep(leftAskEach)
			if f := a.ask("trip"); f.Done != signed || f.Over || a.asked != 2 {
				t.Errorf("after the phone took it: %+v, %d questions; it signed at %d", f, a.asked, signed)
			}
			time.Sleep(leftAskEach)
			if f := a.ask("trip"); f.Done != signed || a.asked != 2 {
				t.Errorf("asked again for what is done: %+v, %d questions", f, a.asked)
			}
			a.must("next", map[string]string{"b": "b"})
			if f := a.ask("next"); !f.waits() || a.asked != 3 {
				t.Errorf("a later send: %+v, %d questions", f, a.asked)
			}
			if err := l.collect(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(leftAskEach)
			a.ask("next")
			a.must("last", map[string]string{"c": "c"})
			if f := a.ask("last"); !f.waits() || a.asked != 4 {
				t.Errorf("a send just after a question to that computer: %+v, %d questions", f, a.asked)
			}
			if a.s.LeftItem(key) == nil {
				t.Error("it forgot the item before its time")
			}
			time.Sleep(PhoneDays * 24 * time.Hour)
			if fs := a.s.Left(); len(fs) != 0 {
				t.Errorf("after the item's time: %+v", fs)
			}
		})
	}
}

// TestAnotherSendersItemIsNotAnswered: whoever asks for an item that is not its
// own hears what it hears of one that never was: the same bytes, after the same
// time.
func TestAnotherSendersItemIsNotAnswered(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		a, b := l.asker("ana"), l.asker("ben")
		a.must("waits", map[string]string{"a": "a"})
		a.must("fetched", map[string]string{"b": "b"})
		time.Sleep(time.Second)
		none, took := l.raw(b.key, b.notice, phonebuffer.ID{1})
		if len(none) == 0 || took != askedTakes {
			t.Fatalf("%q after %v", none, took)
		}
		for _, when := range []string{"both wait", "both fetched"} {
			for _, key := range []string{"waits", "fetched"} {
				if got, n := l.raw(b.key, b.notice, a.id(key)); !bytes.Equal(got, none) || n != took {
					t.Errorf("%s: another's item: %q after %v; one that never was: %q after %v", when, got, n, none, took)
				}
				if got, n := l.raw(a.key, a.notice, a.id(key)); bytes.Equal(got, none) || n != took {
					t.Errorf("%s: its own item: %q after %v", when, got, n)
				}
			}
			if err := l.collect(); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// TestWhoMayAsk: the holder of the key that the authorisation names, at the
// computer that it names, until the phone removed it. A switch that is off, and a
// phone that dropped the computer, take nothing new: what waits is still told.
func TestWhoMayAsk(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		next := l.another(ForPhones{On: true})
		a, b := l.asker("ana"), l.asker("ben")
		a.must("trip", map[string]string{"a": "a"})
		id := a.id("trip")
		waits, _ := l.raw(a.key, a.notice, id)
		if why := word(t, waits); why != "" {
			t.Fatal(why)
		}
		if got, _ := l.raw(b.key, a.notice, id); word(t, got) != push.BufferOther {
			t.Errorf("a copy of the authorisation: %q", got)
		}
		if got, _ := next.raw(a.key, a.notice, id); word(t, got) != push.BufferOther {
			t.Errorf("at another computer: %q", got)
		}
		if err := l.computer.v.S.SetForPhones(ForPhones{}); err != nil {
			t.Fatal(err)
		}
		if got, _ := l.raw(a.key, a.notice, id); !bytes.Equal(got, waits) {
			t.Errorf("the switch is off: %q", got)
		}
		time.Sleep(time.Second)
		l.ends = []SenderEnd{{l.own.Device().Public().(ed25519.PublicKey), time.Now().Unix()}}
		c := l.collector()
		c.Gate = func(ed25519.PublicKey) (*GrantGate, bool) { return nil, false } // it leaves the item there
		_ = c.Run(t.Context())
		if got, _ := l.raw(a.key, a.notice, id); len(l.ends) != 0 || !bytes.Equal(got, waits) {
			t.Errorf("the phone dropped the computer: %q", got)
		}
		l.ends = []SenderEnd{{a.pub(), time.Now().Unix()}}
		c = l.collector()
		_ = c.Run(t.Context())
		if got, _ := l.raw(a.key, a.notice, id); word(t, got) != push.BufferEnded {
			t.Errorf("a removed sender: %q", got)
		}
		if f := a.ask("trip"); !f.Over || f.Done != 0 {
			t.Errorf("a removed sender reads %+v", f)
		}
	})
}

// TestTheReceiptStaysUntilTheItemsDate, and no longer.
func TestTheReceiptStaysUntilTheItemsDate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		a := l.asker("ana")
		a.must("trip", map[string]string{"a": "a"})
		id, until := a.id("trip"), time.Now().Add(PhoneDays*24*time.Hour)
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		none, _ := l.raw(a.key, a.notice, phonebuffer.ID{1})
		time.Sleep(time.Until(until) - time.Minute)
		if err := l.computer.v.Waiting.Sweep(); err != nil {
			t.Fatal(err)
		}
		said, _ := l.raw(a.key, a.notice, id)
		if bytes.Equal(said, none) || !bytes.Contains(said, []byte(`"fetched"`)) {
			t.Errorf("a minute before the date: %q", said)
		}
		time.Sleep(time.Minute)
		if said, _ = l.raw(a.key, a.notice, id); !bytes.Equal(said, none) {
			t.Errorf("at the date: %q", said)
		}
		if err := l.computer.v.Waiting.Sweep(); err != nil {
			t.Fatal(err)
		}
		if ks := l.computer.v.Waiting.all(nil); len(ks) != 0 {
			t.Errorf("%d receipts stay", len(ks))
		}
	})
}

// says is a computer that answers each question with is, whatever is true.
func says(is ...phonebuffer.State) func(*bufLab, phonebuffer.Deposit, []byte) (push.Conn, error, bool) {
	return func(l *bufLab, _ phonebuffer.Deposit, _ []byte) (push.Conn, error, bool) {
		here, there := net.Pipe()
		at := l.computer.at.Address
		go func() {
			defer there.Close() //nolint:errcheck
			b, err := phonebuffer.Encode(phonebuffer.States{V: 1, Items: is})
			if err != nil {
				return
			}
			_, _ = inboxgrant.Admit(there, at)
			_, _ = io.WriteString(there, push.RecvHello)
			_, _ = push.ReadTransfer(there)
			_, _ = io.WriteString(there, push.BufferHello)
			_, _ = push.ReadBuffer(there)
			_, _ = push.ReadBuffer(there)
			_ = push.WriteBufferWord(there, push.BufferWord{})
			_ = push.WriteBuffer(there, b)
			_, _ = there.Read(make([]byte, 1))
		}()
		return &line{Conn: here}, nil, true
	}
}

// TestFetchedNeedsThePhonesReceipt: a computer that says so with no receipt, with
// one that the phone did not sign, or with that of another item, changes nothing.
func TestFetchedNeedsThePhonesReceipt(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		a := l.asker("ana")
		a.must("other", map[string]string{"b": "b"})
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		a.must("trip", map[string]string{"a": "a"})
		sign := func(k ed25519.PrivateKey, key string, b []byte) []byte {
			e := a.s.LeftItem(key).Envelope
			i, _, _ := phonebuffer.OpenItem(e)
			r, err := phonebuffer.SignReceipt(l.own.Device(), e, i.Size, [32]byte(i.Hash), false, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if k != nil { // over the same text
				return append(ed25519.Sign(k, append([]byte("nfltr-buffer-receipt-v1\x00"), r[ed25519.SignatureSize:]...)), r[ed25519.SignatureSize:]...)
			}
			return append(r, b...)
		}
		fetched := func(r []byte) []phonebuffer.State {
			s := phonebuffer.State{State: phonebuffer.StateFetched, Receipt: r}
			return []phonebuffer.State{s, s}
		}
		for name, is := range map[string][]phonebuffer.State{
			"no receipt": fetched(nil), "not one": fetched([]byte("yes")), "signed by the computer": fetched(sign(ed25519.NewKeyFromSeed(l.computer.door.Key), "trip", nil)),
			"signed by the sender": fetched(sign(a.key, "trip", nil)), "with more behind it": fetched(sign(nil, "trip", []byte(" "))),
		} {
			a.open = says(is...)
			if f := a.ask("trip"); !f.waits() {
				t.Errorf("%s: %+v", name, f)
			}
			time.Sleep(leftAskEach)
		}
		a.open = says(fetched(sign(nil, "other", nil))...)
		if trip, other := a.ask("trip"), a.ask("other"); !trip.waits() || other.Done == 0 {
			t.Errorf("the receipt of another item: %+v, and for that one %+v", trip, other)
		}
		time.Sleep(leftAskEach)
		l.lose()
		a.open = says(phonebuffer.State{State: "eaten"})
		if f := a.ask("trip"); !f.Over || f.Done != 0 {
			t.Errorf("a word that this nfltr does not know: %+v", f)
		}
	})
}

// lose is the computer's owner deleting all that is kept for phones, by hand.
func (l *bufLab) lose() {
	l.t.Helper()
	w := l.computer.v.Waiting
	for _, k := range w.all(nil) {
		if err := w.drop(k.id); err != nil {
			l.t.Fatal(err)
		}
		traceBuffer("Lost", k.id, w.S.Dir)
	}
}

// both leaves the files key at l and at next: the last word of the first was lost.
func (a *asker) both(key string, l, next *bufLab) {
	a.l.t.Helper()
	files := map[string]string{"a": "a"}
	a.must(key, files)
	l.computer.stop()
	a.must(key, files)
	l.computer.start()
	if len(l.computer.sealed()) != 1 || len(next.computer.sealed()) != 1 {
		a.l.t.Fatal("it is not at both")
	}
}

// TestOneReceiptEndsItAtBoth: files that two computers have are done with the
// receipt that either has, and no computer that lost them ends the waiting while
// the other has them.
func TestOneReceiptEndsItAtBoth(t *testing.T) {
	t.Parallel()
	for _, keep := range []bool{false, true} { // true: as two items
		synctest.Test(t, func(t *testing.T) {
			l := newBufLab(t, ForPhones{On: true})
			next := l.another(ForPhones{On: true, Keep: keep})
			a := l.asker("ana")
			a.also(next)
			a.both("done", l, next)
			if f := a.ask("done"); !f.waits() || a.asked != 2 {
				t.Fatalf("%+v, %d questions", f, a.asked)
			}
			next.computer.stop() // the phone takes it from the first alone
			if err := l.collect(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(leftAskEach)
			if f := a.ask("done"); f.Done == 0 {
				t.Errorf("one computer is off, the other has the receipt: %+v", f)
			}
			next.computer.start()
			next.lose()
			a.both("lost", l, next)
			l.lose()
			time.Sleep(leftAskEach)
			if f := a.ask("lost"); !f.waits() {
				t.Errorf("one lost it, the other has it: %+v", f)
			}
			next.lose()
			time.Sleep(leftAskEach)
			if f := a.ask("lost"); !f.Over || f.Done != 0 {
				t.Errorf("both lost it: %+v", f)
			}
			a.must("lost", map[string]string{"a": "a"})
			if f := a.ask("lost"); !f.waits() {
				t.Errorf("sent once more: %+v", f)
			}
		})
	}
}

// wordless loses the computer's last word: that it has the item.
type wordless struct {
	push.Conn
	lost func()
}

func (c wordless) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if bytes.Contains(b[:n], []byte(`"here"`)) {
		c.lost()
		_ = c.Reset()
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

// TestALostLastWordIsAskedFor: the first computer has the files, and this device
// never heard so, for they went on to the next: they wait as long as one of the two
// has them.
func TestALostLastWordIsAskedFor(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		next := l.another(ForPhones{On: true})
		a := l.asker("ana")
		a.also(next)
		off := false
		a.wrap = func(at *bufLab, c push.Conn) (push.Conn, error) {
			if at != l {
				return c, nil
			}
			if off {
				_ = c.Reset()
				return nil, errors.New("nobody answers")
			}
			return wordless{c, func() { off = true }}, nil
		}
		a.must("trip", map[string]string{"a": "a"})
		if len(l.computer.sealed()) != 1 || len(next.computer.sealed()) != 1 {
			t.Fatal("it is not at both")
		}
		next.lose()
		if f := a.ask("trip"); !f.waits() || a.asked != 2 {
			t.Errorf("the first has it: %+v, %d questions", f, a.asked)
		}
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(leftAskEach)
		if f := a.ask("trip"); f.Done == 0 {
			t.Errorf("the phone took it from the first: %+v", f)
		}
	})
}

// payer has a pass of which every byte goes by the relay.
type payer struct{ paid, freed []string }

func (p *payer) pays(string, push.Conn) bool { return true }
func (p *payer) used(address string)         { p.paid = append(p.paid, address) }
func (p *payer) free(address string)         { p.freed = append(p.freed, address) }

// TestAPassCountsOnce: the first computer has the files with a pass, and this device
// never heard so. Heard the next time, or gone on to the next computer, they count
// once, and not again however often they are sent.
func TestAPassCountsOnce(t *testing.T) {
	t.Parallel()
	for _, two := range []bool{false, true} {
		t.Run(fmt.Sprintf("two computers %t", two), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newBufLab(t, ForPhones{On: true})
				a, p := l.asker("ana"), &payer{}
				a.pass = p
				want := l.computer.door.Address
				if two {
					next := l.another(ForPhones{On: true})
					a.also(next)
					want = next.computer.door.Address
				}
				tries := 0
				a.wrap = func(at *bufLab, c push.Conn) (push.Conn, error) {
					if tries++; tries == 1 {
						return wordless{c, func() {}}, nil
					}
					if tries == 2 {
						if len(p.paid) != 0 {
							t.Errorf("it counted before this device knew: %v", p.paid)
						}
						if two && at == l {
							_ = c.Reset()
							return nil, errors.New("nobody answers")
						}
					}
					return c, nil
				}
				for range 3 {
					a.must("trip", map[string]string{"a": "a"})
					if !slices.Equal(p.paid, []string{want}) {
						t.Fatalf("paid at %v, want once, at %s", p.paid, want)
					}
				}
			})
		})
	}
}

// TestQuestionsAreLimited: a sender that asks too often is told so, for an hour,
// and no other sender is.
func TestQuestionsAreLimited(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		a, b := l.asker("ana"), l.asker("ben")
		for n := range askedMost + 2 {
			if n == askedMost { // another authorisation of the phone is no way around it
				time.Sleep(time.Second)
				l.notice(a.sender)
			}
			said, _ := l.raw(a.key, a.notice, phonebuffer.ID{1})
			if why := word(t, said); (why == push.BufferBusy) != (n >= askedMost) {
				t.Fatalf("question %d: %q", n+1, why)
			}
		}
		if said, _ := l.raw(b.key, b.notice, phonebuffer.ID{1}); word(t, said) != "" {
			t.Errorf("another sender: %q", said)
		}
		time.Sleep(askedEach)
		if said, _ := l.raw(a.key, a.notice, phonebuffer.ID{1}); word(t, said) != "" {
			t.Errorf("an hour later: %q", said)
		}
	})
}

// TestTheMostItemsAreAnswered: as many as one question names, each with a receipt,
// fit a small message (machine.open checks it), and more take a second one.
func TestTheMostItemsAreAnswered(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		a := l.asker("ana")
		for n := range phonebuffer.AskMost + 1 {
			a.must(string(rune('a'+n)), map[string]string{"a": string(rune('a' + n))})
		}
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		a.ask("a")
		done := slices.DeleteFunc(a.s.Left(), func(f LeftFiles) bool { return f.Done == 0 })
		if len(done) != phonebuffer.AskMost+1 || a.asked != 2 {
			t.Errorf("%d done after %d questions", len(done), a.asked)
		}
	})
}

// TestAQuestionEndsAPart: "gone" of an item whose last bytes are on their way stays
// true: that session ends, and only a new one can bring it.
func TestAQuestionEndsAPart(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		a, b := l.asker("ana"), l.asker("ben")
		d, err := phonebuffer.OpenDeposit(a.notice, l.own.Device().Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		item, err := phonebuffer.NewItem(a.key, d, 500_000, [32]byte{}, time.Now(), [phonebuffer.KeySize]byte{})
		if err != nil {
			t.Fatal(err)
		}
		_, id, _ := phonebuffer.OpenItem(item)
		c, err := l.computer.open(false, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		if err := (push.Grant{Address: l.computer.at.Address, Device: a.key}).OpenBuffer(c, push.BufferPut); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(push.WriteBuffer(c, a.notice), push.WriteBuffer(c, item)); err != nil {
			t.Fatal(err)
		}
		if _, err := push.ReadBufferWord(c); err != nil {
			t.Fatal(err)
		}
		l.raw(b.key, b.notice, id)
		if _, err := c.Write([]byte{0}); err != nil {
			t.Errorf("another sender's question ended the session: %v", err)
		}
		none, _ := l.raw(a.key, a.notice, phonebuffer.ID{1})
		if said, _ := l.raw(a.key, a.notice, id); !bytes.Equal(said, none) {
			t.Errorf("a part: %q", said)
		}
		if _, err := c.Write([]byte{0}); err == nil {
			t.Error("its session goes on")
		}
	})
}

// TestAnAnswerFromBeforeTheItemWentThereIsVoid: the answer "gone" is on its way
// while the same files go to that computer again.
func TestAnAnswerFromBeforeTheItemWentThereIsVoid(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		a := l.asker("ana")
		files := map[string]string{"a": "a"}
		a.must("trip", files)
		gone := says(phonebuffer.State{State: phonebuffer.StateGone})
		a.open = func(l *bufLab, d phonebuffer.Deposit, b []byte) (push.Conn, error, bool) {
			a.must("trip", files)
			return gone(l, d, b)
		}
		if f := a.ask("trip"); !f.waits() {
			t.Errorf("%+v", f)
		}
	})
}
