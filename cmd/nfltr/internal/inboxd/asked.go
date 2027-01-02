// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/phonebuffer"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// What a sender learns later of the items that it left at the computers of a
// phone's person
// (send/spec/PhoneBuffer.tla Answer, Hear).

const (
	leftAskEach = time.Hour        // between two questions to one computer
	leftAskWait = 30 * time.Second // for one computer
	copyKey     = "-copy"          // ends the key of an item of which a copy is kept (left)
)

func whatOf(src *xfer.Source, to string) *LeftWhat {
	w := &LeftWhat{Time: time.Now().Unix(), To: to}
	w.Files, w.Bytes = src.Files()
	for _, e := range src.Manifest.Entries {
		if w.Name == "" || !e.Dir {
			w.Name = e.Path
		}
		if !e.Dir {
			break
		}
	}
	return w
}

// LeftFiles are files that this device left for a phone: as one item, or as two
// when a computer that keeps a copy was given them too.
type LeftFiles struct {
	Key   string // of their transfer
	Until int64  // they wait until then at the latest, as a computer said (Unix seconds)
	Done  int64  // when the phone signed that it has them (0: this device did not hear of it)
	Over  bool   // no computer has them any more, and the phone did not say that it does
	What  *LeftWhat
}

// Left are the files that a computer took from this device, as far as it knows,
// until their time is over: the newest first.
func (s Grants) Left() (fs []LeftFiles) {
	by, took := map[string]*LeftFiles{}, map[string]bool{}
	now := time.Now().Unix()
	for key, l := range s.lefts() {
		if l.Ends() <= now {
			continue
		}
		key = strings.TrimSuffix(key, copyKey)
		f := by[key]
		if f == nil {
			f = &LeftFiles{Key: key, Over: true}
			by[key] = f
		}
		f.Done, f.What = max(f.Done, l.Done), cmp.Or(f.What, l.What)
		for _, a := range l.At {
			took[key] = took[key] || a.Ends != 0
			if !a.Gone {
				f.Until, f.Over = max(f.Until, cmp.Or(a.Ends, l.Ends())), false // its word on it may be lost
			}
		}
	}
	for key, f := range by {
		if f.Over = f.Over && f.Done == 0; took[key] || f.Done != 0 {
			fs = append(fs, *f)
		}
	}
	slices.SortFunc(fs, func(a, b LeftFiles) int {
		if a.What != nil && b.What != nil && a.What.Time != b.What.Time {
			return cmp.Compare(b.What.Time, a.What.Time)
		}
		return cmp.Compare(a.Key, b.Key)
	})
	return fs
}

// AskLeft asks the computers what became of the files that this device left there.
type AskLeft struct {
	S         Grants
	From      []ed25519.PrivateKey // the keys that this device leaves files by
	RelayOnly bool                 // no address of this device is sent
	// Open is a test's (nil: a small message to the computer of d).
	Open func(ctx context.Context, d phonebuffer.Deposit, signed []byte, from ed25519.PrivateKey) (push.Conn, func(), error)
}

// leftAsked is an item that is asked for at a computer.
type leftAsked struct {
	key      string
	id       phonebuffer.ID
	envelope []byte
	tries    int64
}

// leftAsk is what one computer is asked by one sender for one phone.
type leftAsk struct {
	d      phonebuffer.Deposit // the newest of the phone's words for it
	signed []byte
	from   ed25519.PrivateKey
	items  []leftAsked
}

// Run asks each computer that may have an item which nobody said the end of, at
// most once an hour, and returns once each answered or was not reached. What it
// heard is in Left. An error is of this device's disk.
func (a AskLeft) Run(ctx context.Context) error {
	var all sync.WaitGroup
	var mu sync.Mutex
	var failed error
	for _, q := range a.due(time.Now()) {
		all.Go(func() {
			ctx, stop := context.WithTimeout(ctx, leftAskWait)
			defer stop()
			for part := range slices.Chunk(q.items, phonebuffer.AskMost) {
				is, reached, err := a.ask(ctx, q, part)
				if !reached {
					return // it is asked again the next time
				}
				if herr := a.S.hears(q.d.Address, part, is); herr != nil {
					mu.Lock()
					failed = herr
					mu.Unlock()
				}
				if err != nil {
					return
				}
			}
		})
	}
	all.Wait()
	return failed
}

// due are the questions whose time it is.
func (a AskLeft) due(now time.Time) (qs []*leftAsk) {
	lefts := a.S.lefts()
	asked := map[string]int64{} // when each computer was last asked, for whatever item
	for _, l := range lefts {
		for _, at := range l.At {
			asked[at.Address] = max(asked[at.Address], at.Asked)
		}
	}
	by := map[string]*leftAsk{}
	for _, f := range a.S.Left() {
		if f.Done != 0 || f.Over {
			continue
		}
		for _, key := range []string{f.Key, f.Key + copyKey} {
			l := lefts[key]
			i, id, err := phonebuffer.OpenItem(l.Envelope)
			if err != nil {
				continue
			}
			from := slices.IndexFunc(a.From, func(k ed25519.PrivateKey) bool { return i.From.Equal(k.Public()) })
			for _, at := range l.At {
				d, err := phonebuffer.OpenDeposit(at.Deposit, i.To)
				if err != nil || from < 0 || at.Gone || at.Ends != 0 && now.Unix() >= at.Ends || now.Sub(time.Unix(asked[at.Address], 0)) < leftAskEach {
					continue
				}
				who := at.Address + string(i.To) + string(i.From)
				q := by[who]
				if q == nil {
					q = &leftAsk{from: a.From[from]}
					by[who] = q
					qs = append(qs, q)
				}
				if d.Made > q.d.Made {
					q.d, q.signed = d, at.Deposit
				}
				q.items = append(q.items, leftAsked{key, id, l.Envelope, at.Tries})
			}
		}
	}
	return qs
}

// ask asks the computer of q for items, and returns its answers (nil: it was
// reached and gave none).
func (a AskLeft) ask(ctx context.Context, q *leftAsk, items []leftAsked) (is []phonebuffer.State, reached bool, err error) {
	open := a.Open
	if open == nil {
		open = a.open
	}
	c, done, err := open(ctx, q.d, q.signed, q.from)
	if err != nil {
		return nil, false, err
	}
	defer done()
	stop := context.AfterFunc(ctx, func() { _ = c.Reset() })
	defer stop()
	is, err = a.asks(c, q, items)
	if err != nil {
		_ = c.Reset()
	} else {
		_ = c.Close()
	}
	return is, true, err
}

// asks is ask on session c. Every item is gone when the phone removed this
// sender.
func (a AskLeft) asks(c push.Conn, q *leftAsk, items []leftAsked) ([]phonebuffer.State, error) {
	at, err := capaddr.Parse(q.d.Address)
	if err != nil {
		return nil, err
	}
	if err := (push.Grant{Address: at, Device: q.from}).OpenBuffer(c, push.BufferAsk); err != nil {
		return nil, err
	}
	asked := phonebuffer.Asked{V: 1}
	for _, i := range items {
		asked.Items = append(asked.Items, i.id[:])
	}
	b, err := phonebuffer.Encode(asked)
	if err != nil {
		return nil, err
	}
	if err := push.WriteBuffer(c, q.signed); err != nil {
		return nil, err
	}
	if err := push.WriteBuffer(c, b); err != nil {
		return nil, err
	}
	switch _, err := push.ReadBufferWord(c); {
	case err == push.BufferRefusal(push.BufferEnded): //nolint:errorlint // the bare value
		return slices.Repeat([]phonebuffer.State{{State: phonebuffer.StateGone}}, len(items)), nil
	case err != nil:
		return nil, err
	}
	if b, err = push.ReadBuffer(c); err != nil {
		return nil, err
	}
	is, err := phonebuffer.Decode[phonebuffer.States](b)
	if err != nil {
		return nil, err
	}
	if len(is.Items) != len(items) {
		return nil, fmt.Errorf("%w: the answers of a phone's computer", xfer.ErrProtocol)
	}
	return is.Items, nil
}

func (a AskLeft) open(ctx context.Context, d phonebuffer.Deposit, signed []byte, from ed25519.PrivateKey) (push.Conn, func(), error) {
	at, err := capaddr.Parse(d.Address)
	if err != nil {
		return nil, nil, err
	}
	way, err := anoncli.NewBufferWay(context.WithoutCancel(ctx), push.Grant{Address: at, Device: from}, signed, nil, a.RelayOnly)
	if err != nil {
		return nil, nil, err
	}
	c, err := way.Ask(ctx)
	if err != nil {
		way.Close()
		return nil, nil, err
	}
	return c, func() { way.Close() }, nil
}

// hears keeps what the computer at address said of items (PhoneBuffer.tla Hear).
// An item is done only by the phone's receipt; "fetched" with none, or another's,
// changes nothing. is nil: it gave no answer, and is not asked again soon.
func (s Grants) hears(address string, items []leftAsked, is []phonebuffer.State) error {
	return s.changeLeft(func(all map[string]LeftItem) {
		for n, i := range items {
			l, ok := all[i.key]
			at := slices.IndexFunc(l.At, func(a LeftAt) bool { return a.Address == address && a.Tries == i.tries })
			if !ok || at < 0 || string(l.Envelope) != string(i.envelope) {
				continue // it went there again meanwhile
			}
			l.At = slices.Clone(l.At)
			l.At[at].Asked = time.Now().Unix()
			if all[i.key] = l; is == nil {
				continue
			}
			switch is[n].Is() {
			case phonebuffer.StateWaits:
				l.At[at].Ends = min(is[n].Ends, l.Ends())
			case phonebuffer.StateFetched:
				if r, err := phonebuffer.OpenReceipt(is[n].Receipt, l.Envelope); err == nil {
					l.Done = r.At
					traceBuffer("Done", i.id, "")
				}
			case phonebuffer.StateGone:
				l.At[at].Gone = true
				if l.Done == 0 && !slices.ContainsFunc(l.At, func(a LeftAt) bool { return !a.Gone }) {
					traceBuffer("Over", i.id, "")
				}
			}
			all[i.key] = l
		}
	})
}
