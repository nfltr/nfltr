// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/phonebuffer"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// stranger serves a session of a device that may send nothing here itself, when
// it leaves an item for a phone of this inbox, or asks about one that it left: the phone's authorisation admits
// it, for that alone. It reports whether the
// session was served; one that asks for anything else is refused as ever.
func (v *GrantServer) stranger(c net.Conn, at *Serving, key ed25519.PublicKey, shared bool, admitted func()) bool {
	if v.Waiting == nil || key == nil || !v.S.ForPhones().On && len(v.S.fetches()) == 0 { // it never was on
		return false
	}
	_ = c.SetDeadline(time.Now().Add(RecvTransferWait))
	if _, err := io.WriteString(c, push.RecvHello); err != nil {
		return true
	}
	t, err := push.ReadTransfer(c)
	switch {
	case errors.Is(err, push.ErrBuffer) && (t.Buffer == push.BufferPut || t.Buffer == push.BufferAsk || t.Buffer == push.BufferPay):
		_ = c.SetDeadline(time.Time{})
		m, ok := c.(interface{ Message() bool })
		message := ok && m.Message()
		v.buffer(&meteredConn{Conn: c, free: true}, at, key, t, shared, message, admitted)
		if message {
			finish(c)
		}
		admitted()
	case err == nil:
		why := &xfer.Refusal{Word: RefusedNotPaired, Message: "this device is not paired with that inbox. Pair it: nfltr inbox pair, there, then nfltr-send pair here"}
		if g, ok := v.S.device(key, time.Now()); ok {
			if over := g.Over(time.Now()); over != nil {
				why = over
			}
		}
		refuseTransfer(c, t, why)
	}
	return true
}

// buffer serves session c, whose transfer t is for files that wait for a phone.
// message: it is a small one.
func (v *GrantServer) buffer(c *meteredConn, at *Serving, key ed25519.PublicKey, t push.Transfer, shared, message bool, admitted func()) {
	if v.Waiting == nil || key == nil {
		return // as a computer from before it
	}
	if _, err := io.WriteString(c, push.BufferHello); err != nil {
		return
	}
	var err error
	switch t.Buffer {
	case push.BufferFetch:
		g, ok := v.S.device(key, time.Now())
		if !ok {
			return
		}
		err = v.Waiting.Phone(at.Ctx, c, at, g, func(ctx context.Context, id phonebuffer.ID, x *phonebuffer.Contents) error {
			return landItem(ctx, v.Gate(g, at.Root), id, x, time.Now().Add(time.Duration(PhoneDaysMost)*24*time.Hour).Unix(), true)
		})
	case push.BufferAsk:
		err = v.Waiting.Asked(at.Ctx, c, at, key)
	case push.BufferPut, push.BufferPay:
		var share shareAsk
		if pays := t.Buffer == push.BufferPay; message {
			_ = c.SetWriteDeadline(time.Now().Add(time.Minute)) // the relay's answers are in it
			share = func(phone Grant, d phonebuffer.Deposit, left int64) (push.BufferWord, error) {
				var lent []byte
				if pays {
					var err error
					if lent, err = push.ReadPass(c); err != nil {
						return push.BufferWord{}, err
					}
				}
				return v.shareToLeave(at, phone, d, left, pays, lent), nil
			}
		} else if pays { // only a message asks
			return
		}
		err = v.Waiting.Deposit(at.Ctx, c, at, key, func(phone Grant) (bufferConn, string) {
			admitted() // the phone sent it: waitingComes bounds them now
			mc := &meteredConn{Conn: c.Conn, gate: v.Gate(phone, at.Root), free: shared || message}
			if !mc.start() {
				return nil, RefusedRelay
			}
			return mc, ""
		}, share)
	}
	if err != nil && at.Ctx.Err() == nil {
		slog.Default().Info("inbox: a session for a phone's files ended", "err", err) // it names no file: none is known here
	}
}

// shareToLeave has the code of a share for left bytes of the sender of d, which
// found no direct path to this computer, or why there is none. pays: it asks again,
// with the pass lent or none. This machine's own pays only for a sender that is
// paired with it too: that the phone is says nothing of who sends to it.
func (v *GrantServer) shareToLeave(at *Serving, phone Grant, d phonebuffer.Deposit, left int64, pays bool, lent []byte) push.BufferWord {
	id := sha256.Sum256(append([]byte("deposit\x00"), d.Sender...))
	t := push.Transfer{ID: [16]byte(id[:16]), Share: true, Pass: pays}
	binary.BigEndian.PutUint64(t.Run[:], uint64(left)) // #nosec G115 -- ReadBufferSize's
	from, ok := v.S.device(d.Sender, time.Now())
	if !ok || from.Over(time.Now()) != nil {
		from = Grant{}
	}
	a := v.shareFor(at, phone, from, t, lent, push.About{})
	return push.BufferWord{No: a.Refused, Share: a.Share, Lend: a.Lend}
}

// itemTransfer is the transfer that puts item id in place.
func itemTransfer(id phonebuffer.ID) [16]byte { return [16]byte(id[:16]) }

// ItemTransfer is RecvEvent.Transfer of item id.
func ItemTransfer(id phonebuffer.ID) string { return hex.EncodeToString(id[:8]) }

// itemFile is a file of an item, as xfer sends one.
type itemFile struct {
	c *phonebuffer.Contents
	i int
}

func (f itemFile) ID() string { return f.c.Files[f.i].Name }
func (f itemFile) Stat() (size, mtime int64, err error) {
	return f.c.Files[f.i].Size, f.c.Files[f.i].Time * int64(time.Second), nil
}
func (f itemFile) Open() (xfer.FileReader, error) {
	return struct {
		io.ReaderAt
		io.Closer
	}{f.c.File(f.i), io.NopCloser(nil)}, nil
}

// landItem puts the files of item id, whose contents are c, in place under the
// grant of gate: as an ordinary receive of them, from this process itself, so
// they are staged, synced, named and noted as every other transfer. It returns
// once they are on the disk; an item that landed before does not land again,
// until its name is forgotten after until.
func landItem(ctx context.Context, gate *GrantGate, id phonebuffer.ID, c *phonebuffer.Contents, until int64, copied bool) error {
	t := push.Transfer{ID: itemTransfer(id), Sessions: 1}
	_, _ = rand.Read(t.Run[:])
	key := transferKey(t.ID)
	if _, ok := gate.already(t.ID); ok {
		return gate.settled()
	}
	items := make([]xfer.Item, len(c.Files))
	for i, f := range c.Files {
		if items[i].Path = f.Name; !f.Dir {
			items[i].File = itemFile{c, i}
		}
	}
	src, err := xfer.NewSourceFiles(items, "")
	if err != nil {
		return err
	}
	gate.mu.Lock()
	if gate.items == nil {
		gate.items = map[string]int64{}
	}
	gate.items[key] = until
	if copied {
		if gate.copies == nil {
			gate.copies = map[string]bool{}
		}
		gate.copies[key] = true
	}
	gate.mu.Unlock()
	defer func() {
		gate.mu.Lock()
		defer gate.mu.Unlock()
		delete(gate.items, key)
		delete(gate.copies, key)
	}()
	here, there := net.Pipe()
	var served sync.WaitGroup
	served.Go(func() {
		defer there.Close() //nolint:errcheck
		gate.Recv.serve(there, t)
	})
	a, _, err := src.ServeContext(ctx, here, xfer.Serving{})
	_ = here.Close()
	served.Wait()
	if _, ok := gate.already(t.ID); ok { // also when the answer was lost, or the same files came by themselves
		return gate.settled()
	}
	switch {
	case err != nil:
		return err
	case !a.OK && a.Refused != "":
		return &xfer.Refusal{Word: a.Refused, Message: a.Message}
	case !a.OK && strings.Contains(a.Message, "bytes free and this transfer needs"):
		return &xfer.NoSpaceError{Dir: gate.root, Free: -1}
	}
	return fmt.Errorf("the files of an item are not in place: %s", a.Message)
}

// itemLanded is whether item id is here: under the grant of its sender, or one
// that the sender had before it was paired again.
func (g *GrantGate) itemLanded(id phonebuffer.ID) bool {
	if _, ok := g.already(itemTransfer(id)); ok {
		return true
	}
	own, err := g.S.Read(g.Id)
	if err != nil {
		return false
	}
	for _, x := range g.S.All() {
		if x.ID == g.Id || !x.Device.Equal(own.Device) {
			continue
		}
		if st, err := g.S.State(x.ID); err == nil {
			if t := st.Transfers[transferKey(itemTransfer(id))]; t != nil && (t.Landed || PlaceOf(g.root, g.S.Dir).Placed(x.Folder(), t.Folder)) {
				return true
			}
		}
	}
	return false
}

// settled syncs the folders that hold what landed: a receive syncs what is in
// its own folder. After it an item's receipt may go, and its sealed bytes.
func (g *GrantGate) settled() error {
	gr, err := g.S.Read(g.Id)
	if _, disk := PlaceOf(g.root, g.S.Dir).(DiskPlace); err != nil || !disk {
		return err
	}
	for _, dir := range []string{filepath.Join(g.root, gr.Folder()), g.root, filepath.Dir(g.root)} {
		if err := atomicfile.SyncDir(dir); err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
			return err
		}
	}
	return nil
}
