// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/send/xfer"
)

// Where a link comes from, the values of --link-from;
// "": not said.
const (
	fromBucket  = "bucket"  // straight from the bucket: a signed URL of the store
	fromMachine = "machine" // this machine serves it (links.go)
)

// linkFrom checks a value of --link-from.
func linkFrom(v string) (string, error) {
	if v != fromBucket && v != fromMachine {
		return "", fmt.Errorf("--link-from takes bucket (straight from the bucket) or machine (through this machine), not %q", v)
	}
	return v, nil
}

// signedLink is <n>.signed: the item's link straight from its bucket.
type signedLink struct {
	URL     string    `json:"url"` // a secret
	Key     string    `json:"key"` // the object it gives
	Made    time.Time `json:"made"`
	Expires time.Time `json:"expires"`
	// Moved is the folder that the object is renamed into to end the URL,
	// noted before anything is done there; Ended, the store refused the URL.
	Moved string `json:"moved,omitempty"`
	Ended bool   `json:"ended,omitempty"`
}

// signed is item id's link from the bucket, and its state, "": none.
func (s items) signed(id int, now time.Time) (l signedLink, state string) {
	switch {
	case s.read(id, ".signed", &l) != nil:
		return signedLink{}, ""
	case l.Ended:
		return l, linkEnded
	case !now.Before(l.Expires):
		return l, linkExpired
	}
	return l, linkLive
}

// signedLock: one at a time makes or ends item id's link from the bucket.
func (s items) signedLock(id int) (func(), error) { return filelock.Lock(s.path(id, ".signed-lock")) }

// signedMost is how long a person, or a sender whose files have landed, waits
// for a link from the bucket.
const signedMost = 30 * time.Second

// oneObject is why no URL of the store can give what es are, at dir; nil: one
// can.
func oneObject(dir string, es []xfer.Entry) error {
	switch {
	case !s3.Is(dir):
		return errors.New("only a file in a bucket has a link straight from the bucket, and this one is in a directory here: leave --link-from out, and this machine gives it")
	case len(es) != 1 || es[0].Dir || strings.Contains(es[0].Path, "/"):
		return errors.New("a link straight from the bucket gives one file, and this is a folder or several files: leave --link-from out, and this machine gives them")
	}
	return nil
}

// errChosenStraight: several objects, or one that lies in an item's folder.
var errChosenStraight = errors.New("a link straight from the bucket gives one whole item, and what you choose from items goes through this machine: leave --link-from out, and this machine gives it")

// straightly is whether a link to what es are, at dir, comes straight from
// the bucket when nobody says how. usual is the inbox's setting.
func straightly(dir string, es []xfer.Entry, usual string) bool {
	if usual == fromMachine || oneObject(dir, es) != nil {
		return false
	}
	l, err := s3.Parse(dir)
	return err == nil && (usual == fromBucket || !l.Plain() && !l.Near(context.Background()))
}

// goesStraight is whether item id's link comes straight from the bucket: as
// from says, else the kind of the one that is live, else straightly's.
func (s items) goesStraight(id int, once bool, from, usual string) bool {
	if from != "" || once {
		return from == fromBucket
	}
	now := time.Now()
	if _, signed := s.signed(id, now); signed == linkLive {
		return true
	}
	if _, served, _ := s.link(id, now); served == linkLive {
		return false
	}
	var it item
	return s.read(id, ".json", &it) == nil && straightly(it.Dir, it.Entries, usual)
}

// giveUsual is the link to item id that its sender asked for.
func (s items) giveUsual(id int, relay func() (string, error), once bool, usual string) *xfer.Link {
	if s.goesStraight(id, once, "", usual) {
		l, err := s.straight(id)
		if err == nil {
			return l
		}
		slog.Default().Warn("inbox: a link goes through this machine, not straight from the bucket", "item", id, "why", err)
	}
	return s.give(id, relay, once)
}

// straight is item id's link straight from its bucket: the live one while the
// store still takes it, else a new one. It is on the disk before anybody has
// it, so that the list never lacks one.
func (s items) straight(id int) (*xfer.Link, error) {
	unlock, err := s.signedLock(id)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var it item
	if err := s.read(id, ".json", &it); err != nil {
		return nil, err
	}
	if it.Parts != nil {
		return nil, errChosenStraight
	}
	if err := oneObject(it.Dir, it.Entries); err != nil {
		return nil, err
	}
	p := newBucketPlace(it.Dir, s.dir)
	if p.bad != nil || len(it.Stored) != 1 {
		return nil, errors.New("where it is in the bucket is not noted here")
	}
	name := it.Entries[0].Path
	key, tag := p.l.Key(name), it.Stored[0].Tag
	ctx, stop := context.WithTimeout(context.Background(), signedMost)
	defer stop()
	b := openBucket(p.l, true)
	old, state := s.signed(id, time.Now())
	if state == linkLive && old.Key == key && b.Try(ctx, old.URL, tag, name) == nil {
		return &xfer.Link{Address: old.URL, Expires: old.Expires.Unix(), Item: id}, nil
	}
	if state == linkLive && old.Moved != "" { // or two names of it would be out
		return nil, fmt.Errorf("its file is being renamed in the bucket: end that first: nfltr inbox revoke %d --rename", id)
	}
	made := time.Now().UTC()
	at, ends, err := b.Sign(ctx, key, tag, name)
	if err != nil {
		return nil, p.unsigned(name, err)
	}
	if err := s.write(id, ".signed", signedLink{URL: at, Key: key, Made: made, Expires: ends}); err != nil {
		return nil, err
	}
	return &xfer.Link{Address: at, Expires: ends.Unix(), Item: id}, nil
}

// unsigned is err, of a link from the bucket to the file name, for its owner.
func (p *bucketPlace) unsigned(name string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errNotAsArrived{name: name, what: itemGone}
	case errors.Is(err, s3.ErrOther):
		return errNotAsArrived{name: name, what: itemChanged}
	case errors.Is(err, s3.ErrKeysEnd), errors.Is(err, s3.ErrNoName), errors.Is(err, s3.ErrSignedRefused):
		return fmt.Errorf("%w: use --link-from machine", err)
	}
	return errors.New(p.l.Next(err))
}

// renameMost bounds the end of a link by a rename: the store copies up to
// 5 GiB meanwhile, and says nothing until it is done.
const renameMost = 15 * time.Minute

// endByRename ends item id's live link from the bucket: its object gets
// another name, and the store has to refuse the URL. Each step can be done
// again, from the first, wherever the one before ended.
func (s items) endByRename(id int, list *inboxLog) error {
	unlock, err := s.signedLock(id)
	if err != nil {
		return err
	}
	defer unlock()
	l, state := s.signed(id, time.Now())
	if state != linkLive {
		return nil
	}
	var it item
	if err := s.read(id, ".json", &it); err != nil {
		return err
	}
	p := newBucketPlace(it.Dir, s.dir)
	if p.bad != nil || len(it.Stored) != 1 || len(it.Entries) != 1 {
		return errors.New("where it is in the bucket is not noted here")
	}
	name := it.Entries[0].Path
	ctx, stop := context.WithTimeout(context.Background(), renameMost)
	defer stop()
	b := openBucket(p.l, false)
	if c, ok := b.(*s3.Bucket); ok {
		c.Patient(time.Minute, renameMost)
	}
	if l.Moved == "" {
		if it.Entries[0].Size > s3.CopyMax {
			return fmt.Errorf("the store renames no file over %s: to end the link now, delete %s in the bucket", inboxd.Size(s3.CopyMax), l.Key)
		}
		var r [4]byte
		_, _ = rand.Read(r[:])
		l.Moved = path.Dir(l.Key) + " moved-" + hex.EncodeToString(r[:])
		if err := s.write(id, ".signed", l); err != nil {
			return err
		}
	}
	to := l.Moved + "/" + name
	if p.l.Key(name) != to { // the item is not at the copy yet
		if err := b.Copy(ctx, l.Key, it.Stored[0].Tag, to); err != nil {
			return p.unsigned(name, err)
		}
		n, tag, err := b.Stat(ctx, to)
		if err != nil {
			return p.unsigned(name, err)
		}
		if n != it.Entries[0].Size {
			return errors.New("the copy in the bucket is not whole: nothing was deleted")
		}
		was := it.Dir
		it.Dir, it.Stored[0].Tag = p.at(l.Moved).String(), tag
		if err := s.chosenMoved(id, was, it); err != nil { // first: the item says that this is done
			return err
		}
		if err := s.write(id, ".json", it); err != nil {
			return err
		}
	}
	if err := list.moved(id, shownDir(it.Dir)); err != nil {
		return err
	}
	if err := b.Delete(ctx, l.Key); err != nil {
		return p.unsigned(name, err)
	}
	switch err := b.Try(ctx, l.URL, "", name); {
	case err == nil:
		return errors.New("the store still gives the file to whoever has the link")
	case !errors.Is(err, s3.ErrSignedRefused):
		return fmt.Errorf("the file has another name now, and whether the link still works is not known: %w", p.unsigned(name, err))
	}
	l.Ended = true
	return s.write(id, ".signed", l)
}

// moved notes in the list that item id is in another folder.
func (l *inboxLog) moved(id int, folder string) error {
	return l.change(func(es []inboxEntry) error {
		for i := range es {
			if es[i].ID == id {
				es[i].Folder = folder
			}
		}
		return l.write(es)
	})
}

// signedCount is how many links straight from a bucket are live.
func (s items) signedCount(now time.Time) (n int) {
	es, _ := os.ReadDir(s.dir)
	for _, e := range es {
		var id int
		if _, err := fmt.Sscanf(e.Name(), "%d.signed", &id); err != nil || e.Name() != fmt.Sprintf("%d.signed", id) {
			continue
		}
		if _, state := s.signed(id, now); state == linkLive {
			n++
		}
	}
	return n
}
