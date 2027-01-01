// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The manifest on the wire (docs/manifest.md). One that fits one control
// frame is one manifest frame. A larger one is a head (a manifest frame
// with no entries, More set), the
// receiver's go, then entries frames, each up to frameBudget, the last
// without More. The offer's digest is the SHA-256 of the frames' payloads
// in order.

// entryList is a frame's entries, read one at a time and at most max of
// them (errEntries): two bytes of a frame can be an entry of 72 in memory,
// so a limit checked once the frame is held is none
// (TestOfferOverTheEntryLimitIsNotHeld).
type entryList struct {
	es  []Entry
	max int
}

// errEntries is an offer of more entries than its reader takes.
var errEntries = errors.New("too many entries")

func (l *entryList) UnmarshalJSON(b []byte) error {
	l.es = nil
	return eachOf(b, func(d *json.Decoder) error {
		if len(l.es) == l.max {
			return errEntries
		}
		var e Entry
		if err := d.Decode(&e); err != nil {
			return err
		}
		l.es = append(l.es, e)
		return nil
	})
}

// eachOf runs f at each element of the JSON list b, for f to decode.
func eachOf(b []byte, f func(*json.Decoder) error) error {
	d := json.NewDecoder(bytes.NewReader(b))
	switch t, err := d.Token(); {
	case err != nil:
		return err
	case t == nil: // null: none
		return nil
	case t != json.Delim('['):
		return errors.New("the entries are not a list")
	}
	for d.More() {
		if err := f(d); err != nil {
			return err
		}
	}
	return nil // json checked b whole before it called
}

// readHead and readEntries are head and entries as a receiver reads them.
type (
	readHead struct {
		Version int       `json:"version"`
		From    string    `json:"from"`
		Once    bool      `json:"once"`
		Entries entryList `json:"entries"`
		More    bool      `json:"more"`
	}
	readEntries struct {
		Entries entryList `json:"entries"`
		More    bool      `json:"more"`
	}
)

// head is a manifest frame with no entries: More, they follow.
type head struct {
	Version int     `json:"version"`
	From    string  `json:"from,omitempty"`
	Once    bool    `json:"once,omitempty"`
	Entries []Entry `json:"entries"`
	More    bool    `json:"more,omitempty"`
}

// entries is an entries frame.
type entries struct {
	Entries []Entry `json:"entries"`
	More    bool    `json:"more,omitempty"`
}

// writeManifest writes s's manifest; more: in further frames, sent on the
// receiver's go (writeEntries).
func (s *Source) writeManifest(c *conn) (more bool, err error) {
	if _, n := s.batch(0); n == len(s.Manifest.Entries) {
		b, err := json.Marshal(s.Manifest)
		if err != nil {
			return false, err
		}
		if len(b) <= frameBudget {
			return false, c.write(frameManifest, b)
		}
	}
	return true, c.writeJSON(frameManifest, head{Version: s.Manifest.Version, From: s.Manifest.From, Once: s.Manifest.Once, More: true})
}

// Sum is the SHA-256 (hex) of s's manifest as a receiver reads it: the
// name of its stage, and what binds a transport's keys to this offer (an
// anonymous share's stripes, Receiving.Sum).
func (s *Source) Sum() (string, error) {
	var b bytes.Buffer
	w := newConn(&b)
	more, err := s.writeManifest(w)
	if err == nil && more {
		err = s.writeEntries(w)
	}
	if err == nil {
		err = w.flush()
	}
	if err != nil {
		return "", err
	}
	_, sum, err := manifest(&conn{r: &b, w: bufio.NewWriter(io.Discard)}, math.MaxInt64)
	return sum, err
}

// writeEntries writes the manifest's entries frames.
func (s *Source) writeEntries(c *conn) error {
	for at := 0; ; {
		f, next := s.batch(at)
		if err := c.write(frameEntries, f); err != nil {
			return err
		}
		if at = next; at == len(s.Manifest.Entries) {
			return nil
		}
	}
}

// batch is the entries frame of the entries from at on that fits
// frameBudget (at least one), and the index after its last.
func (s *Source) batch(at int) ([]byte, int) {
	var b bytes.Buffer
	b.WriteString(`{"entries":[`)
	es := s.Manifest.Entries
	i := at
	for ; i < len(es); i++ {
		e, _ := json.Marshal(es[i]) // an Entry always marshals
		if i > at && b.Len()+len(e)+len(`,],"more":true}`) > frameBudget {
			break
		}
		if i > at {
			b.WriteByte(',')
		}
		b.Write(e)
	}
	if i < len(es) {
		b.WriteString(`],"more":true}`)
	} else {
		b.WriteString(`]}`)
	}
	return b.Bytes(), i
}

const (
	dropMost  = 4
	frameCost = 64
)

// manifest reads a session's offer: its frames, as sent, and their
// digest, or the sender's refusal (ErrRefused). A sender of another
// version is refused, told. A head is answered with the go. An offer
// whose frames are more than limit bytes is refused, told, once the
// sender has sent them: they are read and dropped, not held. One that goes on
// past dropMost limits is refused there. A frame counts frameCost more than
// its bytes: one that names nothing is held too
// (TestOfferWithoutEndIsRefused).
func manifest(c *conn, limit int64) (frames [][]byte, sum string, err error) {
	t, raw, err := c.read(nil)
	if err != nil {
		return nil, "", noEOF(err)
	}
	if t == frameAnswer { // the sender refused the session (Refuse)
		var a Answer
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, "", fmt.Errorf("%w: answer: %v", ErrProtocol, err)
		}
		return nil, "", refused{a}
	}
	if t != frameManifest {
		return nil, "", fmt.Errorf("%w: frame %q, want the manifest", ErrProtocol, t)
	}
	var h struct {
		Version int  `json:"version"`
		More    bool `json:"more"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, "", fmt.Errorf("%w: manifest: %v", ErrProtocol, err)
	}
	if h.Version != Version {
		msg := fmt.Sprintf("the sender speaks protocol version %d, this receiver %d: update the older end (nfltr update)", h.Version, Version)
		_ = c.writeJSON(frameAnswer, Answer{Message: msg})
		_ = c.flush()
		return nil, "", refused{Answer{Message: msg}}
	}
	d := sha256.New()
	d.Write(raw)
	frames = [][]byte{raw}
	n := int64(len(raw))
	if h.More && n <= limit {
		if err := c.write(frameGo, nil); err != nil {
			return nil, "", err
		}
		if err := c.flush(); err != nil {
			return nil, "", err
		}
	}
	for more := h.More && n <= limit; more; {
		t, p, err := c.read(nil)
		if err != nil {
			return nil, "", noEOF(err)
		}
		var es struct {
			More bool `json:"more"`
		}
		if t != frameEntries || json.Unmarshal(p, &es) != nil {
			return nil, "", fmt.Errorf("%w: frame %q, want the manifest's entries", ErrProtocol, t)
		}
		more = es.More
		if n += int64(len(p)) + frameCost; n > limit {
			if frames = nil; n > dropMost*limit {
				break
			}
			continue
		}
		d.Write(p)
		frames = append(frames, p)
	}
	if n > limit {
		msg := fmt.Sprintf("the offer's manifest is more than this receiver takes (%d bytes)", limit)
		_ = c.writeJSON(frameAnswer, Answer{Message: msg})
		_ = c.flush()
		return nil, "", refused{Answer{Message: msg}}
	}
	return frames, hex.EncodeToString(d.Sum(nil)), nil
}

// nameSent refuses a name the manifest cannot carry. The manifest is JSON,
// so its names are UTF-8 (RFC 8259 section 8.1); Go's encoder writes
// U+FFFD for any other byte, and the file would arrive under a name it
// never had, two such names perhaps under one. And it refuses what a transfer
// into a sent folder left there, which no receiver takes (checkManifest).
func nameSent(name string) error {
	if slices.ContainsFunc(strings.Split(name, "/"), ours) {
		return fmt.Errorf("%q is what a transfer that was cut left there, and is never sent: receive that transfer again to finish it, or delete it, then send again", name)
	}
	if utf8.ValidString(name) {
		return nil
	}
	return fmt.Errorf("%q: this name is not UTF-8, so it cannot be sent as it is: rename it, then send again", name)
}

// namesReceived refuses an offer whose frames, as sent, hold a name that
// is not the one m says: a decoder writes U+FFFD too, for bytes that are
// not UTF-8, for half a surrogate pair and for the escape \ufffd, with
// which an encoder marks what it could not write. A name that has the
// character itself is sent as its three bytes. This side's own sender
// refused such a name (nameSent): this is for any other.
func namesReceived(m Manifest, frames [][]byte) error {
	const bad = string(utf8.RuneError)
	sent, valid := 0, true
	for _, f := range frames {
		sent += bytes.Count(f, []byte(bad))
		valid = valid && utf8.Valid(f)
	}
	read, name := 0, ""
	for _, e := range m.Entries {
		if n := strings.Count(e.Path, bad); n > 0 {
			read, name = read+n, e.Path
		}
	}
	if read == 0 || valid && read <= sent {
		return nil
	}
	return fmt.Errorf("%q: this file has another name at the sender, one that is not UTF-8 and cannot be sent: ask the sender to rename it and send again", name)
}

// Readable is a machine's name for itself as a person is shown it: one line of at most
// MaxFrom bytes with nothing in it that a terminal or a page would obey.
func Readable(from string) string {
	from = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, from)
	for len(from) > MaxFrom {
		_, n := utf8.DecodeLastRuneInString(from)
		from = from[:len(from)-n]
	}
	return strings.TrimSpace(from)
}

// Look reads the offer of a session and asks for nothing, so the sender
// counts nothing: rw is the caller's to close. sum is the manifest's SHA-256
// (Receiving.Sum). An offer that this end could not take (a name that leaves
// the directory, more than maxEntries) is an error, as a receive's would be.
func Look(rw io.ReadWriter) (m Manifest, sum string, err error) {
	frames, sum, err := manifest(newConn(rw), maxManifest)
	if err != nil {
		return m, "", err
	}
	if m, err = parseOffer(frames, maxEntries); err != nil {
		return m, "", err
	}
	if err = namesHere(runtime.GOOS, m.Entries); err != nil {
		return m, "", err
	}
	if _, err = checkManifest(m); err != nil {
		return m, "", err
	}
	return m, sum, namesReceived(m, frames)
}

// parseOffer is the manifest of an offer's frames, of at most limit
// entries (errEntries).
func parseOffer(frames [][]byte, limit int) (m Manifest, err error) {
	h := readHead{Entries: entryList{max: limit}}
	if err := json.Unmarshal(frames[0], &h); err != nil {
		return m, fmt.Errorf("%w: manifest: %w", ErrProtocol, err)
	}
	m.Version, m.From, m.Once, m.Entries = h.Version, Readable(h.From), h.Once, h.Entries.es
	if !h.More {
		return m, nil
	}
	m.Entries = nil
	for i, f := range frames[1:] {
		es := readEntries{Entries: entryList{max: limit - len(m.Entries)}}
		if err := json.Unmarshal(f, &es); errors.Is(err, errEntries) {
			return m, err
		} else if err != nil || es.More != (i < len(frames)-2) {
			return m, fmt.Errorf("%w: the manifest's entries frame %d", ErrProtocol, i+1)
		}
		m.Entries = append(m.Entries, es.Entries.es...)
	}
	return m, nil
}
