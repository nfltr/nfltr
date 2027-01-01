// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package xfer is nfltr-send's transfer protocol inside one end-to-end
// encrypted session (any io.ReadWriter: the session's TLS orders and
// authenticates every byte). The receiver pulls; the sender answers:
//
//  1. sender: manifest (the entries: paths, sizes, modes, mtimes, and each
//     file's BLAKE3 root, taken when it was offered);
//  2. receiver: want (the protocol version both speak, Version; per file it holds a part of: the runs of the
//     part's chunks that verify against the root);
//  3. sender, per file in manifest order: start (whether it keeps the
//     want's runs), tree (the file's Bao outboard, package verified),
//     data (one chunk per frame: every chunk outside the kept runs, in
//     order), end; then done;
//  4. receiver: answer. It verifies each chunk on arrival against the
//     manifest's root and writes only one that verifies (a chunk that does
//     not ends the session, ErrUnverified, the verified part kept); it
//     commits (renames into place) only after every file's BLAKE3 over
//     what is on its disk is the manifest's root, so a cut session leaves
//     nothing in place, only the verified parts it resumes from.
//
// The resume rules are spec/Resume.tla's (Open, Send, Bad, Finish): a
// session sends again only the chunks missing or not verifying; the
// mutants there are the failures they prevent.
//
// What a session must give xfer (authentication, an authenticated close,
// one peer for every stripe): docs/decisions/xfer-session-2026-12-10.md;
// package xfertest is that session in memory.
package xfer

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/send/xfer/verified"
)

// Version is the protocol version this end speaks, the only one it
// accepts: an end of any other is refused at both ends with an answer
// naming the versions. It is the striped receive (up to K sessions of one
// transfer at once, each want naming the session's set, spec/Stripe.tla,
// and Answer.Part), no limit on the entries (docs/manifest.md: a manifest
// or a want larger than one control frame goes in as many as it takes),
// and each file's tree sent with its data, a chunk after the tree's prefix
// that verifies it (treeNeed), and the receiver's count told while it
// receives (frameHave: the sender's progress is what the receiver holds,
// spec/Delivered.tla).
const Version = 8

// Frame types.
const (
	frameManifest = 'M'
	frameWant     = 'W'
	frameStart    = 'F'
	frameTree     = 'T'
	frameData     = 'D'
	frameEnd      = 'E'
	frameDone     = 'Z'
	frameAnswer   = 'A'
	frameGo       = 'G' // receiver: send the manifest's further frames (version 6)
	frameEntries  = 'N' // sender: one more frame of the manifest's entries (version 6)
	frameHave     = 'H' // receiver: the offer's file bytes it holds verified and written, 8 bytes big-endian (version 8)
)

// Bounds: a data or tree frame's payload (a data frame is one verified
// chunk), a control frame's.
const (
	maxData    = verified.GroupSize
	maxControl = 16 << 20
	maxSize    = 1 << 50 // a file's
)

// What one offer may ask a receiver to hold unless its Receiving says
// otherwise (docs/manifest.md, Limits): about 1 GiB of memory at 1 KiB
// per entry, measured.
const (
	maxEntries  = 1 << 20   // entries
	maxBytes    = 1 << 40   // the files' bytes
	maxManifest = 256 << 20 // the manifest's frames, held in memory
)

// MaxFrom is the most of Manifest.From a receiver takes.
const MaxFrom = 255

// frameBudget is what a sender puts in one manifest frame and a receiver
// in one want frame before it starts the next (a test makes it smaller).
var frameBudget = maxControl

// Entry is one manifest entry: a directory or a regular file, path
// slash-separated and relative.
type Entry struct {
	Path   string `json:"path"`
	Dir    bool   `json:"dir,omitempty"`
	Size   int64  `json:"size,omitempty"`
	Mode   uint32 `json:"mode"`
	MTime  int64  `json:"mtime,omitempty"`  // Unix nanoseconds
	BLAKE3 string `json:"blake3,omitempty"` // a file's root, when it was offered
}

// Manifest is what a sender offers.
type Manifest struct {
	Version int `json:"version"`
	// From is the sender's name for itself, for a person to read: its own
	// word, which nothing proves (nfltr's inbox link: the machine). A receiver
	// from before it skips it. At most MaxFrom bytes are read.
	From string `json:"from,omitempty"`
	// Once: the sender gives the offer to one receiver, the first whose want
	// brings a claim (Receiving.Claim, Serving.Asking; spec InboxLink.tla
	// Admit). A receiver from before it is refused by such a sender.
	Once    bool    `json:"once,omitempty"`
	Entries []Entry `json:"entries"`
}

// Part is a file the receiver holds a verified part of: the runs of its
// chunks that verify, each [first, end) in chunks, in order.
type Part struct {
	Index int        `json:"i"`
	Have  [][2]int64 `json:"have"`
}

type want struct {
	Version int    `json:"version,omitempty"` // the version both speak
	Parts   []Part `json:"parts"`
	// More: another want frame follows with more parts (version 6).
	More bool `json:"more,omitempty"`
	// Held is the file bytes the receiver's stage held verified at the
	// receive's start, for the sender's progress only (a resume's are
	// done).
	Held int64 `json:"held,omitempty"`
	// Claim is Receiving.Claim, of an offer with Once.
	Claim string `json:"claim,omitempty"`
}

type start struct {
	Index int  `json:"i"`
	Kept  bool `json:"kept,omitempty"` // the want's runs are not sent
}

// chunks is the number of chunks of a file of size bytes.
func chunks(size int64) int64 { return (size + maxData - 1) / maxData }

// treeAhead is the chunks whose tree a lazy sender sends at once (one
// small write per 16 MiB of data).
const treeAhead = 64

// treeNeed is the bytes of a size-byte file's outboard that verify chunk
// k: its header and every parent node before the chunk in the tree's
// pre-order, its ancestors among them (bao.VerifyChunk reads no node
// after the chunk's).
func treeNeed(size, k int64) int {
	nodes, pos, n := int64(0), int64(0), size
	for n > maxData {
		nodes++
		mid := int64(1) << (bits.Len64(uint64(n-1)) - 1) // #nosec G115 -- n > 0
		if k*maxData < pos+mid {
			n = mid
		} else {
			nodes += chunks(mid) - 1
			pos, n = pos+mid, n-mid
		}
	}
	return 8 + 64*int(nodes)
}

// need is what is sent of a file of n chunks whose runs have are kept:
// the runs between them, in order. have must be valid (validRuns).
func need(have [][2]int64, n int64) (out [][2]int64) {
	var at int64
	for _, r := range append(have, [2]int64{n, n}) {
		if r[0] > at {
			out = append(out, [2]int64{at, r[0]})
		}
		at = r[1]
	}
	return out
}

// validRuns: runs in order, each non-empty, inside n chunks.
func validRuns(runs [][2]int64, n int64) bool {
	var at int64
	for _, r := range runs {
		if r[0] < at || r[1] <= r[0] || r[1] > n {
			return false
		}
		at = r[1]
	}
	return true
}

type end struct {
	Index int `json:"i"`
}

// Answer is the receiver's last word on a session, or the sender's when
// it ends one (a refusal, a cancel, a changed file). Part: the session's
// set is in and the offer is not yet committed (another session of the
// transfer gets the final answer): a --once sender serves on.
type Answer struct {
	OK      bool   `json:"ok"`
	Part    bool   `json:"part,omitempty"`
	Message string `json:"message,omitempty"`
	Files   int    `json:"files"`
	Bytes   int64  `json:"bytes"`
	// Changed is the sender's: the entry whose file is not the offered one
	// any more (ErrChanged). The offer can never complete.
	Changed string `json:"changed,omitempty"`
	// Link is a receiver's that serves what it received to others and was
	// asked for a link (nfltr's inbox, spec InboxLink.tla): set by
	// Receiving.Committed. A sender that did not ask gets none.
	Link *Link `json:"link,omitempty"`
	// Receipt is an inbox's word to a sender that has nothing but a grant
	// to put files there: set by
	// Receiving.Committed. nil: none.
	Receipt *Receipt `json:"receipt,omitempty"`
	// Refused is why, in one word for programs, beside Message (Refusal.Word).
	// Of a grant into an inbox: revoked, expired, not_paired, too_big, full,
	// busy, relay_spent. Of a link that downloads from one: revoked, expired,
	// used_up, claimed, changed, busy, unread. A word this end does not know is a
	// refusal like any.
	Refused string `json:"refused,omitempty"`
	// Stopped is the receiver's own, never sent: the commit that ended
	// this receive stopped part way, and what is saved of the offer and what
	// is not (Message says it too). nil: none.
	Stopped *StoppedCommitError `json:"-"`
	// Renamed is the receiver's own, never sent: what of a committed offer
	// landed under another name than the offered one.
	Renamed []Renamed `json:"-"`
}

// Link is where a receiver serves what it just received, or why it does not
// (Error). Address and Code are secrets: whoever has one can download.
type Link struct {
	Address   string `json:"address,omitempty"`
	Code      string `json:"code,omitempty"`      // in place of Address: a share's code, for one device
	Expires   int64  `json:"expires,omitempty"`   // Unix seconds
	Downloads int    `json:"downloads,omitempty"` // how many it is good for
	Once      bool   `json:"once,omitempty"`      // for one device: the first that accepts
	Item      int    `json:"item,omitempty"`      // the receiver's number for the transfer
	Error     string `json:"error,omitempty"`
}

// Receipt names what a receiver put in place: ID, its own name for the
// transfer, and Hash, Manifest.Hash of the files as they are on its disk. It
// is its word inside the session, no signature.
type Receipt struct {
	ID   string `json:"id"`
	Hash string `json:"hash"`
}

// Hash is one BLAKE3, in hex, for all of m's files: the file's own when
// there is one file and nothing else, else that of the list b3sum prints of
// them, `<hash>  <path>` a line, by path.
func (m Manifest) Hash() string {
	if len(m.Entries) == 1 && !m.Entries[0].Dir {
		return m.Entries[0].BLAKE3
	}
	files := slices.Clone(m.Entries)
	slices.SortFunc(files, func(a, b Entry) int { return strings.Compare(a.Path, b.Path) })
	var list strings.Builder
	for _, e := range files {
		if e.Dir {
			continue
		}
		p := b3sumName.Replace(e.Path)
		if p != e.Path {
			list.WriteByte('\\')
		}
		fmt.Fprintf(&list, "%s  %s\n", e.BLAKE3, p)
	}
	sum, _ := verified.Sum(strings.NewReader(list.String())) // a reader in memory: no error
	return hex.EncodeToString(sum[:])
}

// b3sumName writes a name as b3sum does; a changed one's line starts with
// a backslash.
var b3sumName = strings.NewReplacer("\\", "\\\\", "\n", "\\n")

// refusal is the answer to a transfer into dir refused with err. The sender
// reads it: files are named by their place in dir, never dir itself.
func refusal(err error, dir string) Answer {
	a := Answer{Message: strings.ReplaceAll(err.Error(), strings.TrimSuffix(dir, string(os.PathSeparator))+string(os.PathSeparator), "")}
	var full *NoSpaceError
	if errors.As(err, &full) {
		a.Message = full.of("the receiving directory")
	}
	_ = errors.As(err, &a.Stopped)
	if r, ok := errors.AsType[*Refusal](err); ok {
		a.Refused = r.Word
	}
	return a
}

// conn frames one session. It reads unbuffered: a data frame's payload is
// read from rw straight into its chunk's buffer, not copied through a
// bufio.Reader first (TestConnReadsPayloadInPlace).
type conn struct {
	r io.Reader
	w *bufio.Writer
	// turn is held by whoever writes frames while a session may be refused
	// meanwhile (exclusive, refuse): the frames of two writers never mix. A
	// channel, no mutex: a write waits for the peer.
	turn    chan struct{}
	refused bool // the refusal went: no frame follows it
}

func newConn(rw io.ReadWriter) *conn {
	return &conn{r: rw, w: bufio.NewWriterSize(rw, 256<<10), turn: make(chan struct{}, 1)}
}

// exclusive runs write, one that sends whole frames and flushes, in its
// turn; errRefusedHere once the session was refused.
func (c *conn) exclusive(write func() error) error {
	c.turn <- struct{}{}
	defer func() { <-c.turn }()
	if c.refused {
		return errRefusedHere
	}
	return write()
}

// errRefusedHere: this end refused the session, whatever else it had to say.
var errRefusedHere = errors.New("this end refused the session")

// refuse writes the refusal a after the frames under way: the last frame.
func (c *conn) refuse(a Answer) error {
	return c.exclusive(func() error {
		c.refused = true
		if err := c.writeJSON(frameAnswer, a); err != nil {
			return err
		}
		return c.flush()
	})
}

func (c *conn) write(t byte, p []byte) error {
	var h [5]byte
	h[0] = t
	binary.BigEndian.PutUint32(h[1:], uint32(len(p))) // #nosec G115 -- callers bound len(p)
	if _, err := c.w.Write(h[:]); err != nil {
		return err
	}
	_, err := c.w.Write(p)
	return err
}

// writeFrame writes a frame whose payload is f[5:], f[:5] its header's
// room: a whole data frame is larger than the write buffer, so an empty
// buffer passes it on in one write.
func (c *conn) writeFrame(t byte, f []byte) error {
	f[0] = t
	binary.BigEndian.PutUint32(f[1:5], uint32(len(f)-5)) // #nosec G115 -- callers bound len(f)
	_, err := c.w.Write(f)
	return err
}

func (c *conn) writeJSON(t byte, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.write(t, b)
}

func (c *conn) flush() error { return c.w.Flush() }

// Refuse answers a session, before the manifest, with a refusal (a sender
// that serves no more sessions now): the receiver's Receive returns
// ErrRefused with message.
func Refuse(w io.Writer, message string) error { return RefuseWith(w, &Refusal{Message: message}) }

// RefuseWith is Refuse with r's word beside its message.
func RefuseWith(w io.Writer, r *Refusal) error {
	b, err := json.Marshal(Answer{Message: r.Message, Refused: r.Word})
	if err != nil {
		return err
	}
	h := [5]byte{frameAnswer}
	binary.BigEndian.PutUint32(h[1:], uint32(len(b))) // #nosec G115 -- a short message
	_, err = w.Write(append(h[:], b...))
	return err
}

// ErrProtocol is a frame the peer should not have sent.
var ErrProtocol = errors.New("nfltr-send: protocol error")

// read reads one frame into buf (grown as needed) and returns its type and
// payload.
func (c *conn) read(buf []byte) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(c.r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	limit := uint32(maxControl)
	if h[0] == frameData || h[0] == frameTree {
		limit = maxData
	}
	if n > limit {
		return 0, nil, fmt.Errorf("%w: frame %q of %d bytes", ErrProtocol, h[0], n)
	}
	if cap(buf) < int(n) {
		buf = make([]byte, n)
	}
	buf = buf[:n]
	if _, err := io.ReadFull(c.r, buf); err != nil {
		return 0, nil, noEOF(err)
	}
	return h[0], buf, nil
}

// readJSON reads one frame of type t into v.
func (c *conn) readJSON(t byte, v any) error {
	got, p, err := c.read(nil)
	if err != nil {
		return noEOF(err)
	}
	if got != t {
		return fmt.Errorf("%w: frame %q, want %q", ErrProtocol, got, t)
	}
	return json.Unmarshal(p, v)
}

// noEOF: a session that ends inside the protocol was cut.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
