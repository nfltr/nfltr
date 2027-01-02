// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package phonebuffer

// An item's sealed bytes are the payload of an age file (age-encryption.org/v1,
// "Payload"): a 16-byte nonce, then the contents in parts of 64 KiB, each
// ChaCha20-Poly1305 under HKDF-SHA-256 of the item's key and that nonce, with
// the part's number and whether it is the last in its nonce (STREAM: Hoang,
// Reyhanitabar, Rogaway and Vizár, 2015).
//
// The contents are the length of the list (4 bytes, big endian), the list (one
// JSON text: each file's name, size and time, and the folders), the files one
// after the other, and zeros up to a Padmé length (Nikitin et al., PURBs, 2019).

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/bits"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nfltr/blake3"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// NonceSize is the size of the nonce that the sealed bytes start with.
	NonceSize = 16

	partSize    = 64 << 10 // of contents
	sealedPart  = partSize + chacha20poly1305.Overhead
	maxList     = 16 << 20 // bytes: some 300,000 files
	maxContents = 1 << 60
	maxName     = 255  // bytes of one part of a path: what a file system takes
	maxPath     = 4096 // bytes of a whole path
	maxDepth    = 100  // parts of a path
	// maxTime is the last second that an ordinary send can say (send/xfer
	// Entry.MTime, in nanoseconds): in 2262, and as far before 1970.
	maxTime = math.MaxInt64 / 1_000_000_000
)

var (
	// ErrPart is a part of the sealed bytes that is changed, or is not the one
	// that belongs there: cut, swapped, repeated, or another item's.
	ErrPart = errors.New("phonebuffer: a part of the item is changed, missing or not in its place")
	// ErrContents is an item whose parts are whole and whose list is not one,
	// or does not say what is there: a file that ends early, or more bytes.
	ErrContents = errors.New("phonebuffer: the files in the item are not what its list says")
	// ErrName is a name that leaves the item's own folder, is longer or deeper
	// than the bounds, or cannot be shown.
	ErrName = errors.New("phonebuffer: a file's name leads out of the item, is too long, or is no name")
	// ErrChanged is a file that is not what it was when it was first sealed.
	ErrChanged = errors.New("phonebuffer: a file changed since it was sealed: send it as a new item")
)

// File is one file or folder of an item, as an ordinary send offers it
// (send/xfer Entry). Its name is a path inside the item, with "/". Names are
// compared byte for byte: two that differ in case or Unicode form are two
// files. Whoever writes them asks filepath.IsLocal too, for the names of its
// own system, makes the folders that a name goes through, and replaces no
// file: on some disks two such names are one.
type File struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	// Dir is a folder, which has no size and no time. A sender lists each one,
	// so an empty one arrives.
	Dir bool `json:"dir,omitempty"`
	// Time is when the file was last changed, in Unix seconds; 0: not known.
	Time int64 `json:"mtime,omitempty"`
}

// named reports whether name is a path that stays inside the item.
func named(name string) bool {
	if len(name) > maxPath {
		return false
	}
	if strings.Count(name, "/") >= maxDepth {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if part == "" || part == "." || part == ".." || len(part) > maxName {
			return false
		}
	}
	return utf8.ValidString(name) && !strings.Contains(name, `\`) && !strings.ContainsFunc(name, unicode.IsControl)
}

// list is the contents' start for files, its length first, and the length of
// the whole contents.
func list(files []File) (b []byte, contents int64, err error) {
	dir := map[string]bool{} // each name, and whether it is a folder
	for _, f := range files {
		if !named(f.Name) {
			return nil, 0, ErrName
		}
		if _, twice := dir[f.Name]; twice || f.Size < 0 || f.Size > maxContents-contents {
			return nil, 0, ErrContents
		}
		if f.Dir && (f.Size != 0 || f.Time != 0) {
			return nil, 0, ErrContents
		}
		if f.Time < -maxTime || f.Time > maxTime {
			return nil, 0, ErrContents
		}
		dir[f.Name] = f.Dir
		contents += f.Size
	}
	for _, f := range files {
		for i, c := range f.Name {
			if c != '/' {
				continue
			}
			if folder, listed := dir[f.Name[:i]]; listed && !folder {
				return nil, 0, ErrContents // a file that is another's folder
			}
		}
	}
	j, err := json.Marshal(struct {
		V     int    `json:"v"`
		Files []File `json:"files"`
	}{version, files})
	if err != nil || len(files) == 0 || len(j) > maxList {
		return nil, 0, ErrContents
	}
	b = append(binary.BigEndian.AppendUint32(nil, uint32(len(j))), j...) // #nosec G115 -- at most maxList
	return b, padme(contents + int64(len(b))), nil
}

// padme is n rounded up so that it shows only its highest bits: by 12 % at
// most, by 3 % from 64 KiB on. n is 4 or more.
func padme(n int64) int64 {
	e := bits.Len64(uint64(n)) - 1 // #nosec G115 -- n > 0
	mask := int64(1)<<(e-bits.Len(uint(e))) - 1
	return (n + mask) &^ mask
}

// stream is age's: contents bytes in parts.
type stream struct {
	aead     cipher.AEAD
	contents int64
}

func newStream(key []byte, nonce [NonceSize]byte, contents int64) (stream, error) {
	k, err := hkdf.Key(sha256.New, key, nonce[:], "payload", chacha20poly1305.KeySize)
	if err != nil {
		return stream{}, err
	}
	a, err := chacha20poly1305.New(k)
	return stream{a, contents}, err
}

func (s stream) parts() int64 { return (s.contents + partSize - 1) / partSize }

// size is the sealed bytes'.
func (s stream) size() int64 { return NonceSize + s.contents + s.parts()*chacha20poly1305.Overhead }

func (s stream) nonce(part int64) []byte {
	var b [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(b[3:], uint64(part)) // #nosec G115 -- not negative
	if part == s.parts()-1 {
		b[11] = 1
	}
	return b[:]
}

// span is where part is in bytes whose whole parts are each long, and which
// end at end.
func span(part, each, end int64) (off, n int64) { return part * each, min(each, end-part*each) }

// readAt fills b from off on out of size bytes that come in parts of each.
func readAt(b []byte, off, size, each int64, part func(int64) ([]byte, error)) (n int, err error) {
	for n < len(b) && off < size {
		p, err := part(off / each)
		if err != nil {
			return n, err
		}
		c := copy(b[n:], p[off%each:])
		n, off = n+c, off+int64(c)
	}
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

// Sealed is an item's sealed bytes at its sender, made as they are read from
// the files: Size bytes, whose BLAKE3 is Hash. The sender keeps Key and Nonce
// beside the envelope until the item ends (Reseal).
type Sealed struct {
	Key   [KeySize]byte
	Nonce [NonceSize]byte
	Size  int64
	Hash  [32]byte

	stream
	list  []byte
	files []File
	from  []io.ReaderAt
	tags  []byte // each part's, from when it was first sealed
}

// Seal seals files, whose bytes are from's (nil for a folder), under a fresh key. It reads them
// once, for the hash that the envelope needs (NewItem).
func Seal(files []File, from []io.ReaderAt) (*Sealed, error) {
	var key [KeySize]byte
	var nonce [NonceSize]byte
	_, _ = rand.Read(key[:]) // never fails
	_, _ = rand.Read(nonce[:])
	return seal(key, nonce, files, from)
}

// Reseal is Seal's result again after a restart, for the item of envelope, so
// that a deposit goes on where it was cut. A file that changed since is
// ErrChanged: other bytes under one key and nonce would show both.
func Reseal(envelope []byte, key [KeySize]byte, nonce [NonceSize]byte, files []File, from []io.ReaderAt) (*Sealed, error) {
	i, _, err := OpenItem(envelope)
	if err != nil {
		return nil, err
	}
	s, err := seal(key, nonce, files, from)
	if err != nil {
		return nil, err
	}
	if s.Size != i.Size || !bytes.Equal(s.Hash[:], i.Hash) {
		return nil, ErrChanged
	}
	return s, nil
}

func seal(key [KeySize]byte, nonce [NonceSize]byte, files []File, from []io.ReaderAt) (*Sealed, error) {
	if len(files) != len(from) {
		return nil, ErrContents
	}
	b, contents, err := list(files)
	if err != nil {
		return nil, err
	}
	s := &Sealed{Key: key, Nonce: nonce, list: b, files: slices.Clone(files), from: slices.Clone(from)}
	if s.stream, err = newStream(key[:], nonce, contents); err != nil {
		return nil, err
	}
	s.Size = s.size()
	h := blake3.New(len(s.Hash), nil)
	_, _ = h.Write(nonce[:])
	for n := range s.parts() {
		p, err := s.part(n)
		if err != nil {
			return nil, err
		}
		_, _ = h.Write(p)
	}
	h.Sum(s.Hash[:0])
	return s, nil
}

// ReadAt reads the sealed bytes, from any offset: a cut deposit goes on at the
// first byte that the computer has not. Whole parts are read fastest. No byte
// of a file that changed since Seal comes out: ErrChanged.
func (s *Sealed) ReadAt(b []byte, off int64) (n int, err error) {
	if off < 0 {
		return 0, errors.New("phonebuffer: a negative offset")
	}
	if off < NonceSize {
		n = copy(b, s.Nonce[off:])
		off += int64(n)
		if n == len(b) {
			return n, nil
		}
	}
	m, err := readAt(b[n:], off-NonceSize, s.Size-NonceSize, sealedPart, s.part)
	return n + m, err
}

// part is a sealed part.
func (s *Sealed) part(n int64) ([]byte, error) {
	off, size := span(n, partSize, s.contents)
	p := make([]byte, size, size+chacha20poly1305.Overhead)
	if err := s.plain(p, off); err != nil {
		return nil, err
	}
	p = s.aead.Seal(p[:0], s.nonce(n), p, nil)
	tag, at := p[size:], n*chacha20poly1305.Overhead
	if at == int64(len(s.tags)) { // the first time
		s.tags = append(s.tags, tag...)
	} else if !bytes.Equal(s.tags[at:at+chacha20poly1305.Overhead], tag) {
		return nil, ErrChanged // a second text under one key and nonce
	}
	return p, nil
}

// plain fills p, which is zero, with the contents from off on.
func (s *Sealed) plain(p []byte, off int64) error {
	start := int64(0)
	put := func(from io.ReaderAt, size int64) error {
		lo, hi := max(off, start), min(off+int64(len(p)), start+size)
		if lo < hi {
			n, err := from.ReadAt(p[lo-off:hi-off], lo-start)
			switch {
			case int64(n) == hi-lo:
			case err == nil || errors.Is(err, io.EOF): // shorter than it was
				return ErrChanged
			default:
				return err
			}
		}
		start += size
		return nil
	}
	if err := put(bytes.NewReader(s.list), int64(len(s.list))); err != nil {
		return err
	}
	for i, f := range s.files {
		if err := put(s.from[i], f.Size); err != nil {
			return err
		}
	}
	return nil
}

// Contents is an item's files for whoever has its key. No byte of a part is
// given out before the whole part was checked.
type Contents struct {
	Files []File

	stream
	sealed io.ReaderAt
	head   [NonceSize]byte
	start  []int64 // where each file is in the contents, and then where they end
}

// OpenContents opens an item of size sealed bytes (Item.Size) under its key.
// They need not all be there yet, so a cut fetch keeps what it has and goes on
// at any byte: what sealed lacks is io.ErrUnexpectedEOF, here for the list and
// later for the files.
func OpenContents(key [KeySize]byte, sealed io.ReaderAt, size int64) (*Contents, error) {
	c := &Contents{sealed: sealed}
	body := size - NonceSize
	parts := (body + sealedPart - 1) / sealedPart
	if contents := body - parts*chacha20poly1305.Overhead; contents <= (parts-1)*partSize || parts < 1 { // the last part has a byte
		return nil, ErrPart
	} else if err := readFull(sealed, c.head[:], 0); err != nil {
		return nil, err
	} else if c.stream, err = newStream(key[:], c.head, contents); err != nil {
		return nil, err
	}
	first, err := c.part(0)
	if err != nil {
		return nil, err
	}
	if len(first) < 4 {
		return nil, ErrContents
	}
	n := int64(binary.BigEndian.Uint32(first))
	if n > maxList || n > c.contents-4 {
		return nil, ErrContents
	}
	b := make([]byte, 4+n)
	if _, err := (plain{c}).ReadAt(b, 0); err != nil {
		return nil, err
	}
	var l struct{ Files []File }
	if json.Unmarshal(b[4:], &l) != nil {
		return nil, ErrContents
	}
	own, contents, err := list(l.Files)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(own, b) || contents != c.contents {
		return nil, ErrContents
	}
	c.Files, c.start = l.Files, []int64{int64(len(b))}
	for i, f := range c.Files {
		c.start = append(c.start, c.start[i]+f.Size)
	}
	return c, nil
}

// File reads file i; a folder has no bytes.
func (c *Contents) File(i int) *io.SectionReader {
	return io.NewSectionReader(plain{c}, c.start[i], c.Files[i].Size)
}

// Check opens every part of the item and returns the BLAKE3 of its sealed
// bytes, for SignReceipt.
func (c *Contents) Check() (hash [32]byte, err error) {
	h := blake3.New(len(hash), nil)
	_, _ = h.Write(c.head[:])
	end := c.start[len(c.Files)]
	for n := range c.parts() {
		b, err := c.sealedPart(n)
		if err != nil {
			return hash, err
		}
		_, _ = h.Write(b)
		p, err := c.open(n, b)
		if err != nil {
			return hash, err
		}
		if pad := end - n*partSize; pad < int64(len(p)) && len(bytes.Trim(p[max(pad, 0):], "\x00")) != 0 {
			return hash, ErrContents
		}
	}
	h.Sum(hash[:0])
	return hash, nil
}

func (c *Contents) sealedPart(n int64) ([]byte, error) {
	off, size := span(n, sealedPart, c.size()-NonceSize)
	b := make([]byte, size)
	return b, readFull(c.sealed, b, NonceSize+off)
}

func (c *Contents) open(n int64, b []byte) ([]byte, error) {
	p, err := c.aead.Open(b[:0], c.nonce(n), b, nil)
	if err != nil {
		return nil, ErrPart
	}
	return p, nil
}

func (c *Contents) part(n int64) ([]byte, error) {
	b, err := c.sealedPart(n)
	if err != nil {
		return nil, err
	}
	return c.open(n, b)
}

// plain reads the contents.
type plain struct{ c *Contents }

func (p plain) ReadAt(b []byte, off int64) (int, error) {
	return readAt(b, off, p.c.contents, partSize, p.c.part)
}

func readFull(r io.ReaderAt, b []byte, off int64) error {
	n, err := r.ReadAt(b, off)
	switch {
	case n == len(b):
		return nil
	case err == nil || errors.Is(err, io.EOF):
		return io.ErrUnexpectedEOF
	}
	return err
}
