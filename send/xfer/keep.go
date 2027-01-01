// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"bytes"
	"os"

	"github.com/nfltr/nfltr/send/xfer/verified"
)

// keeper is where a receive keeps an offer's files until all of them are
// whole, and how they get into place: the stage's directory and renames (the
// receiver's own methods), or object storage (objects, Receiving.Objects).
type keeper interface {
	// parts are the files it holds a part of, each with the runs of its
	// chunks that verify.
	parts() ([]Part, error)
	// open opens entry i to write chunks into; kept: the sender keeps what
	// parts said of it, else it starts empty.
	open(i int, kept bool) (chunkFile, error)
	// check checks entry i, all of whose chunks were written, as far as they
	// were not verified on arrival.
	check(i int) error
	// room is the free bytes that need more bytes of the offer take, when
	// they are not there (free: what is).
	room(need int64) (takes, free int64, full bool)
	// commit puts the files in place.
	commit() error
	// halt ends every wait of the sessions' writes: the receive is over.
	halt()
	// shut ends the receive's hold of what it keeps.
	shut()
	// noted runs after Receiving.Committed.
	noted()
}

// chunkFile is an entry's file as one session writes it.
type chunkFile interface {
	// tree takes the bytes of the entry's tree at at, as the session reads
	// them, in order.
	tree(p []byte, at int) error
	// checker checks a chunk against the entry's root, by the tree read so
	// far; it may run beside every other method.
	checker() func(p []byte, off int64) bool
	// write writes the verified chunk p at off.
	write(p []byte, off int64) error
	// end is the entry's end in the session: what it wrote is on stable
	// storage.
	end() error
	close() error
}

// diskFile is a chunkFile in the stage's directory.
type diskFile struct {
	r     *receiver
	i     int
	f     *os.File
	dio   direct        // f's direct writes
	tr    verified.Tree // its tree
	own   bool          // tr.Outboard is this session's, filled by its tree frames
	wrote bool          // f written by this session
}

// open is openFile's, with its tree.
func (r *receiver) open(i int, kept bool) (chunkFile, error) {
	f, err := r.openFile(i, kept)
	if err != nil {
		return nil, err
	}
	e := r.m.Entries[i]
	d := &diskFile{r: r, i: i, f: f}
	if e.Size >= maxData { // a whole chunk to write
		d.dio = openDirect(r.sr, e.Path)
	}
	d.tr = verified.Tree{Root: root(e), Size: e.Size, Outboard: r.tree(i)}
	d.own = d.tr.Outboard == nil // grown as the tree frames come, never to the size a sender claims: a chunk verifies once its prefix did (treeNeed)
	return d, nil
}

// The receive keeps one tree per file, the first session's to read it
// whole; the others' tree frames are only counted.
// ponytail: every session is sent every tree (1/4096 of the bytes each); a
// want naming the trees held ends that.
func (d *diskFile) tree(p []byte, at int) (err error) {
	if d.own {
		d.tr.Outboard = append(d.tr.Outboard, p...)
	}
	if got := at + len(p); got == verified.OutboardSize(d.tr.Size) {
		d.tr.Outboard, err = d.r.keepTree(d.i, d.tr.Outboard)
	} else if d.own { // on disk as it comes (growTree): a run cut or killed mid-file resumes
		d.r.growTree(d.i, d.tr.Outboard[at:got], at)
	}
	return err
}

func (d *diskFile) checker() func(p []byte, off int64) bool {
	t := d.tr // later tree frames grow d's
	if len(t.Outboard) < verified.OutboardSize(t.Size) {
		return func(p []byte, off int64) bool { return t.ChunkFrom(bytes.NewReader(t.Outboard), p, off) }
	}
	return t.Chunk
}

func (d *diskFile) write(p []byte, off int64) error {
	if err := d.r.writeChunk(d.i, d.f, &d.dio, p, off); err != nil {
		return err
	}
	if err := d.r.wroteChunk(d.i, off/maxData, d.f); err != nil {
		return err
	}
	if afterWrite != nil {
		afterWrite(d.f, off)
	}
	d.wrote = true
	return nil
}

func (d *diskFile) end() error {
	if !d.wrote {
		return nil
	}
	n := d.r.writes(d.i)
	if d.r.slowSync != nil {
		d.r.slowSync()
	}
	err := fileSync(d.f)
	if err == nil { // on stable storage before the commit begins (syncStage)
		d.r.endSynced(d.i, n)
	}
	return err
}

func (d *diskFile) close() error {
	d.dio.close()
	return d.f.Close()
}

// check verifies entry i from the disk unless this receive verified every
// chunk of it on arrival. A file received whole is not read back: about 1
// CPU s per GiB (nfltr docs/performance-ledger.md; guard
// TestFreshFileIsTrustedAndATouchAfterItRefuses).
func (r *receiver) check(i int) error {
	if r.trusted(i) {
		return nil
	}
	e := r.m.Entries[i]
	return r.verify(i, verified.Tree{Root: root(e), Size: e.Size, Outboard: r.tree(i)})
}

func (r *receiver) room(need int64) (takes, free int64, full bool) {
	free, ok := diskFree(r.root.Name())
	return need, free, ok && free < need
}

func (r *receiver) halt()  {}
func (r *receiver) shut()  { r.close() }
func (r *receiver) noted() {}
