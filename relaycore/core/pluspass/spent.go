// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
)

// The holder lease (spec/PlusPass.tla): the issuer holds a
// spent pass's share for its holder relay (and the one peer it names) for
// IssuerLease after each spend or renewal it serves; the relay carries the
// share for RelayLease after it sent the call the issuer answered ok, and
// renews every RenewEvery. RelayLease + Skew < IssuerLease, so the
// issuer's lease ends only after the relay stopped carrying (Expire), with
// Skew the drift allowed between the two clocks over a lease.
const (
	IssuerLease = 90 * time.Second
	RelayLease  = 60 * time.Second
	RenewEvery  = 20 * time.Second
	RenewRetry  = 5 * time.Second // after a renewal the issuer did not answer
	Skew        = 10 * time.Second
)

// Reserve is the bytes a relay books ahead of those it carries under a pass
// (spec/PlusPass.tla Book): a spend books the first, a renewal more. A relay
// that dies, or whose end is lost, leaves its booking counted as carried.
const Reserve = 1 << 30

// Tries is what bounds a pass whose holder never says that its transfer
// finished: relays carry at most Tries times its tier's cap under it, all
// its shares together (spec/PlusPass.tla Bound).
const Tries = 2

// Bound is the most relays carry under one pass of k.
func (k Key) Bound() int64 { return Tries * k.Cap }

// A record's states: held (under its lease), released (its holder ended
// it unfinished: another relay may take it over) and ended (finished: spent
// for good).
const (
	held     = 'h'
	released = 'r'
	ended    = 'e'
)

// Spent is the issuer's one set of spent passes, per key, each with the
// share it was spent for and when: in memory, and appended to a file
// (when it has one) and fsynced before it is applied and answered, so a
// crash forgets nothing (spec/PlusPass.tla Serve, Crash). At most Max a
// key (0: 1<<20); past it new passes of the key are refused (ErrFull),
// never taken twice. Its watermark is the highest key expiry whose passes
// it forgot: a pass of a key expiring at or before it is refused whatever
// the clock says (Tick).
type Spent struct {
	mu   sync.Mutex
	file *logFile // nil: in memory only
	gone bool     // forget dropped a set whose lines are still in the file
	sets map[[32]byte]map[[32]byte]spend
	wm   time.Time
	Max  int
}

// spend is a spent pass's record: its share, the time of its first
// spend, its holder and peer (the sha256 of their relay secrets; the peer
// zero: none), its state, its tenure (a fencing token: one more at each
// takeover), the bytes carried in its earlier tenures and those booked in
// this one and, in memory only, its lease's end (zero after a restart: a
// full lease from the first call).
type spend struct {
	share  [16]byte
	at     time.Time
	holder [32]byte
	peer   [32]byte
	st     byte
	gen    uint64
	done   int64
	booked int64
	until  time.Time
}

func (sp spend) chain(relay [32]byte) bool {
	return relay == sp.holder || sp.peer != [32]byte{} && relay == sp.peer
}

// live is sp held under a live lease at now.
func (sp spend) live(now time.Time) bool { return sp.st == held && now.Before(sp.until) }

// get is nonce n's record of key kid; a held record read back after a
// restart gets a full lease from now (spec/PlusPass.tla Crash).
func (s *Spent) get(kid, n [32]byte, now time.Time) (spend, bool) {
	sp, ok := s.sets[kid][n]
	if ok && sp.st == held && sp.until.IsZero() {
		sp.until = now.Add(IssuerLease)
		s.sets[kid][n] = sp
	}
	return sp, ok
}

// OpenSpent reads path's spent passes (a line a record: key id, nonce and
// share in hex, the first spend's time, then the holder and peer in hex,
// the state, the tenure, the bytes carried before it and those booked in
// it, space separated; the last line of a pass is its record; a line of the
// first two fields only, from before the lease, is ended, and one of the
// first six, from before the bytes were kept, carried none; a line "w " and a time: the watermark) and appends
// new ones to it;
// "" keeps them in memory only. A last line a crash cut short is cut off
// (its pass was never taken); any other line that is neither refuses the
// start, as it may hide a spent pass.
func OpenSpent(path string) (*Spent, error) { return openSpent(orgaudit.OS, path, "") }

// OpenSpentMarked is OpenSpent with a mark kept at mark, in a directory
// the file is never copied back with: an older file is ErrOlder.
func OpenSpentMarked(path, mark string) (*Spent, error) { return openSpent(orgaudit.OS, path, mark) }

func openSpent(fsys orgaudit.FS, path, mark string) (*Spent, error) {
	s := &Spent{sets: map[[32]byte]map[[32]byte]spend{}}
	if path == "" {
		return s, nil
	}
	// Made (its directory fsynced) or its torn last line cut, durably;
	// and a file this relay cannot write fails here, not at the first pass.
	file, b, err := openMarked(fsys, path, mark)
	if err != nil {
		return nil, fmt.Errorf("pluspass: the spent passes file %s: %w", path, err)
	}
	for i, l := range strings.SplitAfter(string(b), "\n") {
		if l == "" {
			continue
		}
		l = strings.TrimSuffix(l, "\n")
		if w, ok := strings.CutPrefix(l, "w "); ok {
			t, err := time.Parse(time.RFC3339Nano, w)
			if err != nil {
				return nil, badLine(path, i+1)
			}
			if t.After(s.wm) {
				s.wm = t
			}
			continue
		}
		kid, n, sp, ok := parseRec(l)
		if !ok {
			return nil, badLine(path, i+1)
		}
		s.set(kid)[n] = sp
	}
	s.file = file
	return s, nil
}

func parseRec(l string) (kid, n [32]byte, sp spend, ok bool) {
	f := strings.Split(l, " ")
	if len(f) != 2 && len(f) != 6 && len(f) != 8 {
		return kid, n, sp, false
	}
	b, err := hex.DecodeString(f[0])
	if err != nil || len(b) != 80 {
		return kid, n, sp, false
	}
	if sp.at, err = time.Parse(time.RFC3339Nano, f[1]); err != nil {
		return kid, n, sp, false
	}
	copy(kid[:], b[:32])
	copy(n[:], b[32:64])
	copy(sp.share[:], b[64:])
	sp.st = ended
	if len(f) == 2 {
		return kid, n, sp, true
	}
	h, err1 := hex.DecodeString(f[2])
	pe, err2 := hex.DecodeString(f[3])
	g, err3 := strconv.ParseUint(f[5], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || len(h) != 32 || len(pe) != 32 || len(f[4]) != 1 || !strings.Contains("hre", f[4]) {
		return kid, n, sp, false
	}
	copy(sp.holder[:], h)
	copy(sp.peer[:], pe)
	sp.st, sp.gen = f[4][0], g
	if len(f) == 8 {
		sp.done, err1 = strconv.ParseInt(f[6], 10, 64)
		sp.booked, err2 = strconv.ParseInt(f[7], 10, 64)
		if err1 != nil || err2 != nil || sp.done < 0 || sp.booked < 0 {
			return kid, n, sp, false
		}
	}
	return kid, n, sp, true
}

func badLine(path string, n int) error {
	return fmt.Errorf("pluspass: the spent passes file %s: line %d is not a spent pass, so it may hide one and the issuer spends no pass: restore the file from a backup (never empty it: every spent pass would be taken again)", path, n)
}

func readAll(fsys orgaudit.FS, path string) ([]byte, error) {
	f, err := fsys.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.NewSectionReader(f, 0, fi.Size()))
}

func (s *Spent) set(kid [32]byte) map[[32]byte]spend {
	m := s.sets[kid]
	if m == nil {
		m = map[[32]byte]spend{}
		s.sets[kid] = m
	}
	return m
}

// spend spends nonce n of key kid for share by relay (the sha256 of its
// secret) at now (spec/PlusPass.tla Serve) and returns the record's
// tenure and the bytes left of bound for it: none is a spend, relay holds
// it; another share's record, an ended one, or one with bound carried is
// ErrSpent; held under a live lease is the tenure again for its peer
// (idempotent) and ErrHeld for a relay not of its chain; released, its lease
// expired, or held by relay itself with no peer (it counts from 0 again: the
// answer, or its end, was lost), relay takes it over: a new tenure, the
// chain replaced, what the last one booked counted as carried. Every change
// is appended and fsynced, then applied.
func (s *Spent) spend(kid, n [32]byte, share [16]byte, relay [32]byte, bound int64, now time.Time) (uint64, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.sets[kid]
	sp, ok := s.get(kid, n, now)
	switch {
	case !ok:
		if max := s.Max; len(m) >= max && max > 0 || len(m) >= 1<<20 {
			return 0, 0, ErrFull
		}
		sp = spend{share: share, at: now.UTC()}
	case sp.share != share || sp.st == ended:
		return 0, 0, ErrSpent
	case sp.live(now) && sp.chain(relay) && relay != sp.holder:
		return sp.gen, bound - sp.done, nil
	case sp.live(now) && (relay != sp.holder || sp.peer != [32]byte{}):
		return 0, 0, ErrHeld
	case sp.done+sp.booked >= bound:
		return 0, 0, ErrSpent
	}
	sp.done += sp.booked
	sp.booked = min(Reserve, bound-sp.done)
	sp.holder, sp.peer, sp.st, sp.gen = relay, [32]byte{}, held, sp.gen+1 // a takeover replaces the chain
	sp.until = now.Add(IssuerLease)
	return sp.gen, bound - sp.done, s.put(kid, n, sp)
}

// renew renews relay's lease on the record of tenure gen for share
// (spec/PlusPass.tla Renew): held under a live lease, of that tenure,
// relay of its chain; the holder names peer (zero: none) if it has none
// yet, and books carry bytes for its tenure, within bound with those
// carried before (spec/PlusPass.tla Book). Else ErrLost: the relay stops
// carrying the share.
func (s *Spent) renew(kid, n [32]byte, share [16]byte, relay [32]byte, gen uint64, peer [32]byte, carry, bound int64, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sp, ok := s.get(kid, n, now)
	if !ok || sp.share != share || sp.gen != gen || !sp.live(now) || !sp.chain(relay) {
		return ErrLost
	}
	sp.until = now.Add(IssuerLease)
	put := false
	if relay == sp.holder && carry > sp.booked {
		if carry > bound-sp.done {
			return ErrLost
		}
		sp.booked, put = carry, true
	}
	if peer != [32]byte{} && peer != relay && sp.peer == [32]byte{} { // only the holder is of the chain while it has no peer
		sp.peer, put = peer, true
	}
	if put {
		return s.put(kid, n, sp)
	}
	s.sets[kid][n] = sp
	return nil
}

// end is relay's end of the share of tenure gen (spec/PlusPass.tla
// ServeEnd): a chain relay's end of a held record ends it (finished: spent
// for good) or releases it; the bytes the holder carried replace those it
// booked. Any other end changes nothing.
func (s *Spent) end(kid, n [32]byte, share [16]byte, relay [32]byte, gen uint64, carried int64, finished bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sp, ok := s.sets[kid][n]
	if !ok || sp.share != share || sp.gen != gen || sp.st != held || !sp.chain(relay) {
		return nil
	}
	if relay == sp.holder {
		sp.booked = min(sp.booked, max(carried, 0))
	}
	sp.done, sp.booked = sp.done+sp.booked, 0
	sp.st = released
	if finished {
		sp.st = ended
	}
	return s.put(kid, n, sp)
}

// tally counts the passes of keys first spent after since, and of those the
// ones relays carried their bound under though no finish ended them: a held
// one counts once its lease is over, for its transfer may yet finish.
// ponytail: a walk over the set at each count; keep two numbers when it
// holds millions.
func (s *Spent) tally(keys map[[32]byte]vkey, since, now time.Time) (spent, bound int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for kid, m := range s.sets {
		for n := range m {
			sp, _ := s.get(kid, n, now)
			if !sp.at.After(since) {
				continue
			}
			spent++
			if sp.st != ended && !sp.live(now) && sp.done+sp.booked >= keys[kid].Bound() {
				bound++
			}
		}
	}
	return spent, bound
}

// put appends sp's record durably, then applies it.
func (s *Spent) put(kid, n [32]byte, sp spend) error {
	if err := s.append(recLine(kid, n, sp)); err != nil {
		return err
	}
	s.set(kid)[n] = sp
	return nil
}

func recLine(kid, n [32]byte, sp spend) string {
	return hex.EncodeToString(kid[:]) + hex.EncodeToString(n[:]) + hex.EncodeToString(sp.share[:]) + " " + sp.at.Format(time.RFC3339Nano) +
		" " + hex.EncodeToString(sp.holder[:]) + " " + hex.EncodeToString(sp.peer[:]) + " " + string(sp.st) + " " + strconv.FormatUint(sp.gen, 10) +
		" " + strconv.FormatInt(sp.done, 10) + " " + strconv.FormatInt(sp.booked, 10) + "\n"
}

// append appends line to the file durably (none: nothing).
func (s *Spent) append(line string) error {
	if err := s.file.append(line); err != nil {
		return fmt.Errorf("pluspass: the spent passes file: %w", err)
	}
	return nil
}

func wmLine(t time.Time) string { return "w " + t.UTC().Format(time.RFC3339Nano) + "\n" }

func (s *Spent) watermark() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wm
}

// forget drops the set of a key expiring at exp from memory (its lines
// stay in the file until the next keep: a start or a change of keys), after raising the
// watermark to exp on disk.
func (s *Spent) forget(kid [32]byte, exp time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp.After(s.wm) {
		if err := s.append(wmLine(exp)); err != nil {
			return err
		}
		s.wm = exp
	}
	if _, ok := s.sets[kid]; ok {
		delete(s.sets, kid)
		s.gone = true
	}
	return nil
}

// keep drops the sets of keys not in keys or expired, from memory and
// from the file (rewritten beside it with the watermark raised to the
// expired keys' expiry, then renamed over it).
func (s *Spent) keep(keys map[[32]byte]vkey, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	drop := s.gone
	for id := range s.sets {
		if k, ok := keys[id]; !ok || !now.Before(k.Expires) {
			if ok && k.Expires.After(s.wm) {
				s.wm = k.Expires
			}
			delete(s.sets, id)
			drop = true
		}
	}
	if !drop || s.file == nil {
		return nil
	}
	var b strings.Builder
	if !s.wm.IsZero() {
		b.WriteString(wmLine(s.wm))
	}
	for id, m := range s.sets {
		for n, sp := range m {
			b.WriteString(recLine(id, n, sp))
		}
	}
	if err := s.file.replace(".spent-", b.String()); err != nil {
		return fmt.Errorf("pluspass: the spent passes file: %w", err)
	}
	s.gone = false
	return nil
}

// rewrite replaces path with content: beside it, fsynced, renamed over
// it, then the directory fsynced, so lines appended after the rename are
// in the file a restart reads.
func rewrite(fsys orgaudit.FS, path, prefix, content string) error {
	tmp := filepath.Join(filepath.Dir(path), prefix+rand.Text())
	f, err := fsys.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write([]byte(content))
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = fsys.Rename(tmp, path)
	}
	if err != nil {
		_ = fsys.Remove(tmp)
		return err
	}
	return fsys.SyncDir(filepath.Dir(path))
}

// Len is the passes remembered for the key.
func (s *Spent) Len(kid [32]byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sets[kid])
}

// Close is nil: each append opens and closes the file.
func (s *Spent) Close() error { return nil }
