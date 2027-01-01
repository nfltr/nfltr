// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/phonebuffer"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// errKilled is what a machine that was killed at a write says.
var errKilled = errors.New("killed")

// plainBook keeps no list of what came.
type plainBook struct{ Book }

func (plainBook) Ended(net.Conn, []string, xfer.Answer, error, int64, Landed) *xfer.Link { return nil }
func (plainBook) NoLink(string, bool) string                                             { return "no" }
func (plainBook) NoCodes() string                                                        { return "no" }
func (plainBook) Fits(push.Transfer, string, xfer.Manifest) error                        { return nil }
func (plainBook) Arrives() *Arrival                                                      { return &Arrival{} }
func (plainBook) Beside() string                                                         { return "" }
func (plainBook) Gone(string) bool                                                       { return false }
func (plainBook) Called() string                                                         { return "here" }
func (b plainBook) ForGrant() Book                                                       { return b }

// machine is one that takes files, over its restarts: what it has is on its disk.
type machine struct {
	t    *testing.T
	dir  string
	door Door
	v    *GrantServer
	at   *Serving

	mu    sync.Mutex
	dead  bool
	end   context.CancelFunc
	conns []net.Conn
	kill  func(step string) bool // whether it dies before this write
	free  func(string) (int64, bool)
	share bool // its sessions are of a share: no day's limit through the relay
}

func (m *machine) root() string { return filepath.Join(m.dir, "inbox") }

// start starts it: again, once it was killed.
func (m *machine) start() {
	m.t.Helper()
	m.stop()
	a, err := capaddr.Parse(m.door.Address)
	if err != nil {
		m.t.Fatal(err)
	}
	if err := os.MkdirAll(m.root(), 0o700); err != nil {
		m.t.Fatal(err)
	}
	ctx, end := context.WithCancel(m.t.Context())
	s := Grants{filepath.Join(m.dir, "grants")}
	m.v = &GrantServer{S: s, Log: plainBook{}, Kind: inboxgrant.KindComputer, Shares: map[string]*FallShare{}, Spent: map[string]time.Time{}, left: map[string]string{},
		Waiting: &Waiting{S: s, Free: m.free, Wrote: m.wrote}}
	m.at = &Serving{Ctx: ctx, Name: DevicesDoor, Address: a, Key: m.door.public(), Root: m.root(), Open: &sync.WaitGroup{}}
	m.mu.Lock()
	m.dead, m.end = false, end
	m.mu.Unlock()
	s.Settle(m.root())
	if err := m.v.Waiting.Sweep(); err != nil {
		m.t.Error(err)
	}
}

func (m *machine) stop() {
	m.mu.Lock()
	m.dead = true
	cs := m.conns
	m.conns = nil
	m.mu.Unlock()
	if m.end != nil {
		m.end()
	}
	for _, c := range cs {
		_ = c.Close()
	}
	if m.at != nil {
		m.at.Open.Wait()
	}
}

// wrote is Waiting.Wrote and Collect.Wrote: a killed machine writes nothing more.
func (m *machine) wrote(step string) error {
	m.mu.Lock()
	if m.kill != nil && !m.dead && m.kill(step) {
		m.dead = true
		m.end()
		for _, c := range m.conns {
			_ = c.Close()
		}
	}
	defer m.mu.Unlock()
	if m.dead {
		return errKilled
	}
	return nil
}

type smallConn struct{ net.Conn }

func (smallConn) Message() bool { return true }

// line is a device's end of a session. It breaks after cut bytes, both ways
// counted (0: never).
type line struct {
	net.Conn
	small func(read, wrote int) // hears a small message's bytes
	mu    sync.Mutex
	cut   int
	n     int
}

func (l *line) pass(n int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n += n; l.cut > 0 && l.n >= l.cut {
		_ = l.Conn.Close()
		return errors.New("the line broke")
	}
	return nil
}
func (l *line) Read(b []byte) (int, error) {
	n, err := l.Conn.Read(b)
	if l.small != nil {
		l.small(n, 0)
	}
	return n, cmpErr(err, l.pass(n))
}
func (l *line) Write(b []byte) (int, error) {
	n, err := l.Conn.Write(b)
	if l.small != nil {
		l.small(0, n)
	}
	return n, cmpErr(err, l.pass(n))
}
func (l *line) Reset() error { return l.Conn.Close() }

func cmpErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

func (m *machine) open(message bool, cut int) (push.Conn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dead {
		return nil, errors.New("nobody answers")
	}
	here, there := net.Pipe()
	m.conns = append(m.conns, there)
	v, at, share := m.v, m.at, m.share
	at.Open.Go(func() {
		defer there.Close() //nolint:errcheck
		if message {
			v.Session(smallConn{there}, at, false, func() {})
		} else {
			v.Session(there, at, share, func() {})
		}
	})
	l := &line{Conn: here, cut: cut}
	if message {
		read, wrote := 0, 0
		l.small = func(r, w int) {
			if read, wrote = read+r, wrote+w; read > nf1.MaxMessage || wrote > nf1.MaxMessage {
				m.t.Errorf("a small message takes %d bytes, and answers with %d", wrote, read)
			}
		}
	}
	return l, nil
}

// pair lets the device of key send to m.
func (m *machine) pair(name string, key ed25519.PublicKey) Grant {
	m.t.Helper()
	g, err := m.v.S.Make(Grant{Holder: HolderDevice, Name: name, Device: key, Transfer: MaxTransfer, Space: MaxSpace, Senders: MaxSenders, RelayDay: MaxRelayDay, Expires: time.Now().Add(GrantDevLife).Unix()}, time.Now())
	if err != nil {
		m.t.Fatal(err)
	}
	return g
}

// landed are the files of m's inbox: what is in them, by their paths without
// the folder of each transfer.
func (m *machine) landed() map[string][]string {
	m.t.Helper()
	got := map[string][]string{}
	err := filepath.WalkDir(m.root(), func(p string, e fs.DirEntry, err error) error {
		if err != nil || strings.HasPrefix(e.Name(), ".") && p != m.root() {
			if e != nil && e.IsDir() {
				return errors.Join(err, fs.SkipDir)
			}
			return err
		}
		rel, _ := filepath.Rel(m.root(), p)
		at := strings.SplitN(filepath.ToSlash(rel), "/", 3)
		if len(at) < 3 {
			return nil
		}
		if e.IsDir() {
			got[at[2]+"/"] = append(got[at[2]+"/"], "")
			return nil
		}
		b, err := os.ReadFile(p)
		got[at[2]] = append(got[at[2]], string(b))
		return err
	})
	if err != nil {
		m.t.Fatal(err)
	}
	return got
}

// bufLab is a person's phone and their own computer, and who sends to them.
type bufLab struct {
	t               *testing.T
	computer, phone *machine
	own             push.Secret // the phone's
	grant           *phonebuffer.Fetch
	key             ed25519.PublicKey // of the computer's address, as the phone read it
	ends            []SenderEnd
	cut             int    // of the phone's next sessions
	parts           string // the phone's folder of what comes from the computer
}

func newBufLab(t *testing.T, set ForPhones) *bufLab {
	t.Helper()
	l := &bufLab{t: t, own: push.NewSecret(), parts: "fetched"}
	l.phone = l.machine()
	l.keeps(set)
	return l
}

func (l *bufLab) machine() *machine {
	l.t.Helper()
	d, err := NewDoor("relay.test")
	if err != nil {
		l.t.Fatal(err)
	}
	m := &machine{t: l.t, dir: l.t.TempDir(), door: d}
	m.start()
	l.t.Cleanup(m.stop)
	return m
}

// keeps gives the phone a computer that does as set says.
func (l *bufLab) keeps(set ForPhones) {
	l.t.Helper()
	l.computer, l.grant = l.machine(), nil
	l.computer.pair("phone", l.own.Device().Public().(ed25519.PublicKey))
	if err := l.computer.v.S.SetForPhones(set); err != nil {
		l.t.Fatal(err)
	}
}

// another is the same phone with another computer.
func (l *bufLab) another(set ForPhones) *bufLab {
	l.t.Helper()
	b := &bufLab{t: l.t, phone: l.phone, own: l.own, parts: l.parts + "-next"}
	b.keeps(set)
	return b
}

func (l *bufLab) collector() *Collect {
	seal, err := phonebuffer.KEM().NewPrivateKey(l.own.Buffer())
	if err != nil {
		l.t.Fatal(err)
	}
	m := l.phone
	return &Collect{
		Dir: filepath.Join(m.dir, l.parts), To: push.Grant{Address: l.computer.at.Address, Device: l.own.Device()}, Seal: seal, Computer: l.computer.at.Address,
		Ask:  func(context.Context) (push.Conn, error) { return l.computer.open(true, l.cut) },
		Open: func(context.Context, phonebuffer.ID, int64) (push.Conn, error) { return l.computer.open(false, l.cut) },
		Gate: func(key ed25519.PublicKey) (*GrantGate, bool) {
			g, ok := m.v.S.device(key, time.Now())
			if !ok || g.Over(time.Now()) != nil {
				return nil, false
			}
			return m.v.Gate(g, m.root()), true
		},
		Ends:  slices.Clone(l.ends),
		Told:  func(e SenderEnd) { l.ends = l.ends[1:] },
		Terms: func(f *phonebuffer.Fetch, key ed25519.PublicKey) { l.grant, l.key = f, key },
		Free:  m.free, Wrote: m.wrote,
	}
}

func (l *bufLab) collect() error { l.t.Helper(); return l.collector().Run(l.t.Context()) }

// sender is a person who sends to the phone.
type sender struct {
	l      *bufLab
	key    ed25519.PrivateKey
	notice []byte    // the word for the lab's computer
	more   []*bufLab // the phone's other computers, and the word for each
	words  [][]byte
	kept   *LeftItem // as an item for the lab's computer
	other  *LeftItem // as one with a copy, or none, where that is the other
	cut    int
	sent   int64 // sealed bytes, over all sessions
}

// sender pairs a new one with the phone, which gives it its notice.
func (l *bufLab) sender(name string) *sender {
	l.t.Helper()
	s := &sender{l: l, key: push.NewSecret().Device()}
	l.phone.pair(name, s.pub())
	l.notice(s)
	return s
}

func (s *sender) pub() ed25519.PublicKey { return s.key.Public().(ed25519.PublicKey) }

func (l *bufLab) notice(s *sender) { l.t.Helper(); s.notice = l.word(s) }

// also has the phone name another of its computers to s.
func (s *sender) also(l *bufLab) {
	l.t.Helper()
	s.more, s.words = append(s.more, l), append(s.words, l.word(s))
}

func (l *bufLab) word(s *sender) []byte {
	l.t.Helper()
	if err := l.collect(); err != nil || l.grant == nil {
		l.t.Fatalf("the phone knows no computer: %v", err)
	}
	seal, _ := phonebuffer.KEM().NewPrivateKey(l.own.Buffer())
	fp := inboxgrant.Fingerprint(l.key)
	b, err := phonebuffer.SignDeposit(l.own.Device(), phonebuffer.Deposit{
		Seal: seal.PublicKey().Bytes(), Sender: s.pub(), Address: l.computer.door.Address, Computer: fp[:],
		Transfer: MaxTransfer, Space: l.grant.Space, Hold: l.grant.Hold, Keep: l.grant.Keep, Made: time.Now().Unix(), Expires: l.grant.Expires - l.grant.Hold,
	})
	if err != nil {
		l.t.Fatal(err)
	}
	return b
}

func (s *sender) leaving(src *xfer.Source) *Leave {
	s.l.t.Helper()
	var first phonebuffer.Deposit
	if err := json.Unmarshal(s.notice[ed25519.SignatureSize:], &first); err != nil {
		s.l.t.Fatal(err)
	}
	notice, err := phonebuffer.PackNotice(first.Phone, append([][]byte{s.notice}, s.words...))
	if err != nil {
		s.l.t.Fatal(err)
	}
	kept := func(copied bool) **LeftItem {
		if copied == first.Keep {
			return &s.kept
		}
		return &s.other
	}
	return &Leave{
		Notice: notice, Phone: first.Phone, From: s.key, Src: src,
		Kept: func(copied bool) *LeftItem { return *kept(copied) },
		Keep: func(copied bool, k *LeftItem) error { *kept(copied) = k; return nil },
		Open: func(_ context.Context, d phonebuffer.Deposit, _ []byte, _ int64) (push.Conn, error) {
			for _, l := range s.more {
				if l.computer.door.Address == d.Address {
					return l.computer.open(false, s.cut)
				}
			}
			return s.l.computer.open(false, s.cut)
		},
	}
}

func (s *sender) leave(files map[string]string) (Left, error) {
	s.l.t.Helper()
	return s.leaving(sourceOf(s.l.t, files)).Run(s.l.t.Context())
}

// text is a file of a test's source.
type text struct{ name, s string }

func (f text) ID() string                  { return f.name }
func (f text) Stat() (int64, int64, error) { return int64(len(f.s)), 1_700_000_000_000_000_000, nil }
func (f text) Open() (xfer.FileReader, error) {
	return struct {
		io.ReaderAt
		io.Closer
	}{strings.NewReader(f.s), io.NopCloser(nil)}, nil
}

// sourceOf are files by their paths; a path that ends in a slash is a folder.
func sourceOf(t *testing.T, files map[string]string) *xfer.Source {
	t.Helper()
	var items []xfer.Item
	for p, s := range files {
		if d, ok := strings.CutSuffix(p, "/"); ok {
			items = append(items, xfer.Item{Path: d})
		} else {
			items = append(items, xfer.Item{Path: p, File: text{p, s}})
		}
	}
	slices.SortFunc(items, func(a, b xfer.Item) int { return strings.Compare(a.Path, b.Path) })
	src, err := xfer.NewSourceFiles(items, "")
	if err != nil {
		t.Fatal(err)
	}
	return src
}

func random(n int) string {
	b := make([]byte, n)
	r := rand.NewChaCha8([32]byte{byte(n)})
	_, _ = r.Read(b)
	return string(b)
}

// once fails unless m has each of files exactly once, and nothing else.
func (m *machine) once(files map[string]string) {
	m.t.Helper()
	got := m.landed()
	for p, s := range files {
		if len(got[p]) != 1 || got[p][0] != s {
			m.t.Errorf("%s is there %d times, or is another file", p, len(got[p]))
		}
		delete(got, p)
	}
	for p := range got {
		m.t.Errorf("%s is there too", p)
	}
}

// sealed are the sizes of the sealed files that the computer has.
func (m *machine) sealed() (n []int64) {
	fs, _ := filepath.Glob(filepath.Join((&Waiting{S: m.v.S}).root(), "*", "sealed"))
	for _, f := range fs {
		if fi, err := os.Stat(f); err == nil {
			n = append(n, fi.Size())
		}
	}
	return n
}

var someFiles = map[string]string{"note.txt": "a word that nobody else reads", "empty": "", "trip/": "", "trip/a.jpg": random(700_000), "trip/none/": ""}

// TestFilesWaitForAPhone: what a sender leaves waits at the computer, which can
// read none of it, until the phone asks; then the phone has it once, the
// computer has it no more, and a sender that asks again learns that it arrived.
func TestFilesWaitForAPhone(t *testing.T) {
	t.Parallel()
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("keep=%t", keep), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newBufLab(t, ForPhones{On: true, Keep: keep})
				s := l.sender("ana")
				got, err := s.leave(someFiles)
				if want := time.Now().Add(PhoneDays * 24 * time.Hour).Unix(); err != nil || got.Has || got.Ends != want {
					t.Fatalf("left: %+v, %v", got, err)
				}
				if again, err := s.leave(someFiles); err != nil || again != got {
					t.Fatalf("asked again: %+v, %v", again, err)
				}
				if n := l.computer.sealed(); len(n) != 1 {
					t.Fatalf("%d items", len(n))
				}
				l.computer.reads(t, false)
				if w := l.computer.v.S.Waits(time.Now()); len(w) != 1 || w[0].Name != "phone" || w[0].Items != 1 {
					t.Errorf("the owner reads %+v", w)
				}
				kept := s.kept
				if err := l.collect(); err != nil {
					t.Fatal(err)
				}
				l.phone.once(someFiles)
				if n := l.computer.sealed(); len(n) != 0 {
					t.Errorf("%d items stay", len(n))
				}
				if keep {
					l.computer.once(someFiles)
				} else {
					l.computer.reads(t, false)
				}
				s.kept = kept
				if again, err := s.leave(someFiles); err != nil || !again.Has {
					t.Errorf("after it arrived: %+v, %v", again, err)
				}
				if err := l.collect(); err != nil {
					t.Fatal(err)
				}
				l.phone.once(someFiles)
			})
		})
	}
}

// reads fails if some file of m, or its name, has a word of someFiles.
func (m *machine) reads(t *testing.T, want bool) {
	t.Helper()
	found := false
	_ = filepath.WalkDir(m.dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		var b []byte
		if !e.IsDir() {
			b, _ = os.ReadFile(p)
		}
		for name, s := range someFiles { // a short name, as "trip", is in an envelope's base64 by chance
			name = strings.TrimSuffix(name, "/")
			if len(name) > 6 && (strings.Contains(p, name) || bytes.Contains(b, []byte(name))) || len(s) > 20 && bytes.Contains(b, []byte(s[:20])) {
				found = true
			}
		}
		return nil
	})
	if found != want {
		t.Errorf("the computer has a readable word: %t", found)
	}
}

// TestNamesADiskTakesForOne: an item's Photo.jpg and photo.jpg both arrive,
// also on a disk that takes the two names for one, and the item ends once.
func TestNamesADiskTakesForOne(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true, Keep: true})
		s := l.sender("ana")
		if _, err := s.leave(map[string]string{"Photo.jpg": "the one", "photo.jpg": "the other"}); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := l.collect(); err != nil {
				t.Fatal(err)
			}
			for _, m := range []*machine{l.phone, l.computer} {
				var got []string
				for _, is := range m.landed() {
					got = append(got, is...)
				}
				if slices.Sort(got); !slices.Equal(got, []string{"the one", "the other"}) {
					t.Errorf("in place: %q", m.landed())
				}
			}
			if n := l.computer.sealed(); len(n) != 0 {
				t.Errorf("%d items stay", len(n))
			}
		}
	})
}

// TestNoFileIsLostToAKill: either machine is killed before each of its writes in
// turn, once with what it had not synced lost too, and starts again. What the
// sender was told is there is at the computer until the phone has it, and at the
// end the phone has each file once.
func TestNoFileIsLostToAKill(t *testing.T) {
	t.Parallel()
	files := map[string]string{"a.bin": random(600_000), "dir/": "", "dir/b": "b", "empty": ""}
	for _, keep := range []bool{false, true} {
		for _, side := range []string{"computer", "phone"} {
			for _, power := range []bool{false, true} {
				t.Run(fmt.Sprintf("keep=%t/%s/power=%t", keep, side, power), func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						for n, killed := 1, "-"; killed != ""; n++ {
							killed = killAt(t, files, keep, side == "phone", power, n)
						}
					})
				})
			}
		}
	}
}

// killAt kills a side at its n-th write, and returns which that was ("": it has
// fewer).
func killAt(t *testing.T, files map[string]string, keep, phone, power bool, n int) (killed string) {
	l := newBufLab(t, ForPhones{On: true, Keep: keep})
	s := l.sender("ana")
	m := l.computer
	if phone {
		m = l.phone
	}
	m.kill = func(step string) bool {
		if n--; n != 0 {
			return false
		}
		killed = step
		return true
	}
	m.start()
	restart := func() {
		if m.dead {
			if m.stop(); power {
				m.unsynced(t)
			}
			m.start()
		}
	}
	said := false
	check := func(when string) {
		t.Helper()
		if len(l.phone.landed()["a.bin"]) == 0 && said && len(l.computer.sealed()) != 1 {
			t.Fatalf("killed at %s %s: the item is nowhere", killed, when)
		}
	}
	for try := 0; !said; try++ {
		got, err := s.leave(files)
		if said = err == nil && got.Ends != 0; !said && try == 5 {
			t.Fatalf("killed at %s: it is not left: %v", killed, err)
		}
		restart()
		check("while it was left")
	}
	for try := 0; ; try++ {
		err := l.collect()
		restart()
		check("while it was fetched")
		if err == nil && len(l.computer.sealed()) == 0 {
			break
		}
		if try == 5 {
			t.Fatalf("killed at %s: it is not fetched: %v", killed, err)
		}
	}
	l.phone.once(files)
	if keep {
		l.computer.once(files)
	}
	if t.Failed() {
		t.Fatalf("killed at %s", killed)
	}
	return killed
}

// unsynced loses what a machine without power loses: the pages of a file that it
// never synced, here all that is sealed at the phone, and at the computer what no
// state speaks for.
func (m *machine) unsynced(t *testing.T) {
	t.Helper()
	parts, _ := filepath.Glob(filepath.Join(m.dir, "fetched", "*"))
	items, _ := filepath.Glob(filepath.Join(m.v.Waiting.root(), "*", "sealed"))
	for _, p := range items {
		if _, err := os.Stat(filepath.Join(filepath.Dir(p), "state")); err != nil {
			parts = append(parts, p)
		}
	}
	for _, p := range parts {
		if filepath.Ext(p) == passExt { // synced before a byte comes
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, fi.Size()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestACutGoesOn: the line breaks after ever more bytes, for the sender and for
// the phone, and both go on where they were: hardly a byte goes twice.
func TestACutGoesOn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		files := map[string]string{"a.bin": random(3 << 20)}
		s.cut = 900_000
		var lines []*line
		a := s.leaving(sourceOf(t, files))
		a.Open = func(context.Context, phonebuffer.Deposit, []byte, int64) (push.Conn, error) {
			c, err := l.computer.open(false, s.cut)
			if err == nil {
				lines = append(lines, c.(*line))
			}
			return c, err
		}
		if got, err := a.Run(t.Context()); err != nil || got.Ends == 0 {
			t.Fatalf("left: %+v, %v", got, err)
		}
		went := 0
		for _, c := range lines {
			went += c.n
		}
		if len(lines) < 4 || went > 3<<20+len(lines)*(waitingChunk+8<<10) {
			t.Errorf("%d sessions took %d bytes", len(lines), went)
		}
		lines = nil
		l.cut = 900_000
		for try := 0; len(l.computer.sealed()) != 0; try++ {
			c := l.collector()
			c.Open = func(context.Context, phonebuffer.ID, int64) (push.Conn, error) {
				x, err := l.computer.open(false, l.cut)
				if err == nil {
					lines = append(lines, x.(*line))
				}
				return x, err
			}
			if err := c.Run(t.Context()); err != nil && try == 10 {
				t.Fatal(err)
			}
		}
		went = 0
		for _, c := range lines {
			went += c.n
		}
		if len(lines) < 4 || went > 3<<20+len(lines)*(waitingChunk+8<<10) {
			t.Errorf("%d sessions took %d bytes", len(lines), went)
		}
		l.phone.once(files)
	})
}

// TestTwoSendersAtOnce: the files of two senders, by the same names, come in at
// the same time and are all there.
func TestTwoSendersAtOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		var all sync.WaitGroup
		for _, name := range []string{"ana", "ben"} {
			s := l.sender(name)
			all.Go(func() {
				if got, err := s.leave(map[string]string{"a.txt": name + random(500_000)}); err != nil || got.Ends == 0 {
					t.Errorf("%s: %+v, %v", name, got, err)
				}
			})
		}
		all.Wait()
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		got := l.phone.landed()["a.txt"]
		slices.Sort(got)
		if len(got) != 2 || got[0][:3] != "ana" || got[1][:3] != "ben" {
			t.Errorf("%d files", len(got))
		}
	})
}

// TestWhoMayLeaveFiles: each reason for which the computer takes nothing, by its
// word, and that nothing stays of it.
func TestWhoMayLeaveFiles(t *testing.T) {
	t.Parallel()
	files := map[string]string{"a": random(100_000)}
	for _, c := range []struct {
		name, why string
		do        func(*bufLab, *sender)
	}{
		{"off", push.BufferOff, func(l *bufLab, _ *sender) { _ = l.computer.v.S.SetForPhones(ForPhones{}) }},
		{"ended by the phone", push.BufferEnded, func(l *bufLab, s *sender) {
			l.ends = []SenderEnd{{s.pub(), time.Now().Unix()}}
			if err := l.collect(); err != nil || len(l.ends) != 0 {
				l.t.Fatalf("the computer was not told: %v", err)
			}
		}},
		{"the phone's pairing ended", push.BufferEnded, func(l *bufLab, _ *sender) {
			g, _ := l.computer.v.S.device(l.own.Device().Public().(ed25519.PublicKey), time.Now())
			if _, _, err := l.computer.v.S.Revoke(g.ID, time.Now()); err != nil {
				l.t.Fatal(err)
			}
		}},
		{"a phone that this computer does not know", push.BufferOther, func(l *bufLab, s *sender) {
			d, _ := phonebuffer.OpenDeposit(s.notice, l.own.Device().Public().(ed25519.PublicKey))
			s.notice, _ = phonebuffer.SignDeposit(push.NewSecret().Device(), d)
		}},
		{"another computer", push.BufferOther, func(l *bufLab, s *sender) {
			d, _ := phonebuffer.OpenDeposit(s.notice, l.own.Device().Public().(ed25519.PublicKey))
			d.Computer = bytes.Repeat([]byte{1}, 32)
			s.notice, _ = phonebuffer.SignDeposit(l.own.Device(), d)
		}},
		{"more than one item may be", push.BufferTooBig, func(l *bufLab, s *sender) {
			d, _ := phonebuffer.OpenDeposit(s.notice, l.own.Device().Public().(ed25519.PublicKey))
			d.Transfer = 1000
			s.notice, _ = phonebuffer.SignDeposit(l.own.Device(), d)
		}},
		{"more than its space", push.BufferFull, func(l *bufLab, s *sender) {
			d, _ := phonebuffer.OpenDeposit(s.notice, l.own.Device().Public().(ed25519.PublicKey))
			d.Transfer, d.Space = 150_000, 150_000
			s.notice, _ = phonebuffer.SignDeposit(l.own.Device(), d)
			if _, err := s.leave(map[string]string{"first": random(99_000)}); err != nil {
				l.t.Fatal(err)
			}
			s.kept = nil
		}},
		{"a full disk", push.BufferFull, func(l *bufLab, _ *sender) {
			l.computer.v.Waiting.Free = func(string) (int64, bool) { return freeMargin + 1000, true }
		}},
		{"the phone's day through the relay is used up", RefusedRelay, func(l *bufLab, _ *sender) {
			g, _ := l.computer.v.S.device(l.own.Device().Public().(ed25519.PublicKey), time.Now())
			g.RelayDay = 0
			if err := l.computer.v.S.Write(l.computer.v.S.Path(g.ID, ".grant"), g); err != nil {
				l.t.Fatal(err)
			}
			l.computer.start()
		}},
		{"its time is over", push.BufferOver, func(*bufLab, *sender) {
			time.Sleep(GrantDevLife) //realclock: in the bubble that runs this
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newBufLab(t, ForPhones{On: true})
				s := l.sender("ana")
				c.do(l, s)
				was := len(l.computer.sealed())
				a := s.leaving(sourceOf(t, files))
				got, err := a.Run(t.Context())
				if no, _ := errors.AsType[push.BufferRefusal](err); string(no) != c.why {
					t.Errorf("%+v, %v", got, err)
				}
				if n := len(l.computer.sealed()); n != was {
					t.Errorf("%d items stay of it", n-was)
				}
			})
		})
	}
}

// TestAnItemsTimeEnds: what no phone fetched is deleted when its time is over,
// though the phone had begun, and its part goes from the phone too; a part whose
// sender went away is deleted alone; what the phone collected leaves nothing for
// good.
func TestAnItemsTimeEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true, Days: 9})
		s, cut := l.sender("ana"), l.sender("ben")
		files := map[string]string{"a": random(2 << 20)}
		if _, err := s.leave(files); err != nil {
			t.Fatal(err)
		}
		cut.cut = 500_000
		a := cut.leaving(sourceOf(t, map[string]string{"b": random(1 << 20)}))
		a.Open = func(context.Context, phonebuffer.Deposit, []byte, int64) (push.Conn, error) {
			c, err := l.computer.open(false, cut.cut)
			cut.cut = 1 // then it is gone
			return c, err
		}
		if _, err := a.Run(t.Context()); err == nil {
			t.Fatal("nothing was cut")
		}
		all, _ := filepath.Glob(filepath.Join(l.computer.v.Waiting.root(), "*", "sealed"))
		if len(all) != 2 {
			t.Fatalf("%d items", len(all))
		}
		for _, p := range all { // the disk's clock is not the test's
			if err := os.Chtimes(p, time.Now(), time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		l.cut = 900_000
		_ = l.collect()
		l.cut = 0
		if es, _ := os.ReadDir(filepath.Join(l.phone.dir, "fetched")); len(es) != 1 {
			t.Fatalf("the phone has %d parts", len(es))
		}
		sweep := func(after time.Duration) {
			t.Helper()
			time.Sleep(after)
			if err := l.computer.v.Waiting.Sweep(); err != nil {
				t.Fatal(err)
			}
		}
		sweep(GrantPart + time.Hour)
		if n := l.computer.sealed(); len(n) != 1 || n[0] < 2<<20 {
			t.Fatalf("a week later: %v", n)
		}
		sweep(9*24*time.Hour - GrantPart - 2*time.Hour)
		if n := l.computer.sealed(); len(n) != 1 {
			t.Fatal("it went before its time")
		}
		if r, err := s.leave(files); err != nil || r.Ends == 0 {
			t.Fatalf("%+v, %v", r, err)
		}
		time.Sleep(2 * time.Hour)
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		if n := l.phone.landed(); len(n) != 0 {
			t.Error("it was fetched after its time")
		}
		sweep(0)
		if n := l.computer.sealed(); len(n) != 0 {
			t.Error("it is there after its time")
		}
		if es, _ := os.ReadDir(filepath.Join(l.phone.dir, "fetched")); len(es) != 0 {
			t.Error("its part stays on the phone")
		}
		sweep(2 * waitingSweep)
		if es, _ := os.ReadDir(l.computer.v.Waiting.root()); len(es) != 0 {
			t.Errorf("%d items leave something for good", len(es))
		}
		if r, err := s.leave(files); err != nil || r.Ends != time.Now().Unix()+9*86400 { // a new item
			t.Fatalf("%+v, %v", r, err)
		}
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		l.phone.once(files)
	})
}

// TestTheSwitchGoesOffWhileItemsWait: nothing new is taken, and the phone still
// fetches what is there.
func TestTheSwitchGoesOffWhileItemsWait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		files := map[string]string{"a": "a"}
		if _, err := s.leave(files); err != nil {
			t.Fatal(err)
		}
		if err := l.computer.v.S.SetForPhones(ForPhones{}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.leave(map[string]string{"b": "b"}); !errors.Is(err, push.BufferRefusal(push.BufferOff)) {
			t.Errorf("another: %v", err)
		}
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		if l.grant != nil {
			t.Error("the phone still names this computer to senders")
		}
		l.phone.once(files)
	})
}

// TestAnEndDeletesWhatIsThere: the phone removes a sender whose items wait: they
// are deleted, a part of the sender does not become an item, and it hears why;
// what others left, and what it leaves under a later authorisation, stays. A
// computer that was killed in the middle deletes the rest when it is told again.
func TestAnEndDeletesWhatIsThere(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s, ben := l.sender("ana"), l.sender("ben")
		one := map[string]string{"a": "a"}
		for _, f := range []map[string]string{{"c": "c"}, one} {
			s.kept = nil
			if _, err := s.leave(f); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := ben.leave(map[string]string{"d": "d"}); err != nil {
			t.Fatal(err)
		}
		// The end comes between the last byte and the moment that it is an item.
		left := s.kept
		s.kept = nil
		phone := l.own.Device().Public().(ed25519.PublicKey)
		end := phonebuffer.Request{Sender: s.pub(), Until: time.Now().Unix()}
		l.computer.v.Waiting.Wrote = func(step string) error {
			switch step {
			case "sync":
				if err := l.computer.v.Waiting.end(phone, end); !errors.Is(err, errKilled) {
					t.Errorf("not killed: %v", err)
				}
			case "forget":
				return errKilled
			}
			return nil
		}
		if _, err := s.leave(map[string]string{"b": "b"}); !errors.Is(err, push.BufferRefusal(push.BufferEnded)) {
			t.Errorf("after the end: %v", err)
		}
		l.computer.v.Waiting.Wrote = nil
		time.Sleep(2 * time.Second)
		l.notice(s) // paired again: this one is good
		again := map[string]string{"e": "e"}
		s.kept = nil
		if _, err := s.leave(again); err != nil {
			t.Fatal(err)
		}
		if err := l.computer.v.Waiting.end(phone, end); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * waitingSweep)
		if err := l.computer.v.Waiting.Sweep(); err != nil {
			t.Fatal(err)
		}
		if n := l.computer.sealed(); len(n) != 1 && len(n) != 2 {
			t.Errorf("%d items", len(n))
		}
		s.kept = left
		if _, err := s.leave(one); !errors.Is(err, push.BufferRefusal(push.BufferEnded)) {
			t.Errorf("offered again: %v", err)
		}
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		l.phone.once(map[string]string{"d": "d", "e": "e"})
	})
}

// TestAPhoneTakesLeaveOfItsComputer: it has all that waited, what came in during
// that too, and the computer takes nothing more for it: not from a sender that
// begins, not from one that is at it. A phone that stays goes on as before.
func TestAPhoneTakesLeaveOfItsComputer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s, big := l.sender("ana"), l.sender("ben")
		e, _, _ := big.itemFor(1 << 20)
		c, _, err := big.offers(e)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.leave(map[string]string{"a": "a"}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		p, told := l.collector(), false
		p.Leave = true
		p.Told = func(SenderEnd) { told = true }
		p.Waits = func(map[string]int, map[string]int, bool) { // it has seen all that waits, and says so next
			if s.kept != nil {
				s.kept = nil
				if _, err := s.leave(map[string]string{"b": "b"}); err != nil {
					t.Error(err)
				}
				s.kept = nil
			}
		}
		if err := p.Run(t.Context()); err != nil || !told {
			t.Fatalf("%v, told %t", err, told)
		}
		l.phone.once(map[string]string{"a": "a", "b": "b"})
		s.kept = nil
		if _, err := s.leave(map[string]string{"c": "c"}); !errors.Is(err, push.BufferRefusal(push.BufferEnded)) {
			t.Errorf("a sender then: %v", err)
		}
		if w := l.computer.v.S.Waits(time.Now()); len(w) != 0 {
			t.Errorf("%+v waits", w)
		}
		if _, err := push.ReadBufferWord(c); err == nil {
			t.Error("one that was at it goes on")
		}
		time.Sleep(2 * time.Second)
		l.notice(s)
		if _, err := s.leave(map[string]string{"d": "d"}); err != nil {
			t.Errorf("it stayed: %v", err)
		}
	})
}

// TestWhatStillWaitsIsCounted: the phone knows how much of each sender it did not
// get.
func TestWhatStillWaitsIsCounted(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s, ben := l.sender("ana"), l.sender("ben")
		for _, n := range []int{1 << 20, 1<<20 + 1} {
			s.kept = nil
			if _, err := s.leave(map[string]string{"a": random(n)}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := ben.leave(map[string]string{"b": "b"}); err != nil {
			t.Fatal(err)
		}
		l.phone.free = func(string) (int64, bool) { return 1 << 20, true }
		var got map[string]int
		run := func(want map[string]int) {
			t.Helper()
			c := l.collector()
			c.Waits = func(n, _ map[string]int, all bool) {
				if got = n; !all {
					t.Error("it does not know all")
				}
			}
			if err := c.Run(t.Context()); err != nil && !errors.Is(err, ErrNoRoom) {
				t.Fatal(err)
			}
			if !maps.Equal(got, want) {
				t.Errorf("%v wait, want %v", got, want)
			}
		}
		run(map[string]int{hex.EncodeToString(s.pub()): 2})
		l.phone.free = nil
		// Cut once one of them is in place, before the computer hears of it.
		cut := errors.New("cut")
		c := l.collector()
		c.Wrote = func(step string) error {
			if step == "sign" {
				return cut
			}
			return nil
		}
		c.Waits = func(n, got map[string]int, all bool) {
			if one := (map[string]int{hex.EncodeToString(s.pub()): 1}); all || !maps.Equal(n, one) || !maps.Equal(got, one) {
				t.Errorf("cut: %v seen, %v here, all %t", n, got, all)
			}
		}
		if err := c.Run(t.Context()); !errors.Is(err, cut) {
			t.Fatal(err)
		}
		run(map[string]int{})
		run(map[string]int{})
	})
}

// TestTheDisksFloor: an item is refused when it would leave too little, a copy of
// it counted too, and also when the disk fills up while it comes; and what is
// there stays.
func TestTheDisksFloor(t *testing.T) {
	t.Parallel()
	const size = 3 << 20
	for name, c := range map[string]struct {
		keep  bool
		spare int64 // above the floor
		full  bool
	}{
		"room":           {spare: 7 << 20},
		"none":           {spare: 1 << 20, full: true},
		"for no copy":    {keep: true, spare: 5 << 20, full: true},
		"for a copy too": {keep: true, spare: 7 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newBufLab(t, ForPhones{On: true, Keep: c.keep})
				s := l.sender("ana")
				if _, err := s.leave(map[string]string{"before": "it"}); err != nil {
					t.Fatal(err)
				}
				l.computer.v.Waiting.Free = func(string) (int64, bool) { return freeMargin + c.spare, true }
				s.kept = nil
				_, err := s.leave(map[string]string{"a": random(size)})
				if full := errors.Is(err, push.BufferRefusal(push.BufferFull)); full != c.full || !full && err != nil {
					t.Errorf("%v", err)
				}
				if n := len(l.computer.sealed()); n != map[bool]int{true: 1, false: 2}[c.full] {
					t.Errorf("%d items", n)
				}
			})
		})
	}
}

// TestAPhoneWithNoRoom: it takes nothing that does not fit, says so, takes what
// does, and the computer keeps the rest.
func TestAPhoneWithNoRoom(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s, b := l.sender("ana"), l.sender("ben")
		small := map[string]string{"b": "b"}
		if _, err := s.leave(map[string]string{"a": random(1 << 20)}); err != nil {
			t.Fatal(err)
		}
		if _, err := b.leave(small); err != nil {
			t.Fatal(err)
		}
		l.phone.free = func(string) (int64, bool) { return 1 << 20, true }
		if err := l.collect(); !errors.Is(err, ErrNoRoom) {
			t.Errorf("no room: %v", err)
		}
		l.phone.once(small)
		if n := l.computer.sealed(); len(n) != 1 {
			t.Errorf("%d items", len(n))
		}
		l.phone.free = nil
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		if n := l.phone.landed(); len(n) != 2 {
			t.Errorf("%d files", len(n))
		}
	})
}

// TestAnotherPhoneGetsNothing: another device of the inbox, and one that has no
// pairing any more, are handed no item.
func TestAnotherPhoneGetsNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		if _, err := s.leave(map[string]string{"a": "a"}); err != nil {
			t.Fatal(err)
		}
		mine := l.own
		l.own = push.NewSecret()
		if err := l.collect(); err == nil {
			t.Error("a stranger is answered")
		}
		l.computer.pair("tablet", l.own.Device().Public().(ed25519.PublicKey))
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		if n := l.phone.landed(); len(n) != 0 {
			t.Error("another device has the file")
		}
		c := l.collector()
		conn, err := l.computer.open(false, 0)
		if err != nil {
			t.Fatal(err)
		}
		q := asking{Conn: conn}
		if err := c.To.OpenBuffer(q, push.BufferFetch); err != nil {
			t.Fatal(err)
		}
		if _, err := push.ReadBufferWord(q); err != nil {
			t.Fatal(err)
		}
		_, id, _ := phonebuffer.OpenItem(s.kept.Envelope)
		if _, err := q.word(phonebuffer.Request{Op: phonebuffer.OpFetch, Item: id[:]}); !errors.Is(err, push.BufferRefusal(push.BufferGone)) {
			t.Errorf("by its name: %v", err)
		}
		_ = conn.Close()
		l.own = mine
		g, _ := l.computer.v.S.device(mine.Device().Public().(ed25519.PublicKey), time.Now())
		if _, _, err := l.computer.v.S.Revoke(g.ID, time.Now()); err != nil { // the phone is lost
			t.Fatal(err)
		}
		if err := l.collect(); err == nil || len(l.phone.landed()) != 0 {
			t.Errorf("the lost phone is answered: %v", err)
		}
	})
}

// TestAComputerFromBeforeThis: neither a sender nor the phone gets an answer,
// and both learn it as that.
func TestAComputerFromBeforeThis(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		l.computer.v.Waiting = nil
		if _, err := s.leave(map[string]string{"a": "a"}); !errors.Is(err, push.ErrNoBuffer) {
			t.Errorf("a sender: %v", err)
		}
		if err := l.collect(); !errors.Is(err, push.ErrNoBuffer) {
			t.Errorf("the phone: %v", err)
		}
	})
}

// TestTheSameFilesComeOnce: files that wait at the computer come to the phone by
// themselves too, before, after, and as the phone was killed between putting them
// in place and its note of it.
func TestTheSameFilesComeOnce(t *testing.T) {
	t.Parallel()
	files := map[string]string{"a": random(300_000), "b": "b"}
	var runs atomic.Uint32
	straight := func(l *bufLab, s *sender) error {
		src := sourceOf(l.t, files)
		to := push.Grant{Address: l.phone.at.Address, Device: s.key, Secret: []byte("ana's")}
		k, err := to.Transfer(src.Manifest, [8]byte{byte(runs.Add(1))}, 1)
		if err != nil {
			return err
		}
		c, err := l.phone.open(false, 0)
		if err != nil {
			return err
		}
		defer c.Close() //nolint:errcheck
		if err := to.Begin(c, k); err != nil {
			return err
		}
		a, _, err := src.ServeContext(l.t.Context(), c.(*line), xfer.Serving{})
		if err == nil && !a.OK {
			err = &xfer.Refusal{Word: a.Refused, Message: a.Message}
		}
		return err
	}
	for name, do := range map[string]func(*bufLab, *sender) error{
		"by itself first": func(l *bufLab, s *sender) error { return errors.Join(straight(l, s), l.collect()) },
		"as an item first": func(l *bufLab, s *sender) error {
			err := l.collect()
			if no, _ := errors.AsType[*xfer.Refusal](straight(l, s)); no == nil || no.Word != RefusedBusy {
				l.t.Errorf("sent too: %v", no)
			}
			return errors.Join(err, straight(l, s)) // asked again: they are here
		},
		"killed before the note": func(l *bufLab, s *sender) error {
			l.phone.kill = func(step string) bool { return step == "sign" }
			if err := l.collect(); !errors.Is(err, errKilled) {
				l.t.Errorf("not killed: %v", err)
			}
			g, _ := l.phone.v.S.device(s.pub(), time.Now())
			st, err := l.phone.v.S.State(g.ID)
			for _, x := range st.Transfers {
				x.Landed = false
			}
			err = errors.Join(err, l.phone.v.S.Write(l.phone.v.S.Path(g.ID, ".state"), st))
			l.phone.kill = nil
			l.phone.start()
			return errors.Join(err, l.collect())
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newBufLab(t, ForPhones{On: true})
				s := l.sender("ana")
				if _, err := s.leave(files); err != nil {
					t.Fatal(err)
				}
				if err := do(l, s); err != nil {
					t.Fatal(err)
				}
				l.phone.once(files)
				if n := l.computer.sealed(); len(n) != 0 {
					t.Errorf("%d items stay", len(n))
				}
			})
		})
	}
}

// TestADamagedItemIsNeverConfirmed: bytes that changed at the computer are not
// put in place, and it is not told that the phone has them.
func TestADamagedItemIsNeverConfirmed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		if _, err := s.leave(map[string]string{"a": random(300_000)}); err != nil {
			t.Fatal(err)
		}
		_, id, _ := phonebuffer.OpenItem(s.kept.Envelope)
		f, err := os.OpenFile(l.computer.v.Waiting.at(id, "sealed"), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 1)
		if _, err := f.ReadAt(b, 200_000); err != nil {
			t.Fatal(err)
		}
		b[0] ^= 1
		if _, err := f.WriteAt(b, 200_000); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if err := l.collect(); err == nil {
			t.Error("it was taken")
		}
		if n := l.phone.landed(); len(n) != 0 || len(l.computer.sealed()) != 1 {
			t.Error("a damaged file is in place, or the item is gone")
		}
	})
}

// TestOnlyThePhonesReceiptEndsAnItem: the computer deletes nothing on a receipt
// that the phone did not sign, whoever shows it.
func TestOnlyThePhonesReceiptEndsAnItem(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		if _, err := s.leave(map[string]string{"a": "a"}); err != nil {
			t.Fatal(err)
		}
		i, id, _ := phonebuffer.OpenItem(s.kept.Envelope)
		r, err := phonebuffer.SignReceipt(l.own.Device(), s.kept.Envelope, i.Size, [32]byte(i.Hash), false, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r[0] ^= 1
		conn, err := l.computer.open(false, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close() //nolint:errcheck
		q := asking{Conn: conn}
		if err := l.collector().To.OpenBuffer(q, push.BufferFetch); err != nil {
			t.Fatal(err)
		}
		if _, err := push.ReadBufferWord(q); err != nil {
			t.Fatal(err)
		}
		if _, err := q.word(phonebuffer.Request{Op: phonebuffer.OpConfirm, Item: id[:], Receipt: r}); !errors.Is(err, push.BufferRefusal(push.BufferOther)) {
			t.Errorf("it is told %v", err)
		}
		if n := l.computer.sealed(); len(n) != 1 {
			t.Errorf("%d items", len(n))
		}
	})
}

// TestWhatAPhoneLostIsFetchedAgain: bytes in the middle of a part that a crash
// lost: all of it comes again, and lands.
func TestWhatAPhoneLostIsFetchedAgain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		files := map[string]string{"a": random(2 << 20)}
		if _, err := s.leave(files); err != nil {
			t.Fatal(err)
		}
		l.cut = 1 << 20
		_ = l.collect()
		l.cut = 0
		parts, _ := filepath.Glob(filepath.Join(l.phone.dir, "fetched", "*"))
		if len(parts) != 1 {
			t.Fatalf("%d parts", len(parts))
		}
		f, err := os.OpenFile(parts[0], os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt(make([]byte, 4096), 500_000); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		l.phone.once(files)
	})
}

// itemFor is the envelope of an item that s makes for the phone, of size bytes that
// nobody has.
func (s *sender) itemFor(size int64) ([]byte, phonebuffer.Item, phonebuffer.ID) {
	s.l.t.Helper()
	d, err := phonebuffer.OpenDeposit(s.notice, s.l.own.Device().Public().(ed25519.PublicKey))
	if err != nil {
		s.l.t.Fatal(err)
	}
	var key [phonebuffer.KeySize]byte
	e, err := phonebuffer.NewItem(s.key, d, size, [32]byte{}, time.Now(), key)
	if err != nil {
		s.l.t.Fatal(err)
	}
	i, id, err := phonebuffer.OpenItem(e)
	if err != nil {
		s.l.t.Fatal(err)
	}
	return e, i, id
}

// offers opens a session that leaves the item of e, up to the computer's word.
func (s *sender) offers(e []byte) (push.Conn, push.BufferWord, error) {
	s.l.t.Helper()
	return s.offersOn(&counted{n: new(int)}, e)
}

// offersOn is offers on a session that c counts.
func (s *sender) offersOn(c *counted, e []byte) (push.Conn, push.BufferWord, error) {
	s.l.t.Helper()
	var err error
	if c.Conn, err = s.l.computer.open(false, 0); err != nil {
		s.l.t.Fatal(err)
	}
	to := push.Grant{Address: s.l.computer.at.Address, Device: s.key}
	if err := errors.Join(to.OpenBuffer(c, push.BufferPut), push.WriteBuffer(c, s.notice), push.WriteBuffer(c, e)); err != nil {
		s.l.t.Fatal(err)
	}
	w, err := push.ReadBufferWord(c)
	return c, w, err
}

// TestASenderCannotKeepOthersOut: half of the places where items come in are left
// to others; a session that hardly brings anything ends, and so does each of a
// sender that the phone ends; and its records leave room for others', and go when
// their time here is over, whatever end it wrote.
func TestASenderCannotKeepOthersOut(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true, Days: 3})
		s, ben := l.sender("ana"), l.sender("ben")
		var open []push.Conn
		for n := range waitingComes / 2 {
			e, _, _ := s.itemFor(1 << 20)
			c, _, err := s.offers(e)
			if err != nil {
				t.Fatalf("session %d: %v", n, err)
			}
			open = append(open, c)
		}
		e, _, _ := s.itemFor(1 << 20)
		if c, _, err := s.offers(e); !errors.Is(err, push.BufferRefusal(push.BufferBusy)) {
			t.Errorf("one more: %v", err)
		} else {
			_ = c.Close()
		}
		if _, err := ben.leave(map[string]string{"b": "b"}); err != nil {
			t.Errorf("another sender: %v", err)
		}
		began := time.Now()
		go func() { _, _ = io.Copy(io.Discard, open[0]) }() // it hears how far it is
		for time.Since(began) < time.Hour {
			if _, err := open[0].Write([]byte{0}); err != nil {
				break
			}
			time.Sleep(20 * time.Second)
		}
		if d := time.Since(began); d > 2*waitingQuiet {
			t.Errorf("a slow session lasts %v", d)
		}
		c, _, err := s.offers(e)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.computer.v.Waiting.end(l.own.Device().Public().(ed25519.PublicKey), phonebuffer.Request{Sender: s.pub(), Until: time.Now().Unix()}); err != nil {
			t.Fatal(err)
		}
		began = time.Now()
		if _, err := push.ReadBufferWord(c); err == nil || time.Since(began) > time.Second {
			t.Errorf("an ended sender's session goes on: %v after %v", err, time.Since(began))
		}
		for _, c := range open {
			_ = c.Close()
		}

		w := l.computer.v.Waiting
		cy := l.sender("cy")
		for range waitingOwn {
			e, _, id := cy.itemFor(1000)
			if err := errors.Join(os.MkdirAll(w.dir(id), 0o700), os.WriteFile(w.at(id, "envelope"), e, 0o600),
				os.WriteFile(w.at(id, "state"), fmt.Appendf(nil, `{"at":1,"ends":%d,"gone":"receipt"}`, time.Now().Add(time.Hour).Unix()), 0o600)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := cy.leave(map[string]string{"c": "c"}); !errors.Is(err, push.BufferRefusal(push.BufferFull)) {
			t.Errorf("a sender with many records: %v", err)
		}
		if _, err := ben.leave(map[string]string{"d": "d"}); err != nil {
			t.Errorf("another sender then: %v", err)
		}
		time.Sleep(time.Hour)
		if err := w.Sweep(); err != nil {
			t.Fatal(err)
		}
		if es, _ := os.ReadDir(w.root()); len(es) > 10 {
			t.Errorf("%d records stay", len(es))
		}
	})
}

// TestAnItemThatLandedMeanwhile: a session that waited while an earlier one of
// the same item ended is told what became of it, and begins nothing.
func TestAnItemThatLandedMeanwhile(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		if _, err := s.leave(map[string]string{"a": "a"}); err != nil {
			t.Fatal(err)
		}
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		d, _ := phonebuffer.OpenDeposit(s.notice, l.own.Device().Public().(ed25519.PublicKey))
		i, id, _ := phonebuffer.OpenItem(s.kept.Envelope)
		if _, _, whole, why, err := l.computer.v.Waiting.begin(t.Context(), d, s.kept.Envelope, i, id); !whole || why != "" || err != nil {
			t.Errorf("it comes again: %t, %s, %v", whole, why, err)
		}
	})
}

// TestAnItemComesOnceOverANewPairing: the phone put it in place and could not say
// so; then it and the sender are paired again.
func TestAnItemComesOnceOverANewPairing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		files := map[string]string{"a": "a"}
		if _, err := s.leave(files); err != nil {
			t.Fatal(err)
		}
		l.phone.kill = func(step string) bool { return step == "sign" }
		if err := l.collect(); !errors.Is(err, errKilled) {
			t.Fatalf("not killed: %v", err)
		}
		l.phone.kill = nil
		l.phone.start()
		g, _ := l.phone.v.S.device(s.pub(), time.Now())
		if _, _, err := l.phone.v.S.Revoke(g.ID, time.Now()); err != nil {
			t.Fatal(err)
		}
		l.phone.pair("ana", s.pub())
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		l.phone.once(files)
		if n := l.computer.sealed(); len(n) != 0 {
			t.Errorf("%d items stay", len(n))
		}
	})
}

// TestACopyIsNotThePhones: what the phone itself may send to the computer does not
// bound the copies of what others sent to it.
func TestACopyIsNotThePhones(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true, Keep: true})
		s := l.sender("ana")
		g, _ := l.computer.v.S.device(l.own.Device().Public().(ed25519.PublicKey), time.Now())
		g.Transfer, g.Space = 1000, 1000
		if err := l.computer.v.S.Write(l.computer.v.S.Path(g.ID, ".grant"), g); err != nil {
			t.Fatal(err)
		}
		files := map[string]string{"a": random(100_000)}
		if _, err := s.leave(files); err != nil {
			t.Fatal(err)
		}
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		l.phone.once(files)
		l.computer.once(files)
	})
}

// counted counts what is read.
type counted struct {
	push.Conn
	n *int
}

func (c *counted) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	*c.n += n
	return n, err
}

// silent is a computer's session until left bytes were read, and then says nothing,
// takes what comes, and never ends.
type silent struct {
	push.Conn
	left int
	over chan struct{}
	once sync.Once
}

func (c *silent) Read(b []byte) (int, error) {
	if c.left <= 0 {
		<-c.over
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Read(b[:min(len(b), c.left)])
	c.left -= n
	return n, err
}

func (c *silent) Write(b []byte) (int, error) {
	_, _ = c.Conn.Write(b)
	return len(b), nil
}

func (c *silent) Close() error { c.once.Do(func() { close(c.over) }); return c.Conn.Close() }
func (c *silent) Reset() error { return c.Close() }

// TestASilentComputerEndsASession: neither the phone nor a sender waits for ever
// for one that stops in the middle.
func TestASilentComputerEndsASession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		a := s.leaving(sourceOf(t, map[string]string{"a": random(2 << 20)}))
		opens, sentFirst := 0, 0
		e, _, _ := s.itemFor(1000)
		c, _, err := s.offersOn(&counted{n: &sentFirst}, e)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		a.Open = func(context.Context, phonebuffer.Deposit, []byte, int64) (push.Conn, error) {
			c, err := l.computer.open(false, 0)
			if opens++; opens == 1 && err == nil {
				c = &silent{Conn: c, left: sentFirst, over: make(chan struct{})}
			}
			return c, err
		}
		began := time.Now()
		if _, err := a.Run(t.Context()); err != nil || opens < 2 || time.Since(began) > 2*phoneQuiet {
			t.Fatalf("%v, %d sessions, %v", err, opens, time.Since(began))
		}
		phone := l.collector()
		phone.Open = func(context.Context, phonebuffer.ID, int64) (push.Conn, error) {
			c, err := l.computer.open(false, 0)
			return &silent{Conn: c, left: 1 << 20, over: make(chan struct{})}, err
		}
		began = time.Now()
		if err := phone.Run(t.Context()); err == nil || time.Since(began) > 2*phoneQuiet {
			t.Errorf("the phone: %v after %v", err, time.Since(began))
		}
	})
}

// TestASenderHearsThatThePhoneIsGone: its item is there, and the phone is not
// paired with that computer any more: nobody can fetch it.
func TestASenderHearsThatThePhoneIsGone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newBufLab(t, ForPhones{On: true})
		s := l.sender("ana")
		files := map[string]string{"a": "a"}
		if _, err := s.leave(files); err != nil {
			t.Fatal(err)
		}
		g, _ := l.computer.v.S.device(l.own.Device().Public().(ed25519.PublicKey), time.Now())
		if _, _, err := l.computer.v.S.Revoke(g.ID, time.Now()); err != nil {
			t.Fatal(err)
		}
		if r, err := s.leave(files); !errors.Is(err, push.BufferRefusal(push.BufferEnded)) {
			t.Errorf("%+v, %v", r, err)
		}
	})
}

// zeros is a sparse file.
type zeros int64

func (z zeros) ID() string                     { return "zeros" }
func (z zeros) Stat() (int64, int64, error)    { return int64(z), 1_700_000_000_000_000_000, nil }
func (z zeros) Open() (xfer.FileReader, error) { return z, nil }
func (z zeros) Close() error                   { return nil }
func (z zeros) ReadAt(b []byte, off int64) (int, error) {
	n := int(min(int64(len(b)), int64(z)-off))
	if clear(b[:n]); n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

// TestAFileOver4GiB: sizes and offsets past 32 bits, cut on both ways. It writes
// 13 GB, so it runs only when NFLTR_TEST_4GIB is set.
func TestAFileOver4GiB(t *testing.T) {
	t.Parallel()
	if os.Getenv("NFLTR_TEST_4GIB") == "" {
		t.Skip("NFLTR_TEST_4GIB is not set: it writes 13 GB")
	}
	synctest.Test(t, func(t *testing.T) {
		const size = 4<<30 + 5
		l := newBufLab(t, ForPhones{On: true})
		l.computer.share = true
		s := l.sender("ana")
		src, err := xfer.NewSourceFiles([]xfer.Item{{Path: "big", File: zeros(size)}}, "")
		if err != nil {
			t.Fatal(err)
		}
		a, opens := s.leaving(src), 0
		a.Open = func(context.Context, phonebuffer.Deposit, []byte, int64) (push.Conn, error) {
			if opens++; opens == 1 {
				return l.computer.open(false, 4<<30-1<<20)
			}
			return l.computer.open(false, 0)
		}
		if _, err := a.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		l.cut = 4 << 30
		if err := l.collect(); err == nil {
			t.Error("nothing was cut")
		}
		l.cut = 0
		if err := l.collect(); err != nil {
			t.Fatal(err)
		}
		n := 0
		_ = filepath.WalkDir(l.phone.root(), func(p string, e fs.DirEntry, _ error) error {
			if fi, err := e.Info(); err == nil && e.Name() == "big" && fi.Size() == size {
				n++
			}
			return nil
		})
		if n != 1 || len(l.computer.sealed()) != 0 {
			t.Errorf("%d files, %d items stay", n, len(l.computer.sealed()))
		}
	})
}
