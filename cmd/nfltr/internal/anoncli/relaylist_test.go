// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// shippedList is the built-in list as shipped; the package's tests run on
// a built-in list that reaches no real relay.
var shippedList = builtinList

func init() {
	builtinList = relaylist.List{Seq: 1, Epoch: 1, CodeRelayDigits: 2, Relays: []relaylist.Relay{{ID: 1, URL: "https://127.0.0.1:1", Region: "de", Weight: 1, Pin: testPin}}}
}

var listT0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// testPin is a pin of the right form that no relay's key has.
var testPin = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

// fakePins are the fake relays' key pins by host (newFakeRelay): rl pins
// a listed fake relay as its signed entry would.
var fakePins sync.Map

// listServer serves a signed list (a throwaway root delegating to a
// fleet key) and counts the fetches.
type listServer struct {
	root  ed25519.PrivateKey
	fleet ed25519.PrivateKey
	del   []byte
	mu    sync.Mutex
	file  []byte
	code  int
	hits  int
	clock time.Time
	plans []byte // the plans file served beside the list (nil: 404)
}

// newListServer pins a throwaway root, points the list URL, cache dir and
// clock at the test, and serves l (at epoch 1).
func newListServer(t *testing.T, l relaylist.List) *listServer {
	t.Helper()
	s, pub, h := startList(t, l)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	s.point(t, srv.URL, pub)
	return s
}

// simListServer is newListServer on t's in-memory network (simNet), for a
// test in a synctest bubble: the list is fetched there (listClient).
func simListServer(t *testing.T, l relaylist.List) *listServer {
	t.Helper()
	s, pub, h := startList(t, l)
	n := simNet(t)
	ln, err := n.Listen("list.sim:80")
	must(t, err)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: time.Minute}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	hc := n.HTTPClient()
	hc.Timeout = listHTTP.Timeout
	tenv(t).listClient = hc
	s.point(t, "http://list.sim:80", pub)
	return s
}

// startList is the list server's state serving l and its handler, under
// a throwaway root (pub).
func startList(t *testing.T, l relaylist.List) (*listServer, ed25519.PublicKey, http.Handler) {
	t.Helper()
	pub, root, err := ed25519.GenerateKey(nil)
	must(t, err)
	s := &listServer{root: root, code: http.StatusOK, clock: listT0}
	s.rotate(t, 1)
	s.set(t, l)
	return s, pub, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.URL.Path == "/plans.v1.json" {
			if s.plans == nil {
				w.WriteHeader(http.StatusNotFound)
			}
			_, _ = w.Write(s.plans)
			return
		}
		s.hits++
		w.WriteHeader(s.code)
		_, _ = w.Write(s.file)
	})
}

// point has t's env fetch the list at base, under root pub, with the
// test's cache dir and clock.
func (s *listServer) point(t *testing.T, base string, pub ed25519.PublicKey) {
	te := tenv(t)
	te.listURL, te.rootKeys = base+"/relays.v2.json", []ed25519.PublicKey{pub}
	te.plans = &plansSource{e: te.env}
	te.listNow = func() time.Time { s.mu.Lock(); defer s.mu.Unlock(); return s.clock }
	te.relays = &relaySource{e: te.env, dir: t.TempDir()}
}

// rotate has the root delegate epoch to a new fleet key (13 months).
func (s *listServer) rotate(t *testing.T, epoch int64) {
	t.Helper()
	pub, fleet, err := ed25519.GenerateKey(nil)
	must(t, err)
	d, err := relaylist.SignDelegation(s.root, relaylist.Delegation{FleetKey: pub, Epoch: epoch, Expires: listT0.Add(395 * 24 * time.Hour)})
	must(t, err)
	s.mu.Lock()
	s.fleet, s.del = fleet, d
	s.mu.Unlock()
}

// set serves l signed by the current fleet key, at its delegation's epoch
// when l names none.
func (s *listServer) set(t *testing.T, l relaylist.List) {
	t.Helper()
	s.mu.Lock()
	fleet, del := s.fleet, s.del
	s.mu.Unlock()
	if l.Epoch == 0 {
		var p struct{ Body []byte }
		must(t, json.Unmarshal(del, &p))
		d, err := relaylist.ParseDelegation(p.Body)
		must(t, err)
		l.Epoch = d.Epoch
	}
	b, err := json.Marshal(l)
	must(t, err)
	f, err := relaylist.SignList(fleet, del, b)
	must(t, err)
	s.mu.Lock()
	s.file = f
	s.mu.Unlock()
}

func (s *listServer) setRaw(b []byte, code int) {
	s.mu.Lock()
	s.file, s.code = b, code
	s.mu.Unlock()
}

func (s *listServer) advance(d time.Duration) { s.mu.Lock(); s.clock = s.clock.Add(d); s.mu.Unlock() }
func (s *listServer) fetches() int            { s.mu.Lock(); defer s.mu.Unlock(); return s.hits }

// list is a list of seq (epoch: the server's), expiring a day after listT0.
func list(seq int64, relays ...relaylist.Relay) relaylist.List {
	return relaylist.List{Seq: seq, Expires: listT0.Add(24 * time.Hour), CodeRelayDigits: 2, Relays: relays}
}

// rl is a listed relay at host, pinned to the fake relay's key there
// (else testPin).
func rl(id int, host string, weight int) relaylist.Relay {
	pin := testPin
	if p, ok := fakePins.Load(host); ok {
		pin = p.(string)
	}
	return relaylist.Relay{ID: id, URL: "https://" + host, Region: "de", Weight: weight, Pin: pin}
}

func current(t *testing.T) relaylist.List {
	t.Helper()
	return tenv(t).relays.current(tctx(t))
}

// TestShippedList: the built-in list is valid and relay n is
// ferry-r<n>.nfltr.xyz, the host nfltr before the list derived from a
// code's prefix.
func TestShippedList(t *testing.T) {
	t.Parallel()
	l := shippedList
	l.Expires = listT0
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, r := range l.Relays {
		if want := fmt.Sprintf("https://ferry-r%d.nfltr.xyz", r.ID); r.URL != want {
			t.Errorf("relay %d is %s, want %s", r.ID, r.URL, want)
		}
	}
}

func TestNoRootNoFetch(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	tenv(t).rootKeys = nil
	if got := current(t); got.Seq != builtinList.Seq || s.fetches() != 0 {
		t.Fatalf("no root pinned: seq %d, %d fetches", got.Seq, s.fetches())
	}
}

// TestListFetchedEveryUse (mutant list-no-refetch): every use fetches
// the list; the newest verified one is used.
func TestListFetchedEveryUse(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	if got := current(t); got.Seq != 10 || s.fetches() != 1 {
		t.Fatalf("seq %d, %d fetches", got.Seq, s.fetches())
	}
	current(t)
	s.set(t, list(11, rl(5, "a.example", 1)))
	if got := current(t); got.Seq != 11 || s.fetches() != 3 {
		t.Fatalf("seq %d after %d fetches, want 11 after 3 (one per use)", got.Seq, s.fetches())
	}
}

func TestTamperedListRefused(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	var f map[string]struct{ Body, Sig []byte }
	must(t, json.Unmarshal(s.file, &f))
	p := f["list"]
	p.Body = []byte(strings.Replace(string(p.Body), "a.example", "evil.example", 1))
	f["list"] = p
	b, _ := json.Marshal(f)
	s.setRaw(b, http.StatusOK)
	if got := current(t); got.Seq != builtinList.Seq {
		t.Fatalf("tampered list used: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(tenv(t).relays.dir, "relays.v2.json")); err == nil {
		t.Fatal("tampered list cached")
	}
}

// TestTamperedKeepsCached: a bad fetch after a good one keeps the good list.
func TestTamperedKeepsCached(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	current(t)
	s.setRaw([]byte(`{"delegation":{"body":"e30=","sig":"AAAA"},"list":{"body":"e30=","sig":"AAAA"}}`), http.StatusOK)
	if got := current(t); got.Seq != 10 || s.fetches() != 2 {
		t.Fatalf("seq %d, %d fetches", got.Seq, s.fetches())
	}
}

// TestExpiredHeldStaysInUse (mutants list-expired-dropped,
// list-cache-expiry): the held list stays in use past its expiry, also
// after a restart that reads it from disk; a fetched expired list never
// replaces it (nor becomes the first one held: the built-in list stands
// in); a newer unexpired one does.
func TestExpiredHeldStaysInUse(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	current(t)
	s.advance(30 * 24 * time.Hour) // the list expired long ago; the refetch serves the same
	if got := current(t); got.Seq != 10 {
		t.Fatalf("expired held list dropped: seq %d", got.Seq)
	}
	stale := list(11, rl(5, "stale.example", 1)) // newer, but expired when fetched
	s.set(t, stale)
	if r, _ := current(t).Lookup(5); r.Host() != "a.example" {
		t.Fatalf("a fetched expired list replaced the held one: %s", r.Host())
	}
	s.setRaw(nil, http.StatusBadGateway)
	tenv(t).relays = &relaySource{e: tenv(t).env, dir: tenv(t).relays.dir} // a restart, offline
	if got := current(t); got.Seq != 10 {
		t.Fatalf("after a restart the expired cached list is not used: seq %d", got.Seq)
	}
	fresh := list(12, rl(5, "b.example", 1))
	fresh.Expires = listT0.Add(31 * 24 * time.Hour)
	s.setRaw(nil, http.StatusOK)
	s.set(t, fresh)
	if r, _ := current(t).Lookup(5); r.Host() != "b.example" {
		t.Fatalf("a newer unexpired list was not taken: %s", r.Host())
	}

	s2 := newListServer(t, list(10, rl(5, "a.example", 1)))
	s2.advance(25 * time.Hour) // the only list there is was expired when first fetched
	if got := current(t); got.Seq != builtinList.Seq || s2.fetches() != 1 {
		t.Fatalf("an expired first fetch was taken: seq %d", got.Seq)
	}
}

// TestRollbackRefused: a lower seq, or the same seq again with other
// relays (a replay), never replaces the held list, also after a restart.
func TestRollbackRefused(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(20, rl(5, "new.example", 1)))
	current(t)
	for _, l := range []relaylist.List{list(10, rl(5, "old.example", 1)), list(20, rl(5, "other.example", 1))} {
		s.set(t, l)
		if r, _ := current(t).Lookup(5); r.Host() != "new.example" {
			t.Fatalf("seq %d replaced seq 20: %s", l.Seq, r.Host())
		}
	}
	// after a restart, the cached list is the floor
	tenv(t).relays = &relaySource{e: tenv(t).env, dir: tenv(t).relays.dir}
	if r, _ := current(t).Lookup(5); r.Host() != "new.example" {
		t.Fatalf("older list replaced the cached one: %s", r.Host())
	}
}

// TestRotation: the root delegates epoch 2 to a new fleet key; its list
// replaces the held one whatever its seq, and epoch 1's lists (the old
// fleet key, perhaps stolen) are refused from then on, also after a
// restart.
func TestRotation(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(20, rl(5, "a.example", 1)))
	current(t)
	old := s.file
	s.rotate(t, 2)
	s.set(t, list(1, rl(5, "b.example", 1)))
	if got := current(t); got.Epoch != 2 || got.Seq != 1 {
		t.Fatalf("epoch 2's list not taken: epoch %d seq %d", got.Epoch, got.Seq)
	}
	s.setRaw(old, http.StatusOK)
	tenv(t).relays = &relaySource{e: tenv(t).env, dir: tenv(t).relays.dir}
	if got := current(t); got.Epoch != 2 {
		t.Fatalf("epoch 1's list taken after rotation: epoch %d seq %d", got.Epoch, got.Seq)
	}
}

// TestNewerListCachedPastLeftoverTemp: a newer list is on disk (the
// rollback floor of the next start) also when a crash or another process
// left a temp file at the old fixed name relays.v2.json.tmp: the cache
// is written through atomicfile (its own temp, fsync, rename, directory
// fsync).
func TestNewerListCachedPastLeftoverTemp(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "old.example", 1)))
	current(t)
	must(t, os.Mkdir(tenv(t).relays.file()+".tmp", 0o700))
	s.set(t, list(20, rl(5, "new.example", 1)))
	if got := current(t); got.Seq != 20 {
		t.Fatalf("fetched %d, want 20", got.Seq)
	}
	s.setRaw(nil, http.StatusBadGateway)
	tenv(t).relays = &relaySource{e: tenv(t).env, dir: tenv(t).relays.dir}
	if got := current(t); got.Seq != 20 {
		t.Fatalf("after a restart the cache holds %d, want 20", got.Seq)
	}
}

// TestCachedWhenDown: a restart with the list host down uses the cache.
func TestCachedWhenDown(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	current(t)
	s.setRaw(nil, http.StatusBadGateway)
	tenv(t).relays = &relaySource{e: tenv(t).env, dir: tenv(t).relays.dir}
	if got := current(t); got.Seq != 10 {
		t.Fatalf("cache unused: %d", got.Seq)
	}
}

// TestListedRelayPinned (spec/RelayList.tla Dial; mutant list-unpinned):
// a listed relay that does not prove the identity key its list pins (its
// address now someone else's) gets nothing: the send ends saying so and
// what to do; pinned right, the same relay carries the share
// (TestListShareEndToEnd).
func TestListedRelayPinned(t *testing.T) {
	t.Parallel()
	f := newFakeRelay(t, anonshare.DefaultLimits)
	var seen atomic.Int64
	f.Seen = func(*http.Request) { seen.Add(1) }
	l := list(10, rl(7, f.Host, 100))
	l.Relays[0].Pin = testPin
	newListServer(t, l)
	s := newTerm(t, "", false)
	c := sendCmd([]string{tree(t)}, s.io)
	if c == 0 || !strings.Contains(s.err.String(), "did not prove the identity key the signed relay list pins for it") {
		t.Fatalf("send to a relay with another key: %d %s%s", c, s.out, s.err)
	}
	if n := seen.Load(); n != 0 {
		t.Fatalf("the relay with another key got %d requests", n)
	}
}

func TestWeightZeroNeverPicked(t *testing.T) {
	t.Parallel()
	newListServer(t, list(10, rl(5, "a.example", 1), rl(6, "drain.example", 0)))
	for range 1000 {
		if r, _ := pickRelay(tctx(t), nil, "", ""); r.ID != 5 {
			t.Fatalf("picked %d", r.ID)
		}
	}
	if h, err := resolveHops(tctx(t), "41706", ""); err != nil || len(h) != 1 || h[0] != (hop{"drain.example", 417, anonshare.At{Relay: 6, Digits: 2}}) {
		t.Fatalf("weight-0 relay not resolved: %v %v", h, err)
	}
}

func TestUnknownPrefixRefetch(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	current(t)
	s.set(t, list(11, rl(5, "a.example", 1), rl(9, "new.example", 1)))
	if h, err := resolveHops(tctx(t), "41709", ""); err != nil || len(h) != 1 || h[0].host != "new.example" || s.fetches() != 2 {
		t.Fatalf("relay 9: %v %v, %d fetches", h, err, s.fetches())
	}
	_, err := resolveHops(tctx(t), "41742", "")
	if _, ok := err.(ErrUnknownRelay); !ok || s.fetches() != 3 {
		t.Fatalf("relay 42: %v, %d fetches (want exactly one refetch)", err, s.fetches())
	}
	// the built-in list still resolves what no fetched list names
	if h, err := resolveHops(tctx(t), "41701", ""); err != nil || len(h) != 1 || h[0].host != "127.0.0.1:1" {
		t.Fatalf("built-in relay 1: %v %v", h, err)
	}
}

// TestNamedRelayNoFetch: a claim at a named relay splits the number as the
// list already held says, and a named listed relay's id comes from it,
// with no list fetch (the receive page's CSP allows none).
func TestNamedRelayNoFetch(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	if h, err := resolveHops(tctx(t), "41705", "lab.example"); err != nil || len(h) != 1 || h[0] != (hop{"lab.example", 417, anonshare.At{Relay: 5, Digits: 2}}) {
		t.Fatalf("41705 at lab.example: %v %v", h, err)
	}
	if at := namedAt(tctx(t), "127.0.0.1:1"); at != (anonshare.At{Relay: 1, Digits: 2}) {
		t.Fatalf("built-in relay 1: %+v", at)
	}
	if at := namedAt(tctx(t), "a.example"); at != (anonshare.At{Relay: 99, Digits: 2}) { // not fetched yet: the configured relay
		t.Fatalf("a.example before any fetch: %+v, want the configured relay's 99", at)
	}
	if s.fetches() != 0 {
		t.Fatalf("%d list fetches for a named relay, want none", s.fetches())
	}
}

// TestCodeNumber: the sender writes the channel, then its
// relay's listed id in the list's code_relay_digits digits; a relay on no
// list, the reserved all-nines id.
func TestCodeNumber(t *testing.T) {
	t.Parallel()
	newListServer(t, list(10, rl(5, "a.example", 1)))
	at := listedAt(tctx(t), 5)
	if n, err := codeNumber(at, 417); err != nil || n != "41705" || at != (anonshare.At{Relay: 5, Digits: 2}) {
		t.Fatalf("channel 417 at relay 5: %q %v %+v, want 41705", n, err, at)
	}
	if n, err := codeNumber(namedAt(tctx(t), "lab.example"), 417); err != nil || n != "41799" {
		t.Fatalf("channel 417 at a relay on no list: %q %v, want 41799", n, err)
	}
	if n, err := codeNumber(anonshare.At{Relay: 42, Digits: 1}, 417); err == nil {
		t.Fatalf("channel 417 at relay 42 in one digit: %q, want a refusal", n)
	}
}

// TestListShareEndToEnd: send without --relay picks the listed
// relay (weight 0 never), the code carries its id, and receive without
// --relay finds it through the list. In a bubble on the in-memory relay
// and list (it ran on loopback sockets and the real clock before, and
// failed once unexplained): a failure prints both terminals and every
// request the relay saw, at the bubble's time.
func TestListShareEndToEnd(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := simTLSRelay(t, "r7.sim", anonshare.DefaultLimits)
		var mu sync.Mutex
		var seen strings.Builder
		t0 := time.Now()
		f.Seen = func(r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			fmt.Fprintf(&seen, "  %v %s %s\n", time.Since(t0), r.Method, r.URL.Path)
		}
		relayLog := func() string { mu.Lock(); defer mu.Unlock(); return seen.String() }
		simListServer(t, list(10, simRL(7, f, 100), rl(8, "127.0.0.1:1", 0)))
		src := tree(t)
		s, code, _, sdone := startSend(t, []string{src}, false)
		if !regexp.MustCompile(`^[1-9][0-9]*07-`).MatchString(code) || !strings.Contains(s.out.String(), "nfltr receive "+code+" ") {
			t.Fatalf("code %q: %s", code, s.out)
		}
		to := t.TempDir()
		r := newTerm(t, "", false)
		if c := receiveCmd([]string{"--yes", "--to", to, code}, r.io); c != 0 {
			t.Fatalf("receive exit %d after %v:\nreceiver:\n%s%s\nsender:\n%s%s\nrelay saw:\n%s", c, time.Since(t0), r.out, r.err, s.out, s.err, relayLog())
		}
		if c := wait(t, sdone); c != 0 {
			t.Fatalf("send exit %d after %v:\nsender:\n%s%s\nreceiver:\n%s%s\nrelay saw:\n%s", c, time.Since(t0), s.out, s.err, r.out, r.err, relayLog())
		}
		same(t, src, filepath.Join(to, "photos"))
	})
}

func TestReceiveUnknownRelay(t *testing.T) {
	t.Parallel()
	newListServer(t, list(10, rl(5, "a.example", 1)))
	r := newTerm(t, "", false)
	if c := receiveCmd([]string{"--yes", "--to", t.TempDir(), "41742-orbit-velvet-canyon"}, r.io); c != 1 ||
		!strings.Contains(r.err.String(), "number 41742 names a share relay this nfltr does not know") || !strings.Contains(r.err.String(), "the code is still unused: run nfltr update, then nfltr receive again") {
		t.Fatalf("%d %s", c, r.err)
	}
}

// TestRootVerifiesPublished: the file published at listURL
// (testdata/relays.v2.json, a copy of it) verifies under the pinned root:
// root -> delegation -> list, and relay 1 is ferry-r1 pinned as the
// built-in list pins it.
func TestRootVerifiesPublished(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("testdata", "relays.v2.json"))
	if os.IsNotExist(err) {
		t.Skip("no v2 list is published yet: relay-list sign-delegation, then sign-list, publish it at " + defaultListURL + " and copy it to testdata/relays.v2.json")
	}
	must(t, err)
	l, _, err := relaylist.Verify(b, defaultRootKeys())
	must(t, err)
	if r, ok := l.Lookup(1); !ok || r.URL != "https://ferry-r1.nfltr.xyz" || r.Pin != relaylist.FerryR1Pin {
		t.Fatalf("relay 1 is %+v, want https://ferry-r1.nfltr.xyz pinned as the built-in list pins it", r)
	}
}
