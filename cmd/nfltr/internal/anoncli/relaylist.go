// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// The share relays come from a signed list (relay-core core/relaylist,
// spec/RelayList.tla): a share started
// without --relay picks one, and a code's number names its relay in it
// (its last code_relay_digits digits). The list is fetched on
// every use; a fetched list is taken only when it verifies under a pinned
// root (root -> delegation -> list), is unexpired and is newer than the
// one held (relaylist.Accept). The held list is never dropped for its
// age: an expired one stays in use, and the built-in one stands in when
// none is held. Each listed relay is reached only when it answers with
// its pinned key (relayClient).
var (
	defaultListURL = "https://" + anonshare.LinkHost + "/relays.v2.json"
	// defaultRootKeys are the pinned OFFLINE ROOT keys (a set: the next root
	// ships before it signs). They sign only the delegation to the fleet
	// key that signs the list. Empty: no list is fetched; builtinList only.
	defaultRootKeys = func() []ed25519.PublicKey {
		return []ed25519.PublicKey{
			mustKey("c/opuaR26XcUPcOMCoUO7zLSIga8oZlBNGdUZ26mMxM="), // 2026-12-10
		}
	}
	// Signed files, from wherever their host keeps them; never plain HTTP.
	listHTTP = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) >= 3 {
			return fmt.Errorf("%s sent this request on to %q; not followed", via[0].URL.Host, req.URL.Host)
		}
		return nil
	}}
	// builtinList is the bootstrap list shipped in the binary
	// (relaylist.Builtin).
	builtinList = relaylist.Builtin
)

// maxListBytes caps the fetched file.
const maxListBytes = 64 << 10

// SetCacheDir names the directory the verified list is kept in ("": the
// user's cache directory, nfltr/ in it); the app passes its files dir.
func SetCacheDir(dir string) {
	relays, plans := procEnv.relays, procEnv.plans
	relays.mu.Lock()
	defer relays.mu.Unlock()
	relays.dir, relays.loaded = dir, false
	plans.mu.Lock()
	plans.loaded = false
	plans.mu.Unlock()
}

// relaySource is the newest verified list seen (cached on disk).
type relaySource struct {
	e      *env
	mu     sync.Mutex
	dir    string
	loaded bool
	have   bool
	list   relaylist.List
	fixed  bool // UseList's: never fetched
}

func (s *relaySource) file() string {
	dir := s.dir
	if dir == "" {
		c, err := os.UserCacheDir()
		if err != nil {
			return ""
		}
		dir = filepath.Join(c, "nfltr")
	}
	return filepath.Join(dir, "relays.v2.json")
}

// current is the list to use, fetched first (every use): the newest
// verified list held, expired or not, else builtinList. s.mu is free while it
// fetches: a share that starts meanwhile (held) never waits for the network.
func (s *relaySource) current(ctx context.Context) relaylist.List {
	if len(s.e.rootKeys) == 0 {
		return builtinList
	}
	if !s.isFixed() {
		var plans sync.WaitGroup
		plans.Go(func() { s.e.plans.fetch(ctx) }) // with the list (plans.go), beside it
		if b, err := s.e.fetchURL(ctx, s.e.listURL); err == nil {
			s.adopt(b)
		}
		plans.Wait()
	}
	return s.held()
}

// held is the list s holds now (expired or not; else the built-in
// list), without a fetch.
func (s *relaySource) held() relaylist.List {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.e.rootKeys) > 0 {
		s.load()
	}
	return s.use()
}

// isFixed: the list is UseList's, and nothing is fetched.
func (s *relaySource) isFixed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fixed || len(s.e.rootKeys) == 0
}

// use is the held list, else builtinList (s.mu held).
func (s *relaySource) use() relaylist.List {
	if have := s.have; have { // expired or not: no time bound (spec/RelayList.tla)
		return s.list
	}
	return builtinList
}

// load reads the list cached on disk, once (no network; s.mu held): it
// verifies, and is the rollback floor, whatever its age.
func (s *relaySource) load() {
	if s.loaded {
		return
	}
	s.loaded = true
	b, err := os.ReadFile(s.file())
	if err != nil {
		return
	}
	if l, _, err := relaylist.Verify(b, s.e.rootKeys); err == nil && (!s.have || l.Newer(s.list)) {
		s.list, s.have = l, true
	}
}

// minAppWire is the held list's min_app_wire (0: none held, or none set);
// it never fetches (the share's relay pick or code lookup just did).
func (s *relaySource) minAppWire() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.have {
		return 0
	}
	return s.list.MinAppWire
}

// adopt takes the fetched file b when relaylist.Accept does (verified,
// unexpired, newer than the list held); it is kept on disk first,
// durably (the next start's rollback floor). A
// cache that cannot be written still adopts it here: a newer verified
// list is never less safe, and this process's floor is in memory.
func (s *relaySource) adopt(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fixed { // UseList's came meanwhile
		return
	}
	s.load() // the floor
	var held *relaylist.List
	if s.have {
		held = &s.list
	}
	l, err := relaylist.Accept(b, s.e.rootKeys, held, s.e.listNow())
	if err != nil {
		return
	}
	if f := s.file(); f != "" && os.MkdirAll(filepath.Dir(f), 0o700) == nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		_ = atomicfile.Write(f, b, 0o600)
	}
	s.list, s.have = l, true
}

// pinFor is the listed relay at host as the list held names it, else the
// built-in list; false: host is on neither (a configured relay, trusted
// as PinRelay says).
func (e *env) pinFor(host string) (relaylist.Relay, bool) {
	lists := []relaylist.List{e.relays.held(), builtinList}
	for _, l := range lists {
		for _, r := range l.Relays {
			if r.Host() == host {
				return r, true
			}
		}
	}
	return relaylist.Relay{}, false
}

// fetchURL fetches the list or the plans file (at most maxListBytes),
// on listHTTP (a test's listClient).
func (e *env) fetchURL(ctx context.Context, url string) ([]byte, error) {
	hc := listHTTP
	if e.listClient != nil {
		hc = e.listClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req) // #nosec G704 -- the fixed list or plans URL
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxListBytes))
}

// pickRelay is the relay for a new share: weighted-random in the nearest
// region of the current list (weight 0 never; a list with none to pick:
// builtinList), never one whose host is in skip, and avoid (the relay a
// share just lost) only when no other is left. region, when not "" (the region of a
// relay that just refused for room), comes before the nearest region.
// False: none is left.
func pickRelay(ctx context.Context, skip map[string]bool, avoid, region string) (relaylist.Relay, bool) {
	l := envOf(ctx).relays.current(ctx)
	if _, ok := l.Pick("", nil); !ok {
		l = builtinList
	}
	if r, ok := pickFrom(ctx, l, region, func(h string) bool { return skip[h] || h == avoid }); ok {
		return r, true
	}
	return pickFrom(ctx, l, region, func(h string) bool { return skip[h] || h != avoid })
}

// pickFrom picks from l without the relays drop names, in region when it
// has one left, else in the nearest region. Its draw is crypto/rand's
// (env.pickRnd: a test that needs one relay tried first fixes it,
// firstListed, as weight odds leave a chance).
func pickFrom(ctx context.Context, l relaylist.List, region string, drop func(host string) bool) (relaylist.Relay, bool) {
	pickRnd := envOf(ctx).pickRnd
	k := l
	k.Relays = nil
	for _, r := range l.Relays {
		if !drop(r.Host()) {
			k.Relays = append(k.Relays, r)
		}
	}
	if r, ok := k.Pick(region, pickRnd); ok && r.Region == region {
		return r, true
	}
	return k.Pick(relaylist.Nearest(ctx, k, nil), pickRnd)
}

// ErrUnknownRelay is a code whose number names no relay of any list.
type ErrUnknownRelay struct{ Number string }

func (e ErrUnknownRelay) Error() string {
	return fmt.Sprintf("this code's number %s names a share relay this nfltr does not know", e.Number)
}

// ErrConfiguredRelay is a code whose number ends in the reserved
// all-nines relay id (relaylist.Nines: 99 for two digits): it names the
// relay the sender's nfltr is configured with, a relay on no list (a lab,
// a local test, a self-hosted relay), and this receive names no relay.
type ErrConfiguredRelay struct{ Number string }

func (e ErrConfiguredRelay) Error() string {
	return fmt.Sprintf("this code's number %s names the relay the sender is configured with, a relay on no list; nothing was received and the code is still unused: run nfltr receive --relay <the sender's relay> with the same code (the sender's nfltr names it)", e.Number)
}

// hop is a relay and channel a code's number may be at, and the
// placement (relay id, digits) the split assumed: the claim names it, and
// the relay spends the share's attempt only when it is the share's
// (anonshare.At).
type hop struct {
	host    string
	channel int
	at      anonshare.At
}

// resolveHops is where number may be, in the order to try: the current
// list's split (relaylist.List.Resolve, fetched first), then the built-in
// list's. host, when set, is claimed at instead of the listed
// relay, the number's channel split as the list already held says (no
// fetch: the page's CSP allows none).
func resolveHops(ctx context.Context, number, host string) ([]hop, error) {
	if host != "" {
		var out []hop
		k := envOf(ctx).relays.held()
		for _, d := range []int{k.CodeRelayDigits, k.PrevCodeRelayDigits} {
			if id, ch, ok := relaylist.Split(number, d); ok {
				out = append(out, hop{host, ch, anonshare.At{Relay: id, Digits: d}})
			}
		}
		if len(out) == 0 {
			return nil, ErrUnknownRelay{number}
		}
		return out, nil
	}
	for _, l := range []func() relaylist.List{
		func() relaylist.List { return envOf(ctx).relays.current(ctx) },
		func() relaylist.List { return builtinList },
	} {
		var out []hop
		for _, h := range l().Resolve(number) {
			out = append(out, hop{h.Relay.Host(), h.Channel, anonshare.At{Relay: h.Relay.ID, Digits: h.Digits}})
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	k := envOf(ctx).relays.held()
	for _, d := range []int{k.CodeRelayDigits, k.PrevCodeRelayDigits} {
		if id, _, ok := relaylist.Split(number, d); ok && id == relaylist.Nines(d) {
			return nil, ErrConfiguredRelay{number}
		}
	}
	return nil, ErrUnknownRelay{number}
}

// namedAt is where a share at the named relay host puts its code: host's
// id in the list already held (the disk cache, else the built-in list)
// with that list's digits; a relay neither names is the configured relay,
// relaylist.Nines at the held list's digits (a lab, a local test, a
// self-hosted relay: its receiver names it with --relay). It never
// fetches: the page's CSP allows none.
func namedAt(ctx context.Context, host string) anonshare.At {
	relays := envOf(ctx).relays
	for _, k := range []relaylist.List{relays.held(), builtinList} {
		for _, r := range k.Relays {
			if r.Host() == host {
				return anonshare.At{Relay: r.ID, Digits: k.CodeRelayDigits}
			}
		}
	}
	d := relays.held().CodeRelayDigits
	return anonshare.At{Relay: relaylist.Nines(d), Digits: d}
}

// listedAt is where a share at listed relay id puts its code: id with the
// digits of the list naming it, the held list (pickRelay just fetched),
// else the built-in one.
func listedAt(ctx context.Context, id int) anonshare.At {
	l := envOf(ctx).relays.held()
	if _, ok := l.Lookup(id); !ok {
		l = builtinList
	}
	return anonshare.At{Relay: id, Digits: l.CodeRelayDigits}
}

// codeNumber is the code number of channel at at: the channel's digits,
// then the relay id in at.Digits digits (relaylist.List.Number's form).
func codeNumber(at anonshare.At, channel int) (string, error) {
	if channel < 1 || channel > relaylist.MaxChannel || at.Relay < 1 || len(strconv.Itoa(at.Relay)) > at.Digits {
		return "", fmt.Errorf("channel %d at relay %d makes no share code (channel 1..%d, a relay id of at most %d digits)", channel, at.Relay, relaylist.MaxChannel, at.Digits)
	}
	return fmt.Sprintf("%d%0*d", channel, at.Digits, at.Relay), nil
}

// SetRelaySTUN names the STUN server (host:port, "": none) of a relay no
// signed relay list names: a lab or self-hosted one (PinRelay's), whose
// list entry would carry it. A listed relay keeps its list's "stun".
func SetRelaySTUN(addr string) error { return procEnv.setRelaySTUN(addr) }

func (e *env) setRelaySTUN(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr != "" {
		h, p, err := net.SplitHostPort(addr)
		n, perr := strconv.Atoi(p)
		if err != nil || perr != nil || h == "" || n <= 0 || n > 65535 {
			return fmt.Errorf("relay STUN %q is no host:port; give the relay's host and share port (it answers STUN there), e.g. relay.example:443", addr)
		}
	}
	e.stun.Store(addr)
	return nil
}

// mustKey decodes a pinned base64 Ed25519 public key.
func mustKey(s string) ed25519.PublicKey {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		panic("anoncli: bad pinned relay list root key " + s)
	}
	return ed25519.PublicKey(b)
}
