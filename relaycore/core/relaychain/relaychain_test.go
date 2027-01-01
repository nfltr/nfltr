// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaychain

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/pair"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

var (
	ipS = netip.MustParseAddr("192.0.2.1") // the sender
	ipR = netip.MustParseAddr("192.0.2.2") // the receiver
)

// testRelay is one relay: its mailbox, its chaining and its HTTP routes
// as the relay's server mounts them.
type testRelay struct {
	id  int
	rv  *anonshare.Rendezvous
	ch  *Chain
	cl  *anonshare.Client
	key ed25519.PrivateKey
	pc  net.PacketConn
	srv *httptest.Server
	// home's counts (Config.Claimed, Config.Carried)
	claimed, in, out atomic.Int64
}

// testList is a mutable signed-list stand-in.
type testList struct {
	mu sync.Mutex
	l  relaylist.List
}

func (t *testList) get() relaylist.List { t.mu.Lock(); defer t.mu.Unlock(); return t.l }

// testRelays starts n relays (ids 1..n), each listed with its key.
func testRelays(t *testing.T, n int, lim anonshare.Limits, holderPerHour int) ([]*testRelay, *testList) {
	t.Helper()
	return startRelays(t, n, lim, holderPerHour, func(_ int, addr string) string { return addr })
}

// testRelaysVia starts 2 relays whose legs reach relay id at via(id, its socket).
func testRelaysVia(t *testing.T, via func(id int, addr string) string) ([]*testRelay, *testList) {
	t.Helper()
	return startRelays(t, 2, anonshare.DefaultLimits, 0, via)
}

func startRelays(t *testing.T, n int, lim anonshare.Limits, holderPerHour int, via func(id int, addr string) string) ([]*testRelay, *testList) {
	t.Helper()
	tl := &testList{l: relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(time.Hour), CodeRelayDigits: 1}}
	addrs := map[int]string{}
	var rs []*testRelay
	for i := 1; i <= n; i++ {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addrs[i] = via(i, pc.LocalAddr().String())
		tl.l.Relays = append(tl.l.Relays, relaylist.Relay{ID: i, URL: "https://relay.test", Region: "r", Weight: 1, Pin: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))})
		rs = append(rs, &testRelay{id: i, rv: anonshare.NewRendezvous(lim, nil), key: key, pc: pc})
	}
	for _, r := range rs {
		ch, err := New(Config{Self: r.id, Key: r.key, List: tl.get, RV: r.rv, PacketConn: r.pc,
			Addr: func(x relaylist.Relay) string { return addrs[x.ID] }, HolderPerHour: holderPerHour,
			Claimed: func() { r.claimed.Add(1) },
			Carried: func(rd, wr int) { r.in.Add(int64(rd)); r.out.Add(int64(wr)) }})
		if err != nil {
			t.Fatal(err)
		}
		r.ch = ch
		go func() { _ = ch.Serve() }()
		t.Cleanup(func() {
			ctx, cancel := stalltest.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = ch.Drain(ctx)
			_ = r.pc.Close()
		})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			kind := anonshare.Kind(q.URL.Path[1:2])
			switch op := q.URL.Path[len("/s/v1/"):]; op {
			case "open":
				anonshare.ServeOpen(w, q, r.rv, kind, ipS)
			case "claim":
				anonshare.ServeClaim(w, q, r.rv, kind, ipR, nil)
			case "chain":
				ch.ServeClaim(w, q, ipR, nil)
			default:
				ch.ServeCarrier(w, q)
			}
		}))
		t.Cleanup(srv.Close)
		r.srv = srv
		tl.mu.Lock()
		tl.l.Relays[r.id-1].URL = srv.URL // home's AltRelay offer
		tl.mu.Unlock()
		r.cl = &anonshare.Client{HTTP: srv.Client(), Base: srv.URL, At: at(r.id)}
	}
	return rs, tl
}

// at is the split of a code of relay id (one digit).
func at(id int) anonshare.At { return anonshare.At{Relay: id, Digits: 1} }

// via is entry's client for a code of relay home (which it cannot move to:
// share's own names where home is).
func via(entry *testRelay, home int) *anonshare.Client {
	return &anonshare.Client{HTTP: entry.cl.HTTP, Base: entry.cl.Base, At: at(home)}
}

type handshake struct {
	s   *anonshare.Session
	err error
}

// wordLen is the control words the tests move: under the relay's WORD
// limit with the AEAD tag.
const wordLen = 60 << 10

// share opens a share at home and claims it through entry; the sender's
// and receiver's control Sessions, their mailboxes closed at cleanup.
func share(t *testing.T, ctx context.Context, home, entry *testRelay) (snd, rcv *anonshare.Session, rmb *anonshare.HTTPMailbox) {
	t.Helper()
	o, err := home.cl.Open(ctx, anonshare.KindShare, 0)
	if err != nil {
		t.Fatal(err)
	}
	smb := o.Mailbox.(*anonshare.HTTPMailbox)
	t.Cleanup(func() { smb.Close() })
	num, _ := relaylist.List{CodeRelayDigits: 1, Relays: []relaylist.Relay{{ID: home.id}}}.Number(home.id, o.Channel)
	code, pw, _ := anonshare.NewCode(num)
	sd := anonshare.NewSender(anonshare.Secret{Kind: anonshare.KindShare, SID: o.SID, Password: pw, Form: anonshare.FormWords}, time.Now(), nil)
	sch := make(chan handshake, 1)
	go func() { c, err := sd.Exchange(ctx, smb); sch <- handshake{c, err} }()
	rnum, rpw, _ := anonshare.ParseCode(code)
	_, ch, _ := relaylist.Split(rnum, 1)
	cl := via(entry, home.id)
	cl.HomeBase = home.srv.URL // the receiver's own list
	rmb, sid, err := cl.ClaimVia(ctx, ch)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rmb.Close() })
	rc, err := anonshare.ReceiveSession(ctx, rmb, anonshare.Secret{Kind: anonshare.KindShare, SID: sid, Password: rpw, Form: anonshare.FormWords}, nil)
	s := <-sch
	if err != nil || s.err != nil {
		t.Fatalf("handshake: receiver %v, sender %v", err, s.err)
	}
	return s.s, rc, rmb
}

// TestChainedShare: the receiver claims at its own relay (1), which
// carries the claim and its carrier to the code's relay (2); the control
// session runs end to end, its frames sealed as they left each party.
func TestChainedShare(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	snd, rcv, _ := share(t, ctx, rs[1], rs[0])
	addr := []byte("nf1-address")
	if err := snd.SendAddress(ctx, addr); err != nil {
		t.Fatal(err)
	}
	if b, err := rcv.RecvAddress(ctx); !bytes.Equal(b, addr) || err != nil {
		t.Fatalf("receiver got address %q %v", b, err)
	}
	if err := sendWords(ctx, snd, rcv, 2); err != nil {
		t.Fatal(err)
	}
	if err := sendWords(ctx, rcv, snd, 2); err != nil {
		t.Fatal(err)
	}
	// counted while the share runs: the close ends the receiver's leg too
	if n := rs[1].ch.legs.Load(); n != 1 {
		t.Fatalf("home serves %d carrier legs, want the receiver's one", n)
	}
	if err := snd.Close(ctx, anonshare.ReasonDone); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := rcv.RecvWord(ctx); !errors.Is(err, anonshare.ErrIncomplete) {
		t.Fatalf("the receiver after the sender's CLOSE: %v, want ErrIncomplete", err)
	}
}

// TestChainedShareIsPaused: home holds a share whose end's phone suspends
// the app, through another relay too: that relay passes on that home can,
// and each end's word to the other.
func TestChainedShareIsPaused(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	snd, rcv, _ := share(t, ctx, rs[1], rs[0])
	for _, e := range []struct {
		who      string
		me, peer *anonshare.Session
	}{{"receiver", rcv, snd}, {"sender", snd, rcv}} {
		if !e.me.CanPark() || !e.peer.CanPark() {
			t.Fatalf("the %s: its share cannot be paused", e.who)
		}
		read := make(chan error, 1) // the relay's answer comes to the read
		go func() { _, err := e.me.RecvWord(ctx); read <- err }()
		if err := e.me.Park(ctx); err != nil {
			t.Fatalf("the %s pauses: %v", e.who, err)
		}
		if w, err := e.peer.RecvWord(ctx); err != nil || pair.RecType(w[1:]) != anonshare.WordPark {
			t.Fatalf("the other end of the paused %s read %q, %v; want the pause", e.who, w, err)
		}
		if err := e.me.Back(ctx); err != nil {
			t.Fatalf("the %s is back: %v", e.who, err)
		}
		if w, err := e.peer.RecvWord(ctx); err != nil || pair.RecType(w[1:]) != anonshare.WordBack {
			t.Fatalf("the other end of the %s read %q, %v; want its return", e.who, w, err)
		}
		if err := e.peer.SendWord(ctx, []byte("go on")); err != nil {
			t.Fatal(err)
		}
		if err := <-read; err != nil {
			t.Fatalf("the %s after its pause: %v", e.who, err)
		}
	}
}

// TestChainPairsOnce: a code pairs once across all relays
// (AnonChain.tla PairOnce): after a chained claim, a second one through
// any relay, and one at the code's relay itself, are refused.
func TestChainPairsOnce(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 3, anonshare.DefaultLimits, 0)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	o, err := rs[1].cl.Open(ctx, anonshare.KindShare, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Mailbox.(*anonshare.HTTPMailbox).Close()
	first, _, err := via(rs[0], 2).ClaimVia(ctx, o.Channel)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	for _, r := range []*testRelay{rs[0], rs[2], rs[1]} {
		if _, _, err := via(r, 2).ClaimVia(ctx, o.Channel); !errors.Is(err, anonshare.ErrUsedOrWrong) {
			t.Fatalf("a second claim through relay %d: %v, want used or wrong", r.id, err)
		}
	}
	if _, _, err := rs[1].cl.ClaimChannel(ctx, o.Channel); !errors.Is(err, anonshare.ErrUsedOrWrong) {
		t.Fatalf("a claim at home after the chained one: %v, want used or wrong", err)
	}
}

// TestChainAnswerLost: the entry's connection breaks under the claim's
// answer: the claimer is sent to the code's relay, where its claim (the same
// id) has the end it made and the share runs; another claimer is refused
// (ClaimCarrier.tla NeverBurned, ClaimedOnce; mutant chain-sticks).
func TestChainAnswerLost(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	entry, home := rs[0], rs[1]
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	o, err := home.cl.Open(ctx, anonshare.KindShare, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Mailbox.(*anonshare.HTTPMailbox).Close()
	cut := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		entry.ch.ServeClaim(&lostWriter{ResponseWriter: w}, q, ipR, nil)
	}))
	defer cut.Close()
	cl := &anonshare.Client{HTTP: cut.Client(), Base: cut.URL, At: at(2), ClaimID: anonshare.NewClaimID()}
	if _, _, err := cl.ClaimVia(ctx, o.Channel); !errors.Is(err, anonshare.ErrNoChain) {
		t.Fatalf("a chained claim whose answer was lost: %v, want ErrNoChain", err)
	}
	if n := home.claimed.Load(); n != 1 {
		t.Fatalf("home claimed %d times, want once", n)
	}
	if _, _, err := home.cl.ClaimChannel(ctx, o.Channel); !errors.Is(err, anonshare.ErrUsedOrWrong) {
		t.Fatalf("another claimer at home: %v, want used or wrong", err)
	}
	again := &anonshare.Client{HTTP: home.cl.HTTP, Base: home.cl.Base, At: at(2), ClaimID: cl.ClaimID}
	mb, sid, err := again.ClaimChannel(ctx, o.Channel)
	if err != nil || sid != o.SID {
		t.Fatalf("the same claim at home: %v, session %x, want %x", err, sid, o.SID)
	}
	defer mb.Close()
	if err := mb.Send(ctx, anonshare.Frame{Kind: anonshare.FramePAKE, Body: make([]byte, 33)}); err != nil {
		t.Fatal(err)
	}
	if f, err := o.Mailbox.Recv(ctx); err != nil || f.Kind != anonshare.FramePAKE {
		t.Fatalf("the sender got %v %v, want the claimer's PAKE", f.Kind, err)
	}
}

// lostWriter hands out a connection that is cut at its first write.
type lostWriter struct{ http.ResponseWriter }

func (w *lostWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, rw, err := w.ResponseWriter.(http.Hijacker).Hijack()
	if err != nil {
		return nil, nil, err
	}
	return lostConn{c}, rw, nil
}

type lostConn struct{ net.Conn }

func (c lostConn) Write([]byte) (int, error) {
	_ = c.Conn.Close()
	return 0, net.ErrClosed
}

// TestChainCountsOnceAtHome: the share is a session at home only; the
// entry holds none (AnonChain.tla CountedOnce, QuotaOnce: its frames are
// counted by home's mailbox alone).
func TestChainCountsOnceAtHome(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.Sessions = 1
	rs, _ := testRelays(t, 2, lim, 0)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _, _ = share(t, ctx, rs[1], rs[0])
	if _, err := rs[0].cl.Open(ctx, anonshare.KindShare, 0); err != nil {
		t.Fatalf("the entry counted the chained share against its cap of 1: %v", err)
	}
	if _, err := rs[1].cl.Open(ctx, anonshare.KindShare, 0); !errors.Is(err, anonshare.ErrBusy) {
		t.Fatalf("home's second share past its cap of 1: %v, want busy", err)
	}
}

// TestChainEntryChargesSource: the entry charges the claim to the
// receiver's budget (ForwardLimited's AttemptCap) before any leg.
func TestChainEntryChargesSource(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.FailedClaims = 1
	rs, _ := testRelays(t, 2, lim, 0)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _, _ = via(rs[0], 2).ClaimVia(ctx, 1) // the source's one failed claim this hour (a wrong code)
	if _, _, err := via(rs[0], 2).ClaimVia(ctx, 1); !errors.Is(err, anonshare.ErrBudget) {
		t.Fatalf("a claim past the source's budget: %v, want the budget's refusal", err)
	}
	if n := rs[0].ch.node.Stats().SessionsOpened; n > 1 {
		t.Fatalf("the refused claim opened a leg: %d legs", n)
	}
}

// budgetSpent waits, or fails, until ipR's failed claims at entry are spent (want) or not,
// once the claims it started there have settled.
func budgetSpent(t *testing.T, ctx context.Context, entry *testRelay, what string, want bool) {
	t.Helper()
	for {
		done, err := entry.rv.AllowClaim(ipR)
		if err == nil {
			done(false)
		}
		if (err != nil) == want {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s: the budget says %v, want it spent: %v", what, err, want)
		case <-time.After(5 * time.Millisecond): //realclock: polls relays joined by real UDP sockets
		}
	}
}

// TestChainPairedClaimIsFree: a receiver's claims through another relay are
// free once they pair, as at the code's own: home tells the entry.
func TestChainPairedClaimIsFree(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.FailedClaims = 1
	rs, _ := testRelays(t, 2, lim, 0)
	home, entry := rs[1], rs[0]
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for range 3 {
		share(t, ctx, home, entry)
		budgetSpent(t, ctx, entry, "after a share that paired", false)
	}
}

// TestChainBurnedClaimIsFailed: a claim through another relay that burned a
// code and never paired counts as failed at the entry, while its handshake
// is open and once its share ended.
func TestChainBurnedClaimIsFailed(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.FailedClaims = 1
	rs, _ := testRelays(t, 2, lim, 0)
	home, entry := rs[1], rs[0]
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	o, err := home.cl.Open(ctx, anonshare.KindShare, 0)
	if err != nil {
		t.Fatal(err)
	}
	smb := o.Mailbox.(*anonshare.HTTPMailbox)
	defer smb.Close()
	mb, _, err := via(entry, home.id).ClaimVia(ctx, o.Channel)
	if err != nil {
		t.Fatal(err)
	}
	defer mb.Close()
	if _, err := entry.rv.AllowClaim(ipR); !errors.Is(err, anonshare.ErrBudget) {
		t.Fatalf("a burned code that has not paired: %v, want it counted as failed", err)
	}
	if err := smb.Send(ctx, anonshare.Frame{Kind: anonshare.FrameClose, Body: []byte(anonshare.ReasonCancelled)}); err != nil {
		t.Fatal(err)
	}
	for err == nil { // the CLOSE, then the share's end
		_, err = mb.Recv(ctx)
	}
	for range 40 { // home's outcome reaches the entry after the share's end
		if _, err := entry.rv.AllowClaim(ipR); !errors.Is(err, anonshare.ErrBudget) {
			t.Fatalf("a burned code whose share ended: %v, want it counted as failed", err)
		}
		time.Sleep(10 * time.Millisecond) //realclock: relays joined by real UDP sockets
	}
	if err := entry.ch.Drain(ctx); err != nil { // the leg has ended
		t.Fatal(err)
	}
	if _, err := entry.rv.AllowClaim(ipR); !errors.Is(err, anonshare.ErrBudget) {
		t.Fatalf("a burned code after its leg ended: %v, want it counted as failed", err)
	}
}

// TestChainDrainLeavesOutcomes: a relay that drains, the code's or the
// entry, does not wait for the outcome of a claim whose handshake never
// ends.
func TestChainDrainLeavesOutcomes(t *testing.T) {
	t.Parallel()
	for name, drained := range map[string]int{"the entry": 0, "the code's relay": 1} {
		rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
		ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		o, err := rs[1].cl.Open(ctx, anonshare.KindShare, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Mailbox.(*anonshare.HTTPMailbox).Close()
		mb, _, err := via(rs[0], 2).ClaimVia(ctx, o.Channel)
		if err != nil {
			t.Fatalf("the claim: %v", err)
		}
		_ = mb.Close() // its carrier's leg goes; the claim's waits for the outcome
		soon, stop := stalltest.WithTimeout(ctx, 10*time.Second)
		defer stop()
		if err := rs[drained].ch.Drain(soon); err != nil {
			t.Fatalf("%s: its drain waited for a claim's outcome: %v", name, err)
		}
	}
}

// TestChainUnreadClaimIsFree: a claim no relay looked up is not charged
// (home unreachable, or past its limit for the entry); one whose party hung
// up is, since home may have burned the code.
func TestChainUnreadClaimIsFree(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.FailedClaims = 1
	rs, _ := testRelays(t, 2, lim, 1)
	entry := rs[0]
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, _, err := via(entry, 7).ClaimVia(ctx, 1); !errors.Is(err, anonshare.ErrNoChain) {
		t.Fatalf("a code of an unlisted relay: %v", err)
	}
	budgetSpent(t, ctx, entry, "after an unreachable home", false)
	rs[1].ch.holder("1").Allow() // home's one claim from the entry
	if _, _, err := via(entry, 2).ClaimVia(ctx, 1); !errors.Is(err, anonshare.ErrBudget) {
		t.Fatalf("a claim past home's limit for the entry: %v", err)
	}
	budgetSpent(t, ctx, entry, "after home's limit for the entry", false)
	gone, hangUp := context.WithCancel(ctx)
	hangUp()
	entry.ch.ServeClaim(httptest.NewRecorder(), claimRequest(claimBody(t, 2, 1)).WithContext(gone), ipR, nil)
	budgetSpent(t, ctx, entry, "after a party that hung up", true)
}

// TestChainHolderLimit: home takes at most HolderPerHour claims from one
// forwarding relay (ForwardLimited's HolderCap), whatever their sources.
func TestChainHolderLimit(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 1)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, _, err := via(rs[0], 2).ClaimVia(ctx, 1); !errors.Is(err, anonshare.ErrUsedOrWrong) {
		t.Fatalf("the first forwarded claim (no such code): %v, want used or wrong", err)
	}
	_, _, err := via(rs[0], 2).ClaimVia(ctx, 1)
	if !errors.Is(err, anonshare.ErrBudget) || !strings.Contains(err.Error(), "claim at the code's relay") {
		t.Fatalf("a forwarded claim past home's limit for the entry: %v, want the budget's refusal naming the next step", err)
	}
}

// TestChainUnreachableHome: a code naming an unlisted relay, or a listed
// one that does not answer, is ErrNoChain at the client before anything is
// claimed: it claims at the code's relay itself.
func TestChainUnreachableHome(t *testing.T) {
	t.Parallel()
	rs, tl := testRelays(t, 2, anonshare.DefaultLimits, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, _, err := via(rs[0], 7).ClaimVia(ctx, 1); !errors.Is(err, anonshare.ErrNoChain) {
		t.Fatalf("a code of an unlisted relay: %v, want ErrNoChain", err)
	}
	tl.mu.Lock()
	tl.l.Relays = append(tl.l.Relays, relaylist.Relay{ID: 3, URL: "https://relay.test", Region: "r", Weight: 1})
	tl.mu.Unlock()
	if _, _, err := via(rs[0], 3).ClaimVia(ctx, 1); !errors.Is(err, anonshare.ErrNoChain) {
		t.Fatalf("a code of a relay listed without a key: %v, want ErrNoChain", err)
	}
}

// TestChainNoChainPort (FeatureChain absent): a code's relay the list
// gives no chain port takes no part in chaining: the claim through
// another relay is ErrNoChain naming the next step, nothing is claimed, and the
// code is then claimed at its own relay (one relay).
func TestChainNoChainPort(t *testing.T) {
	t.Parallel()
	rs, _ := testRelaysVia(t, func(id int, addr string) string {
		if id == 2 {
			return ""
		}
		return addr
	})
	home, entry := rs[1], rs[0]
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	o, err := home.cl.Open(ctx, anonshare.KindShare, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Mailbox.(*anonshare.HTTPMailbox).Close()
	if _, _, err := via(entry, home.id).ClaimVia(ctx, o.Channel); !errors.Is(err, anonshare.ErrNoChain) || !strings.Contains(err.Error(), "claims it at the code's relay") {
		t.Fatalf("a claim through another relay of a code whose relay does not chain: %v, want ErrNoChain naming the next step", err)
	}
	mb, _, err := home.cl.ClaimChannel(ctx, o.Channel)
	if err != nil {
		t.Fatalf("the claim at the code's relay: %v, want it unspent", err)
	}
	mb.Close()
}

// TestChainUnlistedPeerRefused: a relay whose key the list does not name
// gets no leg (AnonChain.tla PoolAuthed, ListedOnly).
func TestChainUnlistedPeerRefused(t *testing.T) {
	t.Parallel()
	rs, tl := testRelays(t, 2, anonshare.DefaultLimits, 0)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tl.mu.Lock()
	tl.l.Relays[0].Pin = base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)) // relay 1's key is no longer its own
	tl.mu.Unlock()
	if _, _, err := via(rs[0], 2).ClaimVia(ctx, 1); !errors.Is(err, anonshare.ErrNoChain) {
		t.Fatalf("a claim from a relay home cannot authenticate: %v, want ErrNoChain", err)
	}
	if n := rs[1].ch.node.Stats().SessionsOpened; n != 0 {
		t.Fatalf("home took %d legs from an unlisted relay", n)
	}
}

// TestChainHopLimit: a leg that already crossed MaxHops relay-to-relay
// legs is refused, at home and at a relay between (HopsBounded).
func TestChainHopLimit(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 3, anonshare.DefaultLimits, 0)
	claim, _ := json.Marshal(header{Op: "claim", Home: 3, Channel: 1, At: at(3), W: anonshare.ThisWire, ID: make([]byte, 16)})
	for _, via := range []int{2, 3} { // home itself; relay 2 forwarding to 3
		ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
		ctx = link.ContextWithChain(ctx, link.Chain{Hops: MaxHops})
		s, err := rs[0].ch.node.Open(ctx, itoa(via), claim)
		if err == nil {
			err = s.(peerlink.ChainSession).Answered(ctx)
			_ = s.Close()
		}
		cancel()
		var a *link.Abort
		if !errors.As(err, &a) || a.Code != link.CodeHopLimit {
			t.Fatalf("a leg past MaxHops toward 3 via %d: %v, want CodeHopLimit", via, err)
		}
		if n := rs[2].ch.node.Stats().SessionsOpened; via == 2 && n != 0 {
			t.Fatalf("relay 2 forwarded a leg past MaxHops: home took %d", n)
		}
	}
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := rs[0].ch.node.Open(ctx, "2", claim)
	if err == nil {
		defer s.Close()
		err = s.(peerlink.ChainSession).Answered(ctx)
	}
	if err != nil {
		t.Fatalf("entry, one relay between, home (2 legs): %v, want accepted", err)
	}
}

// TestChainPoolSpread: carriers toward one relay ride a pool of at most
// Conns connections, spread over all of them.
func TestChainPoolSpread(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = share(t, ctx, rs[1], rs[0])
		}()
	}
	wg.Wait()
	if n := rs[0].ch.dials.Load(); n < 2 || n > DefaultConns {
		t.Fatalf("the entry's pool toward home: %d connections, want 2..%d", n, DefaultConns)
	}
}

// TestChainLegEndsBoth: the receiver's carrier gone at the entry ends
// home's side of it (AnonChain.tla NoOrphanLeg): the receiver closes, and
// home serves no leg of the share any more.
func TestChainLegEndsBoth(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _, rmb := share(t, ctx, rs[1], rs[0])
	waitLegs(t, rs[1], 1)
	_ = rmb.Close()
	waitLegs(t, rs[1], 0)
}

// TestChainSwitchToHome (spec/AnonChain Switch, MidChainDeath): the
// entry relay dies (its HTTPS and its legs cut); the receiver's carrier
// goes to the code's relay itself (home's AltRelay offer) and the control
// session carries on there: words both ways, then the sender's CLOSE.
// Words are sent once home has dropped the dead leg, so none is in
// flight on it (the control session does not resend).
func TestChainSwitchToHome(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	home, entry := rs[1], rs[0]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	snd, rcv, rmb := share(t, ctx, home, entry)
	if a := rmb.AltPaths(); len(a) != 1 || a[0].Kind != anonshare.AltRelay || a[0].URL != home.srv.URL {
		t.Fatalf("home's offer: %+v, want itself (%s)", a, home.srv.URL)
	}
	if err := sendWords(ctx, snd, rcv, 1); err != nil {
		t.Fatal(err)
	}
	_, broke := rmb.Reconnects()
	entry.srv.CloseClientConnections()
	entry.srv.Close()
	dctx, dcancel := context.WithCancel(ctx)
	dcancel()
	_ = entry.ch.Drain(dctx)
	waitLegs(t, home, 0) // the chained leg ended with the entry: none left at home
	select {
	case <-broke:
	case <-ctx.Done():
		t.Fatal("the receiver's carrier did not break with the entry")
	}
	if err := sendWords(ctx, snd, rcv, 2); err != nil {
		t.Fatalf("a word after the entry died: %v", err)
	}
	if err := sendWords(ctx, rcv, snd, 2); err != nil {
		t.Fatalf("a word to the sender after the switch: %v", err)
	}
	if err := snd.Close(ctx, anonshare.ReasonDone); err != nil {
		t.Fatalf("the sender's close after the switch: %v", err)
	}
	if _, err := rcv.RecvWord(ctx); !errors.Is(err, anonshare.ErrIncomplete) {
		t.Fatalf("the receiver after the sender's CLOSE: %v, want ErrIncomplete", err)
	}
}

// TestChainHomeDiesEnds (spec/AnonChain MidChainDeath): the code's relay
// dies mid-share; the receiver's session ends with an error, never a
// silent hang.
func TestChainHomeDiesEnds(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	home, entry := rs[1], rs[0]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	snd, rcv, _ := share(t, ctx, home, entry)
	if err := sendWords(ctx, snd, rcv, 1); err != nil {
		t.Fatal(err)
	}
	home.srv.CloseClientConnections()
	home.srv.Close()
	dctx, dcancel := context.WithCancel(ctx)
	dcancel()
	_ = home.ch.Drain(dctx)
	rctx, rcancel := stalltest.WithTimeout(ctx, 3*time.Second)
	defer rcancel()
	if _, err := rcv.RecvWord(rctx); err == nil {
		t.Fatal("a word came after the code's relay died")
	}
}

// TestChainBudgetPerHop (the budget at each hop): the entry counts the
// bytes it carries on a chained carrier against its own month budget, home
// its own in its box; an entry at its budget refuses the next chained
// claim before forwarding it (ErrNoChain: nothing spent), and the code is
// then claimed at its own relay.
func TestChainBudgetPerHop(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	home, entry := rs[1], rs[0]
	const budget = 1 << 20
	for _, r := range rs {
		m, err := anonshare.OpenMonth(filepath.Join(t.TempDir(), "month"), budget, 0, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r.rv.Month = m
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	snd, rcv, _ := share(t, ctx, home, entry)
	o, err := home.cl.Open(ctx, anonshare.KindShare, 0) // a second share, opened while home had room
	if err != nil {
		t.Fatal(err)
	}
	defer o.Mailbox.(*anonshare.HTTPMailbox).Close()
	n := budget/wordLen + 1 // past the budget: a flowing share finishes
	if err := sendWords(ctx, snd, rcv, n); err != nil {
		t.Fatal(err)
	}
	moved := int64(n * wordLen)
	if e, h := entry.rv.Month.Used(time.Now()), home.rv.Month.Used(time.Now()); e < moved || h < moved {
		t.Fatalf("relayed bytes counted: entry %d, home %d; want each at least the %d moved", e, h, moved)
	}
	if o3, err := home.cl.Open(ctx, anonshare.KindShare, 0); err == nil {
		o3.Mailbox.(*anonshare.HTTPMailbox).Close()
		t.Fatal("home opened a share past its budget")
	}
	if _, _, err := via(entry, home.id).ClaimVia(ctx, o.Channel); !errors.Is(err, anonshare.ErrNoChain) {
		t.Fatalf("a chained claim at an entry past its budget: %v, want ErrNoChain", err)
	}
	mb, _, err := home.cl.ClaimChannel(ctx, o.Channel)
	if err != nil {
		t.Fatalf("the claim at the code's relay after the entry's refusal: %v, want it unspent", err)
	}
	mb.Close()
}

// TestChainFreeLimitPerHop: each relay counts its own month against its free
// relay's limit. An entry at it carries no claim to another relay (it cannot
// tell a Plus share), so the code is claimed at its own relay, which carries
// the share; over an entry under it, a home at it carries signalling only.
func TestChainFreeLimitPerHop(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	home, entry := rs[1], rs[0]
	full := filepath.Join(t.TempDir(), "month")
	if err := os.WriteFile(full, []byte(time.Now().UTC().Format("2006-01")+" 1000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := anonshare.OpenMonth(full, 0, 1000, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	entry.rv.Month = m
	o, err := home.cl.Open(ctx, anonshare.KindShare, 0)
	if err != nil || o.Signal {
		t.Fatalf("a share at a home under its limit: %v (signal %v)", err, o.Signal)
	}
	defer o.Mailbox.(*anonshare.HTTPMailbox).Close()
	if _, _, err := via(entry, home.id).ClaimVia(ctx, o.Channel); !errors.Is(err, anonshare.ErrNoChain) {
		t.Fatalf("a chained claim at an entry at its limit: %v, want ErrNoChain", err)
	}
	mb, _, err := home.cl.ClaimChannel(ctx, o.Channel)
	if err != nil || mb.Signal() {
		t.Fatalf("the claim at the code's relay after it: %v, want the share carried", err)
	}
	mb.Close()

	entry.rv.Month, home.rv.Month = nil, m
	o, err = home.cl.Open(ctx, anonshare.KindShare, 0)
	if err != nil || !errors.Is(o.Mailbox.(*anonshare.HTTPMailbox).Paused(), anonshare.ErrPausedMonth) {
		t.Fatalf("a share at a home at its limit: %v (signal %v), want ErrPausedMonth", err, o.Signal)
	}
	defer o.Mailbox.(*anonshare.HTTPMailbox).Close()
	snd, rcv, _ := share(t, ctx, home, entry)
	if err := sendWords(ctx, snd, rcv, 2*anonshare.SignalBytes/wordLen); !errors.Is(err, anonshare.ErrPausedMonth) {
		t.Fatalf("past the signalling, claimed over the entry: %v, want ErrPausedMonth", err)
	}
}

// waitLegs waits until r serves n carrier legs.
func waitLegs(t *testing.T, r *testRelay, n int64) {
	t.Helper()
	deadline := stalltest.NewDeadline(10 * time.Second)
	for r.ch.legs.Load() != n {
		if deadline.Passed() {
			t.Fatalf("relay %d serves %d carrier legs, want %d", r.id, r.ch.legs.Load(), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestChainImpostorHome: a relay that cannot prove the code's relay's
// listed key gets no claim (mutual authentication: the entry checks home
// as home checks the entry).
func TestChainImpostorHome(t *testing.T) {
	t.Parallel()
	rs, tl := testRelays(t, 2, anonshare.DefaultLimits, 0)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	tl.mu.Lock()
	tl.l.Relays[1].Pin = base64.StdEncoding.EncodeToString(other.Public().(ed25519.PublicKey)) // relay 2 holds another key than the listed one
	tl.mu.Unlock()
	if _, _, err := via(rs[0], 2).ClaimVia(ctx, 1); !errors.Is(err, anonshare.ErrNoChain) {
		t.Fatalf("a claim toward a relay with another key than its listed one: %v, want ErrNoChain", err)
	}
	if n := rs[1].ch.node.Stats().SessionsOpened; n != 0 {
		t.Fatalf("the impostor took %d legs", n)
	}
}

func itoa(i int) string { return string(rune('0' + i)) }

// sendWords sends n words of wordLen from snd to rcv, each read before
// the next; the first error.
func sendWords(ctx context.Context, snd, rcv *anonshare.Session, n int) error {
	w := bytes.Repeat([]byte{7}, wordLen)
	for range n {
		if err := snd.SendWord(ctx, w); err != nil {
			return err
		}
		if b, err := rcv.RecvWord(ctx); err != nil {
			return err
		} else if !bytes.Equal(b, w) {
			return errors.New("a word changed on the way")
		}
	}
	return nil
}

// TestChainHomeCounts: the code's relay is told of each chained claim it
// pairs and carries the receiver's carrier through Config.Carried; the
// entry is told of neither (it counts its own route), and a refused claim
// is no claim.
func TestChainHomeCounts(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	snd, rcv, _ := share(t, ctx, rs[1], rs[0])
	if err := sendWords(ctx, snd, rcv, 4); err != nil {
		t.Fatal(err)
	}
	if _, _, err := via(rs[0], 2).ClaimVia(ctx, 1); !errors.Is(err, anonshare.ErrUsedOrWrong) {
		t.Fatalf("a claim of no code: %v, want used or wrong", err)
	}
	if h, e := rs[1].claimed.Load(), rs[0].claimed.Load(); h != 1 || e != 0 {
		t.Fatalf("chained claims counted: home %d, entry %d; want 1, 0", h, e)
	}
	if o := rs[1].out.Load(); o < 4*wordLen || rs[1].in.Load() == 0 {
		t.Fatalf("home carried %d bytes out, %d in; want the 4 words out and the receiver's frames in", o, rs[1].in.Load())
	}
	if rs[0].out.Load() != 0 || rs[0].in.Load() != 0 {
		t.Fatal("the entry counted carrier bytes as home")
	}
}

// TestChainQuotaOnceAtHome: a chained share's bytes are charged once, to
// its source's day budget at home, and nowhere else (AnonChain.tla
// QuotaOnce): the budget fits one share, not two, at home; the entry's is
// whole.
func TestChainQuotaOnceAtHome(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.DayBytes = 6 * wordLen
	rs, _ := testRelays(t, 2, lim, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	snd, rcv, _ := share(t, ctx, rs[1], rs[0])
	if err := sendWords(ctx, snd, rcv, 4); err != nil {
		t.Fatalf("the chained share within the day budget: %v", err)
	}
	snd, rcv, _ = share(t, ctx, rs[0], rs[0])
	if err := sendWords(ctx, snd, rcv, 4); err != nil {
		t.Fatalf("the entry charged the chained share: a local share there: %v", err)
	}
	snd, rcv, _ = share(t, ctx, rs[1], rs[1])
	if err := sendWords(ctx, snd, rcv, 4); !errors.Is(err, anonshare.ErrBudget) {
		t.Fatalf("home's second share past the day budget: %v, want the budget's refusal", err)
	}
}

// TestChainAnswerLeavesOutPoolQUICDrain pins v0.26.0's chained answer:
// home's answer to a claim through another relay names the sid, the
// chained token, the opener's wire and home's alt only. It never offers
// "pool", "quic" or "drain", even when home says "quic" and "drain" to a
// direct claim: the entry splices one TCP-carried leg and forwards none
// of those carriers, so a party told them would dial what the chain
// cannot carry.
func TestChainAnswerLeavesOutPoolQUICDrain(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	home, entry := rs[1], rs[0]
	home.rv.QUICPort, home.rv.Drain = 4433, true
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	answer := func(r *testRelay, op string, in map[string]any) map[string]json.RawMessage {
		t.Helper()
		b, _ := json.Marshal(in)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, r.srv.URL+"/s/v1/"+op, nil)
		req.Header = claimRequest(b).Header
		resp, err := r.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("%s at relay %d: %d", op, r.id, resp.StatusCode)
		}
		var out map[string]json.RawMessage
		if f, err := anonshare.ReadFrame(resp.Body); err != nil || f.Kind != anonshare.FrameClaimed || json.Unmarshal(f.Body, &out) != nil {
			t.Fatalf("%s at relay %d: %v %v", op, r.id, f, err)
		}
		return out
	}
	open := func() int {
		o, err := home.cl.Open(ctx, anonshare.KindShare, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { o.Mailbox.(*anonshare.HTTPMailbox).Close() })
		return o.Channel
	}
	direct := answer(home, "claim", map[string]any{"v": anonshare.RecordVersion, "w": anonshare.ThisWire, "id": make([]byte, 16), "channel": open(), "relay": home.id, "digits": 1})
	if direct["quic"] == nil || direct["drain"] == nil {
		t.Fatalf("home's direct answer %v: want quic and drain (the test's premise)", keys(direct))
	}
	chained := answer(entry, "chain", map[string]any{"v": anonshare.RecordVersion, "w": anonshare.ThisWire, "id": make([]byte, 16), "channel": open(), "relay": home.id, "digits": 1})
	for _, k := range []string{"pool", "quic", "drain"} {
		if _, ok := chained[k]; ok {
			t.Errorf("home's chained answer offers %q: %v", k, keys(chained))
		}
	}
	if tok := string(chained["token"]); !strings.Contains(tok, strconv.Itoa(home.id)+".") {
		t.Errorf("chained token %s: want home's id prefix", tok)
	}
}

func keys(m map[string]json.RawMessage) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
