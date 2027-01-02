// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli/sharelab"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/xfer"
)

// poorStart is a line that is bad while a share starts: the connections made
// before it are cut (a receiver dials ahead of its first session), nothing
// takes another until away passed, and each of the next cuts connections
// ends once it carried carry bytes.
type poorStart struct {
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	carry int64

	mu    sync.Mutex
	until time.Time
	cuts  int
	dials int        // all of them
	conns []net.Conn // made before begin
	begun bool
}

func (p *poorStart) begin(away time.Duration, cuts int, carry int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.until, p.cuts, p.carry, p.dials, p.begun = time.Now().Add(away), cuts, carry, 0, true
	for _, c := range p.conns {
		_ = c.Close()
	}
}

func (p *poorStart) dialled() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dials
}

func (p *poorStart) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	p.mu.Lock()
	p.dials++
	away, cut := time.Now().Before(p.until), false
	if !away && p.cuts > 0 {
		p.cuts--
		cut = true
	}
	carry, dial := p.carry, p.dial
	p.mu.Unlock()
	if away {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	}
	c, err := dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if !cut {
		p.mu.Lock()
		defer p.mu.Unlock()
		if !p.begun {
			p.conns = append(p.conns, c)
		}
		return c, nil
	}
	s := &shortConn{Conn: c}
	s.left.Store(carry)
	return s, nil
}

// shortConn ends once left bytes were read from it.
type shortConn struct {
	net.Conn
	left atomic.Int64
}

func (s *shortConn) Read(p []byte) (int, error) {
	left := s.left.Load()
	if left <= 0 {
		_ = s.Conn.Close()
		return 0, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
	}
	n, err := s.Conn.Read(p[:min(int64(len(p)), left)])
	s.left.Add(-int64(n))
	return n, err
}

// claims counts the claims sent to a share relay.
type claims struct {
	http.RoundTripper
	n atomic.Int32
}

func (c *claims) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/v1/claim") {
		c.n.Add(1)
	}
	return c.RoundTripper.RoundTrip(r)
}

// poorReceiver is a share claimed by a receiver whose line to the sessions'
// relay is p once it accepted; asked counts its acceptances, codes the
// claims.
func poorReceiver(t *testing.T, away time.Duration, cuts int, carry int64) (l *nf1Lab, s *sendRun, in *Incoming, p *poorStart, codes *claims, asked *atomic.Int32) {
	t.Helper()
	l = newNF1Lab(t)
	te := tenv(t)
	codes, asked = &claims{RoundTripper: te.trust.Load().http.Transport}, new(atomic.Int32)
	te.trust.Store(&relayTrust{http: &http.Client{Transport: codes}})
	p = &poorStart{}
	relay := te.nf1Relay
	te.nf1Relay = func(r string) nfnet.Config {
		c := relay(r)
		good := c.DialRelay
		p.mu.Lock()
		p.dial = func(ctx context.Context, _, addr string) (net.Conn, error) { return good(ctx, addr) }
		p.mu.Unlock()
		c.DialRelay = func(ctx context.Context, addr string) (net.Conn, error) { return p.Dial(ctx, "tcp", addr) }
		return c
	}
	te.acceptHook = func() {
		asked.Add(1)
		p.begin(away, cuts, carry)
	}
	s = l.send(t, tree(t))
	in = l.claim(t, s.o.Code)
	return l, s, in, p, codes, asked
}

// TestStartRetryClaimsAndAsksOnce: a receiver whose line fails while its
// first session starts (the relay away for 90 s, or connections cut in
// their handshake) opens it again and gets every
// file, on the one claim of its code and the one acceptance it gave: a
// session has no part in either (relaycore/spec ShareAddr.tla OneGuess,
// OneQuestion; its witness Again). It ended at the first such failure.
func TestStartRetryClaimsAndAsksOnce(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		away time.Duration
		cuts int
	}{"away": {90 * time.Second, 0}, "cut twice": {0, 2}, "away, then cut": {10 * time.Second, 2}} { // 90 s: past one open's bound
		for _, carry := range []int64{0, 700, 1500} { // from the upgrade's answer to the handshake's
			if c.cuts == 0 && carry > 0 {
				continue
			}
			t.Run(fmt.Sprintf("%s at %d", name, carry), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					l, s, in, p, codes, asked := poorReceiver(t, c.away, c.cuts, carry)
					dir := t.TempDir()
					t0 := time.Now()
					_, err := in.Accept(l.ctx, dir, nil)
					if err != nil {
						t.Fatalf("accept: %v (%d dials): want the start tried again", err, p.dialled())
					}
					if err := <-s.done; err != nil {
						t.Fatalf("run: %v", err)
					}
					if took := time.Since(t0); took < c.away || took > c.away+15*time.Second {
						t.Errorf("done after %v, want soon after the line's return at %v", took, c.away)
					}
					if p.dialled() < 2 {
						t.Errorf("%d dials: the line's faults met no session", p.dialled())
					}
					if n, a := codes.n.Load(), asked.Load(); n != 1 || a != 1 {
						t.Errorf("%d claims of the code and %d acceptances, want one of each", n, a)
					}
					same(t, s.o.files.paths[0], filepath.Join(dir, "photos"))
				})
			})
		}
	}
}

// TestStartSurvivesACutAtAnyMoment: either side's connections cut, or its
// line silent for 12 s, at each moment of a start on a clean line: from the
// receiver's acceptance on, both sides end well with one acceptance, the
// files whole. A session cut before its offer came, or whose other side was
// gone for a moment, ended the share.
func TestStartSurvivesACutAtAnyMoment(t *testing.T) {
	t.Parallel()
	for _, p := range []sharelab.Path{sharelab.Relay, sharelab.RelayTCP} {
		for side, who := range []string{"sender", "receiver"} {
			for _, silent := range []bool{false, true} {
				for at := time.Duration(0); at < 400*time.Millisecond; at += 20 * time.Millisecond {
					t.Run(fmt.Sprintf("%v/%s/silent %v/%v", p, who, silent, at), func(t *testing.T) {
						t.Parallel()
						synctest.Test(t, func(t *testing.T) { cutStart(t, p, side, silent, at) })
					})
				}
			}
		}
	}
}

func cutStart(t *testing.T, p sharelab.Path, side int, silent bool, at time.Duration) {
	nf1Viper()
	l := sharelab.Split(t, simNF1Host, uint64(at)+1, p, 0, [2]int64{20 << 20, 20 << 20}) // #nosec G115 -- a seed
	asked := 0
	hour, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	ctxOf := func(s int) context.Context {
		return withEnv(hour, Lab{HTTP: l.HTTPOf[s], List: l.List, NF1: l.NF1, Sender: l.Sender, Receiver: l.Receiver, Accepted: func() {
			asked++
			time.AfterFunc(at, func() {
				if silent {
					l.Silence(side, 12*time.Second)
				} else {
					l.CutTCP(side)
				}
			})
		}}.env())
	}
	sctx, rctx := ctxOf(sharelab.Sender), ctxOf(sharelab.Receiver)
	src := tree(t)
	o, err := Share(sctx, l.Home, []string{src})
	must(t, err)
	done := make(chan error, 1)
	go func() { _, err := o.Run(sctx, nil, nil); done <- err }()
	tg, err := ParseTarget(l.Own, o.Code)
	must(t, err)
	in, err := Claim(rctx, tg)
	must(t, err)
	dir := t.TempDir()
	if _, err := in.Accept(rctx, dir, nil); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
	if asked != 1 {
		t.Errorf("%d acceptances, want one", asked)
	}
	same(t, src, filepath.Join(dir, "photos"))
}

// TestPairingSurvivesACutAtAnyMoment: either side's connections cut each
// 20 ms from the share's first moment on, while its receiver claims the code
// through another relay, or on a browser's carrier (WebSocket): the share
// starts all the same, soon after, on one acceptance. The receiver's line cut
// while the two sides paired lost a frame that nobody wrote again (relaycore
// spec/AnonChain ChainClaim.tla NeverLost), and the start ended after 45 s, as
// a used code, or not at all.
func TestPairingSurvivesACutAtAnyMoment(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		path sharelab.Path
		ws   bool
		upTo time.Duration
	}{"chained": {sharelab.Chained, false, 700 * time.Millisecond}, "browser": {sharelab.Relay, true, 500 * time.Millisecond}} {
		for side, who := range []string{"sender", "receiver"} {
			for at := time.Duration(0); at < c.upTo; at += 20 * time.Millisecond {
				t.Run(fmt.Sprintf("%s/%s/%v", name, who, at), func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						nf1Viper()
						l := sharelab.Split(t, simNF1Host, uint64(at)+1, c.path, 0, [2]int64{20 << 20, 20 << 20}) // #nosec G115 -- a seed
						asked := 0
						hour, cancel := context.WithTimeout(context.Background(), time.Hour)
						defer cancel()
						envOf := func(s int) *env {
							return Lab{HTTP: l.HTTPOf[s], List: l.List, NF1: l.NF1, Sender: l.Sender, Receiver: l.Receiver, Accepted: func() { asked++ }}.env()
						}
						re := envOf(sharelab.Receiver)
						if c.ws {
							re.carrierDial = anonshare.DialWebSocket
						}
						sctx, rctx := withEnv(hour, envOf(sharelab.Sender)), withEnv(hour, re)
						src, dir := tree(t), t.TempDir()
						t0 := time.Now()
						defer time.AfterFunc(at, func() { l.CutTCP(side) }).Stop()
						o, err := Share(sctx, l.Home, []string{src})
						must(t, err)
						done := make(chan error, 1)
						go func() { _, err := o.Run(sctx, nil, nil); done <- err }()
						tg, err := ParseTarget(l.Own, o.Code)
						must(t, err)
						in, err := Claim(rctx, tg)
						if err != nil {
							cancel()
							t.Fatalf("claim: %v (the sender: %v)", err, <-done)
						}
						if _, err := in.Accept(rctx, dir, nil); err != nil {
							cancel()
							t.Fatalf("accept: %v (the sender: %v)", err, <-done)
						}
						if err := <-done; err != nil {
							t.Fatalf("run: %v", err)
						}
						if took := time.Since(t0) - at; took > 20*time.Second {
							t.Errorf("done %v after the cut, want soon after it", took)
						}
						if asked != 1 {
							t.Errorf("%d acceptances, want one", asked)
						}
						same(t, src, filepath.Join(dir, "photos"))
					})
				})
			}
		}
	}
}

// TestStartRetryEnds: a start whose relay never comes back ends after
// receiveOutage, as a transfer under way does, and the code is as spent as
// before: no other claim of it is answered.
func TestStartRetryEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, s, in, _, codes, asked := poorReceiver(t, 24*time.Hour, 0, 0)
		t0 := time.Now()
		_, err := in.Accept(l.ctx, t.TempDir(), nil)
		if took := time.Since(t0); took < receiveOutage || took > receiveOutage+15*time.Second {
			t.Errorf("ended after %v, want %v", took, receiveOutage)
		}
		if err == nil || !errors.As(err, new(*xfer.OutageError)) {
			t.Errorf("accept: %v, want the outage", err)
		}
		if err := <-s.done; err == nil {
			t.Error("the sender says sent")
		}
		if n, a := codes.n.Load(), asked.Load(); n != 1 || a != 1 {
			t.Errorf("%d claims of the code and %d acceptances, want one of each", n, a)
		}
		tg, err := ParseTarget("", s.o.Code)
		must(t, err)
		if _, err := Claim(l.ctx, tg); !errors.Is(err, anonshare.ErrUsedOrWrong) {
			t.Errorf("the code claimed again: %v, want it used", err)
		}
	})
}

// TestSenderStartIsTriedAgain: a sender whose connection breaks before its
// share is open, or before its address is registered, and one whose named
// relay is away for a moment, tries again by itself and shows one code,
// which works.
func TestSenderStartIsTriedAgain(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		register bool // the registration's line, else the open's
		away     time.Duration
		cuts     int
		carry    int64
	}{
		"open cut":                {false, 0, 1, 0},
		"open cut in its answer":  {false, 0, 2, 230},
		"relay away":              {false, 5 * time.Second, 0, 0},
		"registration cut":        {true, 0, 1, 0},
		"registration cut, later": {true, 0, 2, 230}, // its stream open, not answered yet
		"registration away":       {true, 5 * time.Second, 1, 230},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newNF1Lab(t)
				te := tenv(t)
				p := &poorStart{dial: simNet(t).Dial}
				p.begin(c.away, c.cuts, c.carry)
				if c.register {
					te.nf1Agent = func(ctx context.Context) context.Context { return agenttest.WithDialRelay(ctx, p.Dial) }
				} else {
					te.trust.Store(&relayTrust{http: &http.Client{Transport: &http.Transport{DialContext: p.Dial, DialTLSContext: p.Dial, DisableKeepAlives: true}}})
				}
				t0 := time.Now()
				src := tree(t)
				o, err := Share(l.ctx, l.relay.Host, []string{src})
				if err != nil {
					t.Fatalf("share: %v (%d dials): want the start tried again", err, p.dialled())
				}
				if took := time.Since(t0); took < c.away || took > c.away+5*time.Second {
					t.Errorf("open after %v, want soon after %v", took, c.away)
				}
				if p.dialled() < 2 {
					t.Errorf("%d dials: the line's faults met no request", p.dialled())
				}
				done := make(chan error, 1)
				go func() { _, err := o.Run(l.ctx, nil, nil); done <- err }()
				dir := t.TempDir()
				if _, err := l.claim(t, o.Code).Accept(l.ctx, dir, nil); err != nil {
					t.Fatalf("accept: %v", err)
				}
				if err := <-done; err != nil {
					t.Fatalf("run: %v", err)
				}
				same(t, src, filepath.Join(dir, "photos"))
			})
		})
	}
}

// TestSenderStartEnds: what does not pass is not waited for past the
// open's bound, and an answer not at all: a named relay that never comes
// back, one that cuts every request, a name nobody knows, and a listed
// relay that is away (the next is asked at once).
func TestSenderStartEnds(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		listed bool
		away   time.Duration
		cuts   int
		err    error // every dial's
		within [2]time.Duration
	}{
		"named, away":   {away: time.Hour, within: [2]time.Duration{openWaitDefault - 2*time.Second, openWaitDefault}},
		"named, cuts":   {cuts: 1 << 20, within: [2]time.Duration{openWaitDefault - 2*time.Second, openWaitDefault}},
		"named, noname": {err: &net.DNSError{Err: "no such host", Name: "r9.sim", IsNotFound: true}, within: [2]time.Duration{0, 0}},
		"listed, away":  {listed: true, away: time.Hour, within: [2]time.Duration{0, time.Second}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newNF1Lab(t)
				p := &poorStart{dial: simNet(t).Dial}
				p.begin(c.away, c.cuts, 0)
				dial := p.Dial
				if c.err != nil {
					dial = func(context.Context, string, string) (net.Conn, error) { return nil, c.err }
				}
				tenv(t).trust.Store(&relayTrust{http: &http.Client{Transport: &http.Transport{DialContext: dial, DialTLSContext: dial, DisableKeepAlives: true}}})
				relay := l.relay.Host
				if c.listed {
					relay = ""
				}
				t0 := time.Now()
				_, err := Share(l.ctx, relay, []string{tree(t)})
				took := time.Since(t0)
				if err == nil || !c.listed && !errors.As(err, new(ErrUnreachable)) || c.listed && !errors.As(err, new(ErrNoRelay)) {
					t.Errorf("share: %v, want the relay named as not reached", err)
				}
				if took < c.within[0] || took > c.within[1] {
					t.Errorf("ended after %v, want %v to %v", took, c.within[0], c.within[1])
				}
			})
		})
	}
}
