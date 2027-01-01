// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	"github.com/coder/websocket"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// bufferingProxy is a proxy that passes WebSocket and nothing else: it
// drops another Upgrade (hop-by-hop, RFC 9110 7.6.1) and hands a response
// on only once its whole body arrived (as Squid without upgrade support,
// or a CDN that passes WebSocket but buffers responses, does).
func bufferingProxy(t *testing.T, to string) string {
	t.Helper()
	srv := httptest.NewServer(bufferingProxyTo(to, nil))
	t.Cleanup(srv.Close)
	return srv.URL
}

// bufferingProxyTo is bufferingProxy's handler, to's requests over tr
// (nil: http.DefaultTransport).
func bufferingProxyTo(to string, tr http.RoundTripper) http.Handler {
	u, _ := url.Parse(to)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.Transport = tr
	rp.ModifyResponse = func(resp *http.Response) error {
		if resp.StatusCode == http.StatusSwitchingProtocols {
			return nil
		}
		b, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(b))
		return err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			r.Header.Del("Upgrade")
			r.Header.Del("Connection")
		}
		rp.ServeHTTP(w, r)
	})
}

// TestWebSocketCarrierThroughBufferingProxy: behind a proxy that buffers
// bodies and passes only WebSocket, the Upgrade carrier never opens and
// the WebSocket one carries a share.
func TestWebSocketCarrierThroughBufferingProxy(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, direct := memRelay(t, DefaultLimits)
		proxy, _ := memServe(t, bufferingProxyTo(direct.Base, direct.HTTP.Transport), (*httptest.Server).Start)
		base := proxy.URL
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		up := &Client{HTTP: proxy.Client(), Base: base, Dial: DialUpgrade}
		o, err := up.Open(ctx, KindPair, 0)
		if err != nil {
			t.Fatalf("open through the proxy: %v", err)
		}
		defer o.Mailbox.(*HTTPMailbox).Close()
		if _, err := o.Mailbox.Recv(ctx); err == nil || ctx.Err() != nil {
			t.Fatalf("the Upgrade carrier through a buffering proxy: %v, want it refused at once", err)
		} else if !errors.Is(err, errUpgradeStripped) || strings.Contains(err.Error(), "update") {
			t.Fatalf("the Upgrade carrier through a proxy that strips Upgrade: %q, want errUpgradeStripped (a proxy, not an old nfltr: no \"update\")", err)
		}
		if strings.Contains(errNoUpgrade.Error(), "update") {
			t.Fatalf("errNoUpgrade (a proxy or a wrong address) tells the user to update: %q", errNoUpgrade)
		}

		snd, rcv := pairOverHTTP(t, &Client{HTTP: proxy.Client(), Base: base, Dial: DialWebSocket})
		big := bytes.Repeat([]byte{9}, MaxFrame)
		for i := 0; i < 8; i++ {
			if err := snd.Send(ctx, Frame{FrameWord, big}); err != nil {
				t.Fatal(err)
			}
			if f, err := rcv.Recv(ctx); err != nil || !bytes.Equal(f.Body, big) {
				t.Fatalf("record %d over the WebSocket carrier: %d bytes, %v", i, len(f.Body), err)
			}
		}
	})
}

// TestWebSocketCarrierRefusals: another carrier version is refused with
// update before the token is read, a wrong token as used or wrong; both
// before the switch, as the Upgrade carrier's.
func TestWebSocketCarrierRefusals(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, cl := memRelay(t, DefaultLimits)
		o, err := cl.Open(context.Background(), KindPair, 0)
		if err != nil {
			t.Fatal(err)
		}
		mb := o.Mailbox.(*HTTPMailbox)
		defer mb.Close()
		ctx := context.Background()
		if _, broke, err := dialWSProto(ctx, cl, mb.tok, "nfltr-share.2"); broke || !errors.Is(err, ErrUpdate) {
			t.Errorf("subprotocol nfltr-share.2: broke %v, %v; want the update notice", broke, err)
		}
		if _, broke, err := DialWebSocket(ctx, cl, KindPair, "unknown"); broke || !errors.Is(err, ErrUsedOrWrong) {
			t.Errorf("an unknown token: broke %v, %v; want used or wrong", broke, err)
		}
	})
}

// TestWebSocketCarrierAnyOrigin: a browser page from any origin switches
// (the token is the credential, as the mailbox's CORS allows any origin).
func TestWebSocketCarrierAnyOrigin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, cl := memRelay(t, DefaultLimits)
		o, err := cl.Open(context.Background(), KindPair, 0)
		if err != nil {
			t.Fatal(err)
		}
		mb := o.Mailbox.(*HTTPMailbox)
		defer mb.Close()
		resp, err := wsRequest(context.Background(), cl, mb.tok, WSProto, "https://elsewhere.example")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("Origin elsewhere: HTTP %d, want 101", resp.StatusCode)
		}
	})
}

// wsRequest is a WebSocket handshake offering proto, from origin.
func wsRequest(ctx context.Context, c *Client, tok, proto, origin string) (*http.Response, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.url(KindPair, "carrier"), http.NoBody)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Protocol", proto)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	return c.carrierHTTP().Do(req)
}

// dialWSProto is DialWebSocket offering proto as the carrier's version.
func dialWSProto(ctx context.Context, c *Client, tok, proto string) (io.ReadWriteCloser, bool, error) {
	resp, err := wsRequest(ctx, c, tok, proto, "")
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()
	return refused(resp)
}

// TestCarrierToken: the bearer, else a browser's token subprotocol (the
// carrier's version beside it is not a token).
func TestCarrierToken(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		h    http.Header
		want string
	}{
		{http.Header{"Authorization": {"Bearer abc"}}, "abc"},
		{http.Header{"Sec-Websocket-Protocol": {WSProto + ", " + tokenProto + "xyz"}}, "xyz"},
		{http.Header{"Authorization": {"Bearer abc"}, "Sec-Websocket-Protocol": {tokenProto + "xyz"}}, "abc"},
		{http.Header{"Sec-Websocket-Protocol": {WSProto}}, ""},
		{http.Header{}, ""},
	} {
		if got := CarrierToken(&http.Request{Header: tc.h}); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.h, got, tc.want)
		}
	}
}

// TestCarrierMemory reports what an idle carrier costs (heap and stacks,
// the relay's side and the party's together, both measured in this
// process) for each carrier: a WebSocket one may cost at most 32 KiB more
// than the Upgrade one, on arm64 36: goroutine stacks are larger there
// (20 runs each at 7 CPUs, 2026-12-26: arm64 mean 28.5, highest 32.4 KiB
// more, about 30 of it stacks; amd64 mean 22.5, highest 29.2, about 24;
// the heap part is the same).
func TestCarrierMemory(t *testing.T) {
	//serial: measures the process's heap: tests in parallel allocate into it
	if testing.Short() {
		t.Skip("opens 200 carriers twice")
	}
	if raceOn { // 8 of 50 over the bound under -race, none without; make test-anon-ws measures it
		t.Skip("the race detector's memory per goroutine is not the carrier's")
	}
	const pairs, rounds = 100, 5 // the median of rounds
	per := map[string][]float64{}
	for range rounds {
		for _, d := range []struct {
			name string
			dial func(context.Context, *Client, Kind, string) (io.ReadWriteCloser, bool, error)
		}{{"upgrade", DialUpgrade}, {"websocket", DialWebSocket}} {
			synctest.Test(t, func(t *testing.T) { // its cleanups close its relay and carriers; it returns once their goroutines ended: none of its memory frees inside the next round's measure
				lim := DefaultLimits
				lim.PerHour, lim.Sessions, lim.Held = 10*pairs, 10*pairs, 0 // one address opens them all
				_, cl := memRelay(t, lim)
				cl.Dial = d.dial
				before := inUse()
				for i := 0; i < pairs; i++ {
					pairOverHTTP(t, cl)
				}
				per[d.name] = append(per[d.name], float64(int64(inUse())-int64(before))/(2*pairs)) // #nosec G115 -- bytes in use
			})
		}
	}
	med := map[string]float64{}
	for name, v := range per {
		slices.Sort(v)
		med[name] = v[len(v)/2]
		t.Logf("%s carrier: %.1f KiB each (relay and party; median of %d: %.0f B)", name, med[name]/1024, rounds, v)
	}
	more := 32.0 // KiB
	if runtime.GOARCH == "arm64" {
		more = 36
	}
	if med["websocket"] > med["upgrade"]+more*1024 {
		t.Fatalf("a WebSocket carrier costs %.1f KiB, the Upgrade one %.1f KiB; want at most %.0f KiB more", med["websocket"]/1024, med["upgrade"]/1024, more)
	}
}

// inUse is the live heap and the stacks after two GCs (the second frees
// what the first left in sync.Pool's victim cache): HeapAlloc, not
// HeapInuse, whose spans a freed carrier leaves partly empty and the next
// one fills without growing it.
func inUse() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc + m.StackInuse
}

// TestWSProtoIsToken: the WebSocket carrier's subprotocols are RFC 7230
// tokens (RFC 6455 4.1), which a browser requires: "/" is a separator.
func TestWSProtoIsToken(t *testing.T) {
	t.Parallel()
	for _, p := range []string{WSProto, tokenProto + "AZaz09-_"} {
		for _, r := range p {
			if r <= ' ' || r >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", r) {
				t.Errorf("subprotocol %q holds %q: not a token, a browser refuses it", p, r)
			}
		}
	}
}

// TestWSCloseFreesConn: a closed WebSocket carrier is garbage once its
// goroutines ended, though its write deadline (writeLimit: Abandon + 5 s)
// had not passed. Red before (mutant ws-deadlines-held): wsConn.Close
// dropped the WebSocket without stopping coder/websocket's deadline
// timers (its netConn.Close, the close handshake, stops them), so each
// closed carrier stayed in the relay's heap until its last deadline;
// under load those frees fell inside TestCarrierMemory's next round,
// which read low (make ci red: the Upgrade carrier 55 KiB, -36 KiB).
// It runs on one P holding many live timers, as a busy relay's do: a
// stopped timer can stay in that P's heap until its own deadline (red
// after the package's earlier tests left their
// timers), a fired one leaves it at once (TestWSCloseFiresItsDeadlines).
func TestWSCloseFreesConn(t *testing.T) {
	//serial: sets GOMAXPROCS (the process's) and fills one P's timer heap
	//realclock: the runtime's own timer heap on a P and the garbage collector over a real WebSocket: a bubble's timers are not that heap
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for range 20000 { // the busy P: stopped timers on it are pruned only past a quarter of its heap
		tm := time.AfterFunc(time.Hour, func() {})
		defer tm.Reset(0) // fired, not stopped: no stopped timers left for the next run's P to prune
	}
	got := make(chan weak.Pointer[websocket.Conn], 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		c := wsConn{websocket.NetConn(context.Background(), ws, websocket.MessageBinary), ws}
		_ = c.SetWriteDeadline(time.Now().Add(writeLimit(Frame{Kind: FrameWord})))
		_ = c.SetReadDeadline(time.Now().Add(writeLimit(Frame{Kind: FrameWord})))
		_ = c.Close()
		got <- weak.Make(ws)
	}))
	defer srv.Close()
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil) // #nosec G704 -- the test's own server
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	wp := <-got
	for by := stalltest.NewDeadline(5 * time.Second); wp.Value() != nil; time.Sleep(10 * time.Millisecond) {
		runtime.GC()
		if by.Passed() {
			t.Fatal("a closed WebSocket carrier is still in the heap 5 s after its Close: its deadline timers hold it")
		}
	}
}
