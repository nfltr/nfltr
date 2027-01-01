// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2" // nosemgrep: math-random-used -- a test's packet loss, not a secret
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/ppidwatch"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// shareNet is a share's relays, the fronts that stand before them, and
// what its parties run with.
type shareNet struct {
	relays []*shareRelay
	env    []string // the parties', over the test's own
	flags  []string // of send and receive
}

type shareRelay struct {
	addr    string // the parties' way in, on 127.0.0.1
	dir     string
	metrics string
	fronts  []*lossyFront // its port (TCP and UDP), its agent link's and its chain's UDP
}

// newShareNet starts relays share relays (two: they chain) behind fronts
// that lose loss of the packets and pass rate bytes a second (0: no limit).
func newShareNet(t *testing.T, relays int, loss float64, rate int64) *shareNet {
	t.Helper()
	for try := 1; ; try++ {
		n, taken := tryShareNet(t, relays, loss, rate)
		if !taken {
			return n
		}
		if try == 5 {
			t.Fatal("another process took the relays' ports five times")
		}
	}
}

// tryShareNet: taken: a relay's port on [::1], which must have its front's
// number, is another process's.
func tryShareNet(t *testing.T, relays int, loss float64, rate int64) (n *shareNet, taken bool) {
	t.Helper()
	dir := t.TempDir()
	cert, key := nfltrtestbin.SelfSigned(t, dir)
	pin := nfltrtestbin.CertPin(t, dir)
	n = &shareNet{env: []string{relaytrust.PinEnv + "=" + pin}}
	tr := &http.Transport{TLSClientConfig: relaytrust.WithPin(nil, pin), DisableKeepAlives: true}
	list := filepath.Join(dir, "relays.v2.json")
	var entries, addrs []string
	for i := range relays {
		r := &shareRelay{dir: filepath.Join(dir, "relay"+strconv.Itoa(i+1))}
		for _, tcp := range []bool{true, false, false} {
			r.fronts = append(r.fronts, newLossyFront(t, tcp, loss, rate))
		}
		r.addr = "127.0.0.1:" + strconv.Itoa(r.fronts[0].port)
		n.relays, addrs = append(n.relays, r), append(addrs, r.addr)
		must(t, os.Mkdir(r.dir, 0o700))
		id, err := exec.Command(nfltrtestbin.Relay(t), "identity", "--key", filepath.Join(r.dir, "identity.key")).Output() // #nosec G204 -- the tree's own relay
		must(t, err)
		entries = append(entries, "https://"+r.addr, strings.TrimSpace(string(id)), strconv.Itoa(r.fronts[2].port))
	}
	var chain []string
	if relays > 1 {
		args := append([]string{"run", "-mod=vendor", "github.com/nfltr/nfltr/tests/measure/chaingatelist", list}, entries...)
		root, err := exec.Command("go", args...).Output() // #nosec G204 -- the module's own command
		if err != nil {
			t.Fatalf("the relays' signed list: %v", err)
		}
		chain = []string{"ANON_CHAIN_ENABLED=true", "ANON_CHAIN_LIST_FILE=" + list, "ANON_CHAIN_ROOTS=" + strings.TrimSpace(string(root))}
		n.env = append(n.env, "NFLTR_TEST_RELAY_LIST="+strings.Join(addrs, ","), "NFLTR_TEST_NF1="+addrs[0])
	}
	for i, r := range n.relays {
		in := func(k int) string { return net.JoinHostPort("::1", strconv.Itoa(r.fronts[k].port)) }
		cmd := exec.Command(nfltrtestbin.Relay(t), "serve", "--data-dir", filepath.Join(r.dir, "data"), "--listen", "::1", // #nosec G204 -- the tree's own relay
			"--http-port", strconv.Itoa(r.fronts[0].port), "--metrics-port", "0", "--tls-cert", cert, "--tls-key", key)
		cmd.Env = append(append(os.Environ(), "HOME="+r.dir, "TCP_ENABLED=true", "NF1_ENABLED=true", "NF1_HOSTS="+r.addr, "NF1_ANON_ENABLED=true",
			"ANON_SHARE_ENABLED=true", "ANON_SHARE_IDENTITY_KEY="+filepath.Join(r.dir, "identity.key"),
			"AGENT_LINK_QUIC_LISTEN="+in(1), "ANON_CHAIN_LISTEN="+in(2), ppidwatch.OwnerPidEnv+"="+strconv.Itoa(os.Getpid())), chain...)
		p := startProc(t, "relay "+strconv.Itoa(i+1), cmd)
		if !r.serving(t, p, tr) {
			return nil, true
		}
	}
	return n, false
}

// serving waits until the relay p answers; false: its port was taken.
func (r *shareRelay) serving(t *testing.T, p *proc, tr http.RoundTripper) bool {
	t.Helper()
	for deadline := stalltest.NewDeadline(e2eWait); ; time.Sleep(20 * time.Millisecond) { //realclock: a real relay starts
		select {
		case <-p.done:
			if strings.Contains(p.output(), "address already in use") {
				return false
			}
			t.Fatalf("%s exited (%v)\n%s", p.name, p.err, tail(p.output(), 30))
		default:
		}
		var ports map[string]string
		b, err := os.ReadFile(filepath.Join(r.dir, "data", "ports.json"))
		if err == nil && json.Unmarshal(b, &ports) == nil && ports["metrics.port"] != "" {
			r.metrics = "http://127.0.0.1:" + ports["metrics.port"] + "/metrics"
			req, _ := http.NewRequest(http.MethodGet, "https://"+r.addr+"/healthz", nil)
			if resp, err := tr.RoundTrip(req); err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return true
				}
			}
		}
		if deadline.Passed() {
			t.Fatalf("%s did not serve within %s\n%s", p.name, e2eWait, tail(p.output(), 30))
		}
	}
}

// nfltr is an nfltr command of a party: a machine of its own.
func (n *shareNet) nfltr(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	home := t.TempDir()
	cmd := exec.Command(nfltrtestbin.Build(t), args...) // #nosec G204 -- the tree's own nfltr
	cmd.Env = append(append(os.Environ(), "HOME="+home, "NFLTR_CONFIG="+filepath.Join(home, "nfltr.json"), "NFLTR_TEST_FAKE_ENCLAVE=1"), n.env...)
	return cmd
}

// moved is the bytes the parties and their relays sent each other.
func (n *shareNet) moved() int64 {
	return n.sum(func(f *lossyFront) int64 { return f.bytes.Load() })
}

// lost is the packets the fronts lost.
func (n *shareNet) lost() int64 { return n.sum(func(f *lossyFront) int64 { return f.lost.Load() }) }

func (n *shareNet) sum(of func(*lossyFront) int64) (sum int64) {
	for _, r := range n.relays {
		for _, f := range r.fronts {
			sum += of(f)
		}
	}
	return sum
}

func (n *shareNet) setRate(rate int64) {
	for _, r := range n.relays {
		for _, f := range r.fronts {
			f.rate.Store(rate)
		}
	}
}

// chained is the bytes the code's relay carried for the other one.
func (n *shareNet) chained(t *testing.T) (sum int64) {
	t.Helper()
	resp, err := http.Get(n.relays[0].metrics)
	must(t, err)
	defer resp.Body.Close() //nolint:errcheck
	for sc := bufio.NewScanner(resp.Body); sc.Scan(); {
		if f := strings.Fields(sc.Text()); len(f) == 2 && strings.HasPrefix(f[0], "nfltr_relay_anon_chain_home_bytes_total{") {
			v, _ := strconv.ParseFloat(f[1], 64)
			sum += int64(v)
		}
	}
	return sum
}

// lossyFront is one port of a relay as its peers reach it: what arrives on
// 127.0.0.1 goes on to the same port on [::1], and back. It loses loss of
// the datagrams; a lost segment of a TCP connection holds the bytes behind
// it for a round trip. A flow's first datagrams pass: a lost handshake
// would only choose TCP for the leg.
type lossyFront struct {
	port        int
	loss        float64
	rate        atomic.Int64 // bytes a second, each direction of each flow; 0: no limit
	bytes, lost atomic.Int64
}

const (
	frontMTU   = 1400
	frontSpare = 30
	frontRTT   = 2 * time.Millisecond
)

func newLossyFront(t *testing.T, tcp bool, loss float64, rate int64) *lossyFront {
	t.Helper()
	f := &lossyFront{loss: loss}
	f.rate.Store(rate)
	var pc *net.UDPConn
	for try := 0; ; try++ {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		must(t, err)
		f.port = c.LocalAddr().(*net.UDPAddr).Port
		if !tcp {
			pc = c
			break
		}
		ln, err := net.Listen("tcp4", c.LocalAddr().String())
		if err == nil {
			pc = c
			t.Cleanup(func() { _ = ln.Close() })
			go f.serveTCP(ln)
			break
		}
		_ = c.Close()
		if try == 20 {
			t.Fatal(err)
		}
	}
	_ = pc.SetReadBuffer(4 << 20)
	t.Cleanup(func() { _ = pc.Close() })
	go f.serveUDP(pc)
	return f
}

func (f *lossyFront) to() string { return net.JoinHostPort("::1", strconv.Itoa(f.port)) }

// flow is one direction of a connection through a front.
type flow struct {
	f    *lossyFront
	n    int
	next time.Time // when the link is free again
}

// take waits for n bytes' turn on the link; false: the packet is lost.
func (w *flow) take(n int) bool {
	if rate := w.f.rate.Load(); rate > 0 {
		now := time.Now()
		if w.next.Before(now) {
			w.next = now
		}
		w.next = w.next.Add(time.Duration(int64(n) * int64(time.Second) / rate))
		if d := w.next.Sub(now); d > 2*time.Millisecond {
			time.Sleep(d) //realclock: a slow link between real processes
		}
	}
	w.f.bytes.Add(int64(n))
	if w.n++; w.n > frontSpare && w.f.loss > 0 && rand.Float64() < w.f.loss { // #nosec G404 -- a test's packet loss
		w.f.lost.Add(1)
		return false
	}
	return true
}

func (f *lossyFront) serveUDP(pc *net.UDPConn) {
	var mu sync.Mutex
	up := map[string]*net.UDPConn{}
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range up {
			_ = c.Close()
		}
	}()
	flows := map[string]chan []byte{}
	defer func() {
		for _, q := range flows {
			close(q)
		}
	}()
	b := make([]byte, 64<<10)
	for {
		n, from, err := pc.ReadFromUDP(b)
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			continue
		}
		q := flows[from.String()]
		if q == nil {
			c, err := net.Dial("udp6", f.to())
			if err != nil {
				continue
			}
			u := c.(*net.UDPConn)
			_ = u.SetReadBuffer(4 << 20)
			mu.Lock()
			up[from.String()] = u
			mu.Unlock()
			q = make(chan []byte, 512)
			flows[from.String()] = q
			go func() { // in
				w := &flow{f: f}
				for p := range q {
					if w.take(len(p)) {
						_, _ = u.Write(p)
					}
				}
			}()
			go func() { // out
				w, b := &flow{f: f}, make([]byte, 64<<10)
				for {
					n, err := u.Read(b)
					if errors.Is(err, net.ErrClosed) {
						return
					} else if err == nil && w.take(n) {
						_, _ = pc.WriteToUDP(b[:n], from)
					}
				}
			}()
		}
		select {
		case q <- slices.Clone(b[:n]):
		default: // the link's queue is full
		}
	}
}

func (f *lossyFront) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			u, err := net.Dial("tcp6", f.to())
			if err != nil {
				_ = c.Close()
				return
			}
			go f.copy(u.(*net.TCPConn), c.(*net.TCPConn))
			f.copy(c.(*net.TCPConn), u.(*net.TCPConn))
		}()
	}
}

// copy passes src's bytes and its end, or its reset, on to dst.
func (f *lossyFront) copy(dst, src *net.TCPConn) {
	w, b := &flow{f: f}, make([]byte, 16<<10)
	for {
		n, err := src.Read(b)
		for off := 0; off < n; off += frontMTU {
			if !w.take(min(frontMTU, n-off)) {
				time.Sleep(frontRTT) //realclock: a resent segment between real processes
			}
		}
		if n > 0 {
			if _, werr := dst.Write(b[:n]); werr != nil {
				err = werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				_ = dst.CloseWrite()
				return
			}
			_ = dst.SetLinger(0)
			_ = dst.Close()
			_ = src.Close()
			return
		}
	}
}
