// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/ppidwatch"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
	mailboxv1 "github.com/nfltr/nfltr/relay/proto/nfltr/mailbox/v1"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/keyfile"
)

// TestFleetRenewal (make fleet-renew) measures a renewal surge: a fleet of
// machines of one organisation whose certificates all came due while its
// issuer was off, and the issuer's return. The issuer (orgenrol.Service)
// and each machine's keeper (orgenrol.Keeper, all it follows included) are
// nfltr's own, each machine with its own relay certificate, over a real
// nfltr-relay with a data dir. It does nothing without NFLTR_FLEET_RENEW,
// the fleet sizes; NFLTR_FLEET_RENEW_FOR bounds the wait for the last
// renewal (default 20m). NFLTR_FLEET_RENEW_UNBOUNDED=1 puts openMailboxes in
// the relay's place: what the issuer itself sustains, whatever the relay's
// mailboxes hold. Every result is one line, "FLEET {json}".
func TestFleetRenewal(t *testing.T) {
	//serial: it measures a relay process
	sizes := os.Getenv("NFLTR_FLEET_RENEW")
	if sizes == "" {
		t.Log("not run: NFLTR_FLEET_RENEW=<sizes> (make fleet-renew)")
		return
	}
	bound, err := time.ParseDuration(cmp.Or(os.Getenv("NFLTR_FLEET_RENEW_FOR"), "20m"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range strings.Fields(strings.ReplaceAll(sizes, ",", " ")) {
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 {
			t.Fatalf("NFLTR_FLEET_RENEW: %q is not a fleet size", f)
		}
		t.Run(f, func(t *testing.T) { fleetRenew(t, n, bound) })
	}
}

// openMailboxes are a relay's mailboxes in this process with no bound on
// their messages, bytes or payloads, read whole at every pull.
type openMailboxes struct {
	mu    sync.Mutex
	boxes map[string]*openMailbox
}

type openMailbox struct {
	last    uint64
	envs    []mailboxmsg.Envelope
	seen    map[string]uint64 // idempotency key: its seq
	to      map[uint64]string // an addressed envelope's machine
	changed chan struct{}     // closed by the next append
}

// box is name's mailbox; callers hold mu.
func (o *openMailboxes) box(name string) *openMailbox {
	b := o.boxes[name]
	if b == nil {
		b = &openMailbox{seen: map[string]uint64{}, to: map[uint64]string{}, changed: make(chan struct{})}
		o.boxes[name] = b
	}
	return b
}

// openAs are the open mailboxes as machine id uses them: an envelope
// addressed to it is its alone, and gone once it pulled it.
type openAs struct {
	*openMailboxes
	id string
}

func (o openAs) Append(_ context.Context, name string, payload []byte, a mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	b := o.box(name)
	if seq := b.seen[a.IdempotencyKey]; a.IdempotencyKey != "" && seq > 0 {
		return mailboxclient.Appended{Seq: seq, Duplicate: true}, nil
	}
	if a.ReplaceKey != "" {
		b.envs = slices.DeleteFunc(b.envs, func(e mailboxmsg.Envelope) bool { return e.ReplaceKey == a.ReplaceKey && b.to[e.Seq] == a.To })
	}
	b.last++
	b.seen[a.IdempotencyKey] = b.last
	if a.To != "" {
		b.to[b.last] = a.To
	}
	b.envs = append(slices.Clip(b.envs), mailboxmsg.Envelope{Seq: b.last, IdempotencyKey: a.IdempotencyKey, ReplaceKey: a.ReplaceKey, Sender: o.id, ContentType: a.ContentType, Payload: payload, AppendedAt: time.Now()})
	close(b.changed)
	b.changed = make(chan struct{})
	return mailboxclient.Appended{Seq: b.last}, nil
}

func (o openAs) Pull(ctx context.Context, name string, after uint64, most int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if most <= 0 {
		most = 100 // the relay's
	}
	end := time.After(wait) //realclock: a long-poll's bound
	for {
		o.mu.Lock()
		b := o.box(name)
		i, _ := slices.BinarySearchFunc(b.envs, after+1, func(e mailboxmsg.Envelope, seq uint64) int { return cmp.Compare(e.Seq, seq) })
		var envs []mailboxmsg.Envelope
		for _, e := range b.envs[i:] {
			if to := b.to[e.Seq]; to == "" || to == o.id {
				envs = append(envs, e)
			}
			if len(envs) == most {
				break
			}
		}
		for _, e := range envs { // an addressed one ends once taken
			if b.to[e.Seq] != "" {
				delete(b.to, e.Seq)
				b.envs = slices.DeleteFunc(slices.Clone(b.envs), func(x mailboxmsg.Envelope) bool { return x.Seq == e.Seq })
			}
		}
		changed := b.changed
		o.mu.Unlock()
		if len(envs) > 0 {
			return envs, "", nil
		}
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-end:
			return nil, "", nil
		case <-changed:
		}
	}
}

func (o *openMailboxes) Ack(_ context.Context, name string, through uint64) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	b := o.box(name)
	b.envs = slices.DeleteFunc(slices.Clone(b.envs), func(e mailboxmsg.Envelope) bool { return e.Seq <= through })
	return nil
}

// renewRelay is a relay process and the clients of its account's machines.
type renewRelay struct {
	url  string
	pid  int
	http []*http.Client
}

// boxUse is what a mailbox holds unacknowledged.
type boxUse struct {
	Envelopes int   `json:"envelopes"`
	Bytes     int64 `json:"bytes"`
}

// mailboxes is what the account's mailboxes hold now, by name; nil when the
// relay does not say.
func (r *renewRelay) mailboxes() map[string]boxUse {
	resp, err := r.http[0].Get(r.url + "/api/v1/mailboxes")
	if err != nil {
		return nil
	}
	defer resp.Body.Close() //nolint:errcheck
	body, err := io.ReadAll(resp.Body)
	var l mailboxv1.ListMailboxesResponse
	if err != nil || resp.StatusCode != http.StatusOK || protojson.Unmarshal(body, &l) != nil {
		return nil
	}
	out := map[string]boxUse{}
	for _, m := range l.GetMailboxes() {
		out[m.GetName()] = boxUse{int(m.GetQueued()), int64(m.GetQueuedBytes())} // #nosec G115 -- bounded by the mailbox's caps
	}
	return out
}

// startRenewRelay starts nfltr-relay with a data dir whose key file admits
// n machines of one account.
func startRenewRelay(t *testing.T, n int) *renewRelay {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "relay")
	run := func() (*exec.Cmd, func()) {
		cmd := exec.Command(nfltrtestbin.Relay(t), "serve", "--data-dir", dir, "--tls-self-signed", "--tls-name", "127.0.0.1",
			"--listen", "127.0.0.1", "--http-port", "0", "--agent-rate-limit", "0") // #nosec G204 -- the relay of the test's own build
		cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"), "RATELIMIT_ENABLED=false", ppidwatch.OwnerPidEnv + "=" + strconv.Itoa(os.Getpid())}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		stop := sync.OnceFunc(func() { _ = cmd.Process.Signal(syscall.SIGTERM); _ = cmd.Wait() })
		t.Cleanup(stop)
		return cmd, stop
	}
	_, stop := run() // makes the data dir and its machine CA
	nfltrtestbin.RelayPort(t, dir)
	stop()
	_ = os.Remove(filepath.Join(dir, "ports.json")) // the first run's

	ca, err := tls.LoadX509KeyPair(filepath.Join(dir, "machine-ca", "ca.pem"), filepath.Join(dir, "machine-ca", "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	r := &renewRelay{http: make([]*http.Client, n)}
	pin := nfltrtestbin.CertPin(t, dir)
	var lines strings.Builder
	var account identity.MachineID
	for i := range n {
		id := identity.NewMachineID()
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
		h := sha256.Sum256(spki)
		if fmt.Fprintf(&lines, "%s fleet-%d spki:%s", id, i, hex.EncodeToString(h[:])); i == 0 {
			account = id
		} else {
			fmt.Fprintf(&lines, " account=%s", account)
		}
		lines.WriteString("\n")
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute),
			NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			URIs: []*url.URL{keyfile.MachineURI(id)}, BasicConstraintsValid: true}, ca.Leaf, &key.PublicKey, ca.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		tc := relaytrust.WithPin(nil, pin)
		tc.Certificates = []tls.Certificate{{Certificate: append([][]byte{leaf}, ca.Certificate...), PrivateKey: key}}
		tr := &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true}
		t.Cleanup(tr.CloseIdleConnections)
		r.http[i] = &http.Client{Transport: tr}
	}
	if err := os.WriteFile(filepath.Join(dir, "machines"), []byte(lines.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd, _ := run()
	r.pid = cmd.Process.Pid
	r.url = "https://127.0.0.1:" + strconv.Itoa(nfltrtestbin.RelayPort(t, dir))
	nfltrtestbin.RequireLoopbackListeners(t, r.pid)
	return r
}

// enrolFleet makes an organisation in dir and n member machines in it (a
// code and its redeem each, as nfltr machines add and nfltr join sign them),
// their certificates issued at the time then, and returns the machines.
func enrolFleet(t *testing.T, dir string, n int, then time.Time) []*orgmachine.Machine {
	t.Helper()
	h := newHarness(t)
	h.setNow(then)
	h.env.dir = dir
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	var rootKey *ecdsa.PrivateKey
	for _, rootKey = range h.keys.keys { //nolint:revive // the harness's one root
	}
	s, err := orgissuer.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	org := iss.OrgID()
	add := func(line []byte, err error) {
		if err == nil {
			_, err = iss.AppendLog(line, then)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	first, _, _, err := head(iss.MemberLog())
	if err != nil {
		t.Fatal(err)
	}
	owner := orgpki.OwnerPerson(org)
	type member struct {
		cert, host []byte
		key        ed25519.PrivateKey
	}
	ms := make([]member, n)
	for i := range ms {
		name := "fleet-" + strconv.Itoa(i)
		line, code, err := codeEntry(rootKey, iss.MemberLog(), orglog.Code{Person: owner, Names: []string{name}, Groups: []string{"web"}, May: orglog.Powers()}, then.Add(time.Hour), then)
		add(line, err)
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
		if err != nil {
			t.Fatal(err)
		}
		_, prev, at, err := head(iss.MemberLog())
		if err != nil {
			t.Fatal(err)
		}
		k, _ := orglog.EncodeKey(key.Public())
		entry, err := orgpki.SignLogEntry(code, first, prev, at, orglog.OpRedeem, orglog.Redeem{Key: k, Machine: name}, then)
		if err != nil {
			t.Fatal(err)
		}
		der, _, err := iss.EnrolByLog(orgpki.EnrolRequest{CSR: csr, Entry: entry}, then)
		if err != nil {
			t.Fatal(err)
		}
		host, err := iss.HostCert(der, then)
		if err != nil {
			t.Fatal(err)
		}
		ms[i] = member{der, host, key}
	}
	crl, err := iss.CRL(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	log := iss.MemberLog()
	out := make([]*orgmachine.Machine, n)
	base := t.TempDir()
	var wg sync.WaitGroup
	slots := make(chan struct{}, runtime.GOMAXPROCS(0))
	for i, m := range ms {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			d := filepath.Join(base, strconv.Itoa(i))
			err := orgmachine.WriteFiles(d, orgmachine.Enrolment{Root: iss.Root().Raw, Recovery: iss.Recovery().Raw, Cert: m.cert, Issuer: iss.Cert().Raw,
				CRL: crl, HostCert: m.host, Key: m.key, Log: log, Checkpoint: iss.Checkpoint()})
			if err == nil {
				out[i], err = orgmachine.Open(d)
			}
			if err != nil {
				t.Errorf("machine %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	return out
}

// renewLog counts log lines by message and error.
type renewLog struct {
	slog.Handler
	mu *sync.Mutex
	n  map[string]int
}

func (l renewLog) Enabled(context.Context, slog.Level) bool { return true }
func (l renewLog) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l renewLog) WithGroup(string) slog.Handler            { return l }
func (l renewLog) Handle(_ context.Context, r slog.Record) error {
	if r.Level < slog.LevelInfo {
		return nil
	}
	msg := r.Message[:min(len(r.Message), 90)]
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "error" {
			s := a.Value.String()
			msg += " | " + s[:min(len(s), 200)]
		}
		return true
	})
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.n) < 40 || l.n[msg] > 0 {
		l.n[msg]++
	} else {
		l.n["(other)"]++
	}
	return nil
}

func newRenewLog() renewLog { return renewLog{slog.DiscardHandler, new(sync.Mutex), map[string]int{}} }

func (l renewLog) take() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]int{}
	for k, v := range l.n {
		out[k] = v
	}
	clear(l.n)
	return out
}

func fleetRenew(t *testing.T, n int, bound time.Duration) {
	var mailbox func(i int, share string) orgenrol.Mailbox
	pid, kind := os.Getpid(), "renew"
	held := func() map[string]boxUse { return nil }
	if os.Getenv("NFLTR_FLEET_RENEW_UNBOUNDED") != "" {
		open := &openMailboxes{boxes: map[string]*openMailbox{}}
		mailbox = func(i int, _ string) orgenrol.Mailbox { return openAs{open, "m-" + strconv.Itoa(i)} }
		kind = "renew, unbounded mailboxes"
	} else {
		r := startRenewRelay(t, n)
		mailbox = func(i int, share string) orgenrol.Mailbox {
			return transportcli.DeclareOrg(mailboxclient.Client{ProxyURL: r.url, HTTP: r.http[i]}, share)
		}
		pid = r.pid
		held = r.mailboxes
	}
	issuerDir := filepath.Join(t.TempDir(), "org")
	t0 := time.Now()
	then := t0.Add(-15 * time.Hour) // past half of 24 h and the 10 % spread: every certificate is due
	machines := enrolFleet(t, issuerDir, n, then)
	enrolled := time.Since(t0)
	logBytes := int64(0)
	if fi, err := os.Stat(filepath.Join(machines[0].Dir(), orgmachine.LogFile)); err == nil {
		logBytes = fi.Size()
	}
	for i, m := range machines {
		if m.RenewDue(time.Now()).After(time.Now()) {
			t.Fatalf("machine %d is not due", i)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	logs, issuerLogs := newRenewLog(), newRenewLog()
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	var mu sync.Mutex
	var done []time.Duration // since the issuer came back
	var back atomic.Pointer[time.Time]
	for i, m := range machines {
		old, _ := m.Current()
		mb := mailbox(i, mailboxclient.ShareMember)
		wg.Go(func() {
			orgenrol.Keeper{Mailbox: mb, Machine: m, Logger: slog.New(logs)}.Run(ctx)
		})
		wg.Go(func() {
			for ctx.Err() == nil {
				changed := m.Changed()
				if cur, _ := m.Current(); !cur.Equal(old) {
					mu.Lock()
					done = append(done, time.Since(*back.Load()))
					mu.Unlock()
					return
				}
				select {
				case <-ctx.Done():
				case <-changed:
				case <-time.After(5 * time.Second): //realclock: a real issuer's answer
				}
			}
		})
	}
	const off = 30 * time.Second
	time.Sleep(off) //realclock: every machine asks while the issuer is off
	offErrors := logs.take()
	rss0, cpu0 := procUse(pid)
	_, own0 := procUse(os.Getpid())
	start := time.Now()
	back.Store(&start)
	issuer := mailbox(0, mailboxclient.ShareHolder)
	stopped := make(chan struct{})
	defer func() { cancel(); <-stopped }()
	go func() {
		done := stopped
		defer close(done)
		if err := (orgenrol.Service{Mailbox: issuer, Dir: issuerDir, Logger: slog.New(issuerLogs)}).Run(ctx); err != nil && ctx.Err() == nil {
			t.Errorf("the issuer stopped: %v", err)
		}
	}()
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(done) }
	peak, best, last, lastAt := rss0, 0.0, 0, start
	boxes := map[string]boxUse{} // the most each mailbox held
	var line []renewPoint
	pointAt, relayCPU, ownCPU := start, cpu0, own0
	for time.Since(start) < bound && count() < n {
		time.Sleep(time.Second) //realclock: polls a real renewal surge
		rss, cpu := procUse(pid)
		peak = max(peak, rss)
		now := held()
		if since := time.Since(pointAt); since >= 5*time.Second && len(line) < 120 {
			_, own := procUse(os.Getpid())
			p := renewPoint{At: time.Since(start).Round(time.Second).Seconds(), Renewed: count(),
				Relay: (cpu - relayCPU) / since.Seconds(), Machines: (own - ownCPU) / since.Seconds()}
			for name, u := range now {
				switch name[strings.LastIndexByte(name, '.')+1:] {
				case "enrol":
					p.Enrol = u.Envelopes
				case "answers":
					p.Answers = u.Envelopes
				}
			}
			line = append(line, p)
			pointAt, relayCPU, ownCPU = time.Now(), cpu, own
		}
		for name, u := range now {
			boxes[name] = boxUse{max(boxes[name].Envelopes, u.Envelopes), max(boxes[name].Bytes, u.Bytes)}
		}
		if since := time.Since(lastAt); since >= 10*time.Second {
			c := count()
			best = max(best, float64(c-last)/since.Seconds())
			last, lastAt = c, time.Now()
		}
	}
	took := time.Since(start)
	_, cpu1 := procUse(pid)
	_, own1 := procUse(os.Getpid())
	mu.Lock()
	ds := slices.Clone(done)
	mu.Unlock()
	slices.Sort(ds)
	at := func(pct int) float64 {
		if i := (n*pct+99)/100 - 1; i < len(ds) {
			return ds[i].Seconds()
		}
		return -1
	}
	rate := 0.0 // until the last renewal
	if len(ds) > 0 {
		rate = float64(len(ds)) / ds[len(ds)-1].Seconds()
	}
	b, _ := json.Marshal(map[string]any{"kind": kind, "agents": n, "cpus": runtime.GOMAXPROCS(0),
		"member_log_bytes": logBytes, "enrol_s": enrolled.Seconds(), "issuer_off_s": off.Seconds(),
		"renewed": len(ds), "waited_s": took.Seconds(), "t50_s": at(50), "t99_s": at(99), "t100_s": at(100),
		"renewals_per_s": rate, "best_10s_per_s": best,
		"rss_mib": rss0, "peak_rss_mib": peak, "cores": (cpu1 - cpu0) / took.Seconds(), "mailbox_peak": boxes,
		"machines_cores": (own1 - own0) / took.Seconds(), "timeline": line,
		"while_off": offErrors, "machines_said": logs.take(), "issuer_said": issuerLogs.take()})
	fmt.Printf("FLEET %s\n", b)
	if len(ds) < n {
		t.Errorf("%d of %d machines renewed within %s of the issuer's return", len(ds), n, took.Round(time.Second))
	}
}

// renewPoint is one point of a surge: seconds since the issuer's return,
// the machines renewed by then, the requests and answers in the mailboxes,
// and the cores used since the point before by the relay and by this
// process (the machines and the issuer, which share the relay's computer).
type renewPoint struct {
	At       float64 `json:"at_s"`
	Renewed  int     `json:"renewed"`
	Enrol    int     `json:"enrol"`
	Answers  int     `json:"answers"`
	Relay    float64 `json:"relay_cores"`
	Machines float64 `json:"machines_cores"`
}

// procUse is process pid's resident memory in MiB and its CPU seconds
// (Linux's /proc; zero elsewhere).
func procUse(pid int) (rssMiB, cpu float64) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	u, _ := strconv.ParseFloat(f[11], 64)
	s, _ := strconv.ParseFloat(f[12], 64)
	pages, _ := strconv.ParseFloat(f[21], 64)
	return pages * float64(os.Getpagesize()) / (1 << 20), (u + s) / 100
}
